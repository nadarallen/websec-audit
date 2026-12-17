//! Network layer: HTTP fetching and TLS probing.

use std::error::Error as StdError;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Once};
use std::time::Duration;

use reqwest::redirect::Policy;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError,
    ProtocolVersion, RootCertStore, SignatureScheme,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::checks::securitytxt::SecTxtResponse;
use crate::checks::tls::{CertError, TlsInfo, TlsVersion};
use crate::error::ScanError;
use crate::model::ResponseData;

static CRYPTO_INIT: Once = Once::new();

/// Installs the `ring` crypto provider for rustls once per process.
#[allow(deprecated)] // ADR 0001: ring lacks post-quantum key exchange; accepted until rustls 0.24.
pub fn init_crypto() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Outcome of a passive TLS handshake probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsOutcome {
    /// Server completed a TLS 1.2 or 1.3 handshake (possibly with a certificate error).
    Handshake(TlsInfo),
    /// Server could not negotiate TLS 1.2+ with modern AEAD cipher suites.
    Incompatible(String),
}

/// Classification of an I/O or TLS handshake error surfaced by `tokio-rustls`.
#[derive(Debug)]
pub(crate) enum TlsErrorClass {
    Incompatible(String),
    Cert(CertError),
    Network(ScanError),
}

fn map_cert_error(err: &CertificateError) -> CertError {
    match err {
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => CertError::Expired,
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
            CertError::NotYetValid
        }
        CertificateError::UnknownIssuer => CertError::UnknownIssuer,
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            CertError::NameMismatch
        }
        other => CertError::Other(format!("{other:?}")),
    }
}

/// Classifies an I/O error from a TLS handshake into incompatibility, certificate error, or network error.
pub(crate) fn classify_tls_error(e: &io::Error, timeout: Duration) -> TlsErrorClass {
    if let Some(tls_err) = e
        .get_ref()
        .and_then(|err| err.downcast_ref::<RustlsError>())
    {
        return match tls_err {
            RustlsError::PeerIncompatible(inner) => {
                TlsErrorClass::Incompatible(format!("TLS peer incompatible: {inner:?}"))
            }
            RustlsError::AlertReceived(
                alert @ (AlertDescription::HandshakeFailure
                | AlertDescription::ProtocolVersion
                | AlertDescription::InsufficientSecurity),
            ) => TlsErrorClass::Incompatible(format!("TLS fatal alert received: {alert:?}")),
            RustlsError::InappropriateHandshakeMessage { .. } => {
                TlsErrorClass::Incompatible(tls_err.to_string())
            }
            RustlsError::InvalidCertificate(cert_err) => {
                TlsErrorClass::Cert(map_cert_error(cert_err))
            }
            RustlsError::NoCertificatesPresented => {
                TlsErrorClass::Cert(CertError::Other("no certificates presented".to_string()))
            }
            _ => TlsErrorClass::Network(ScanError::Connect(tls_err.to_string())),
        };
    }

    if e.kind() == ErrorKind::TimedOut {
        TlsErrorClass::Network(ScanError::Timeout(timeout))
    } else {
        TlsErrorClass::Network(ScanError::Connect(e.to_string()))
    }
}

#[derive(Debug)]
struct AcceptAnyCert {
    schemes: Vec<SignatureScheme>,
}

impl AcceptAnyCert {
    fn new() -> Self {
        let schemes = rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_else(|| {
                vec![
                    SignatureScheme::ECDSA_NISTP384_SHA384,
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                    SignatureScheme::ED25519,
                    SignatureScheme::RSA_PSS_SHA512,
                    SignatureScheme::RSA_PSS_SHA384,
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PKCS1_SHA512,
                    SignatureScheme::RSA_PKCS1_SHA384,
                    SignatureScheme::RSA_PKCS1_SHA256,
                ]
            });
        Self { schemes }
    }
}

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

fn parse_target_host(
    host: &str,
) -> Result<(String, Option<IpAddr>, ServerName<'static>), ScanError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(ScanError::InvalidTarget("empty TLS host".to_string()));
    }
    let clean = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    let ip = clean.parse::<IpAddr>().ok();
    let server_name = match ip {
        Some(addr) => ServerName::IpAddress(addr.into()),
        None => ServerName::try_from(clean.to_string())
            .map_err(|_| ScanError::InvalidTarget(format!("invalid TLS host: {host}")))?,
    };
    Ok((clean.to_string(), ip, server_name))
}

fn client_config_builder()
-> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>, ScanError> {
    let provider = CryptoProvider::get_default()
        .cloned()
        .ok_or_else(|| ScanError::Connect("TLS crypto provider not initialized".to_string()))?;
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ScanError::Connect(format!("TLS protocol version setup failed: {e}")))
}

fn build_strict_config(enable_sni: bool) -> Result<ClientConfig, ScanError> {
    let root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut cfg = client_config_builder()?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.enable_sni = enable_sni;
    Ok(cfg)
}

fn build_unverified_config(enable_sni: bool) -> Result<ClientConfig, ScanError> {
    let mut cfg = client_config_builder()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert::new()))
        .with_no_client_auth();
    cfg.enable_sni = enable_sni;
    Ok(cfg)
}

async fn resolve_addrs(
    clean_host: &str,
    ip: Option<IpAddr>,
    port: u16,
) -> Result<Vec<SocketAddr>, ScanError> {
    if let Some(addr) = ip {
        return Ok(vec![SocketAddr::new(addr, port)]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean_host, port))
        .await
        .map_err(|e| ScanError::Dns(e.to_string()))?
        .collect();
    if addrs.is_empty() {
        return Err(ScanError::Dns(format!(
            "no addresses resolved for {clean_host}"
        )));
    }
    Ok(addrs)
}

fn extract_tls_info(
    conn: &rustls::CommonState,
    verify_error: Option<CertError>,
) -> Result<TlsOutcome, ScanError> {
    let version = match conn.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => TlsVersion::Tls13,
        Some(ProtocolVersion::TLSv1_2) => TlsVersion::Tls12,
        other => {
            return Ok(TlsOutcome::Incompatible(format!(
                "unsupported TLS version negotiated: {other:?}"
            )));
        }
    };

    let leaf = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| ScanError::Connect("server presented no leaf certificate".to_string()))?;

    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|e| ScanError::Connect(format!("failed to parse leaf certificate: {e}")))?;
    let validity = cert.validity();

    Ok(TlsOutcome::Handshake(TlsInfo {
        version,
        verify_error,
        not_before: validity.not_before.to_datetime(),
        not_after: validity.not_after.to_datetime(),
    }))
}

async fn handshake_once(
    addrs: &[SocketAddr],
    server_name: ServerName<'static>,
    config: ClientConfig,
    verify_error: Option<CertError>,
    timeout: Duration,
) -> Result<TlsOutcome, TlsErrorClass> {
    let stream = TcpStream::connect(addrs).await.map_err(|e| {
        if e.kind() == ErrorKind::TimedOut {
            TlsErrorClass::Network(ScanError::Timeout(timeout))
        } else {
            TlsErrorClass::Network(ScanError::Connect(e.to_string()))
        }
    })?;
    let connector = TlsConnector::from(Arc::new(config));
    let tls_stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| classify_tls_error(&e, timeout))?;

    let (_io, conn) = tls_stream.get_ref();
    extract_tls_info(conn, verify_error).map_err(TlsErrorClass::Network)
}

fn with_ip_sni_note(outcome: TlsOutcome, enable_sni: bool) -> TlsOutcome {
    match outcome {
        TlsOutcome::Incompatible(reason) if !enable_sni => {
            TlsOutcome::Incompatible(format!("{reason} (no SNI sent; IP target)"))
        }
        other => other,
    }
}

/// Probes a TLS server, verifying against `webpki-roots` and reading leaf certificate dates.
///
/// If strict certificate verification fails with a certificate error, retries once with an
/// unverified handshake solely to capture the negotiated TLS version and leaf validity dates.
pub async fn probe_tls(host: &str, port: u16, timeout: Duration) -> Result<TlsOutcome, ScanError> {
    init_crypto();
    let (clean_host, ip, server_name) = parse_target_host(host)?;
    let enable_sni = matches!(server_name, ServerName::DnsName(_));

    let fut = async {
        let addrs = resolve_addrs(&clean_host, ip, port).await?;
        let strict_cfg = build_strict_config(enable_sni)?;

        match handshake_once(&addrs, server_name.clone(), strict_cfg, None, timeout).await {
            Ok(outcome) => Ok(with_ip_sni_note(outcome, enable_sni)),
            Err(TlsErrorClass::Incompatible(reason)) => Ok(with_ip_sni_note(
                TlsOutcome::Incompatible(reason),
                enable_sni,
            )),
            Err(TlsErrorClass::Network(scan_err)) => Err(scan_err),
            Err(TlsErrorClass::Cert(cert_err)) => {
                let unverified_cfg = build_unverified_config(enable_sni)?;
                match handshake_once(&addrs, server_name, unverified_cfg, Some(cert_err), timeout)
                    .await
                {
                    Ok(outcome) => Ok(with_ip_sni_note(outcome, enable_sni)),
                    Err(TlsErrorClass::Incompatible(reason)) => Ok(with_ip_sni_note(
                        TlsOutcome::Incompatible(reason),
                        enable_sni,
                    )),
                    Err(TlsErrorClass::Network(scan_err)) => Err(scan_err),
                    Err(TlsErrorClass::Cert(other)) => Err(ScanError::Connect(format!(
                        "unexpected certificate error during unverified retry: {other:?}"
                    ))),
                }
            }
        }
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ScanError::Timeout(timeout))?
}

const MAX_REDIRECTS: usize = 5;
const MAX_SECURITY_TXT_BYTES: usize = 64 * 1024;

/// Passive HTTP/HTTPS fetcher that exposes every redirect hop without reading bodies.
#[derive(Debug, Clone)]
pub struct Fetcher {
    client: reqwest::Client,
    timeout: Duration,
}

fn is_dns_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("dns error")
        || lower.contains("failed to lookup address")
        || lower.contains("name or service not known")
        || lower.contains("nodename nor servname")
        || lower.contains("no such host")
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn same_host_and_port(a: &Url, b: &Url) -> bool {
    let host_a = a.host_str().map(str::to_ascii_lowercase);
    let host_b = b.host_str().map(str::to_ascii_lowercase);
    host_a.is_some() && host_a == host_b && a.port_or_known_default() == b.port_or_known_default()
}

pub(crate) fn strip_userinfo(url: &mut Url) {
    let _ = url.set_username("");
    let _ = url.set_password(None);
}

fn resolve_redirect(current: &Url, status: u16, location: Option<&str>) -> Option<Url> {
    if !is_redirect_status(status) {
        return None;
    }
    let mut next = current.join(location?.trim()).ok()?;
    strip_userinfo(&mut next);
    matches!(next.scheme(), "http" | "https").then_some(next)
}

fn extract_headers(headers: &reqwest::header::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

fn truncate_utf8_bytes(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s
}

impl Fetcher {
    /// Builds a passive HTTP client configured with manual redirects and the given timeout.
    pub fn new(timeout: Duration, accept_invalid_certs: bool) -> Result<Self, ScanError> {
        init_crypto();
        let user_agent = format!(
            "websec-audit/{} (+{})",
            env!("CARGO_PKG_VERSION"),
            env!("CARGO_PKG_REPOSITORY")
        );
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(timeout)
            .connect_timeout(timeout)
            .user_agent(user_agent)
            .danger_accept_invalid_certs(accept_invalid_certs)
            .build()
            .map_err(|e| ScanError::Http(e.to_string()))?;
        Ok(Self { client, timeout })
    }

    fn map_error(&self, err: reqwest::Error) -> ScanError {
        if err.is_timeout() {
            return ScanError::Timeout(self.timeout);
        }
        if err.is_connect() {
            let mut source: Option<&(dyn StdError + 'static)> = Some(&err);
            while let Some(cur) = source {
                if let Some(io_err) = cur.downcast_ref::<io::Error>()
                    && io_err.kind() == ErrorKind::TimedOut
                {
                    return ScanError::Timeout(self.timeout);
                }
                if is_dns_message(&cur.to_string()) {
                    return ScanError::Dns(err.to_string());
                }
                source = cur.source();
            }
            return ScanError::Connect(err.to_string());
        }
        ScanError::Http(err.to_string())
    }

    async fn send_get(
        &self,
        url: &Url,
        extra_headers: &[(&str, &str)],
    ) -> Result<reqwest::Response, ScanError> {
        let mut req = self.client.get(url.clone());
        for (name, value) in extra_headers {
            req = req.header(*name, *value);
        }
        req.send().await.map_err(|e| self.map_error(e))
    }

    async fn get_chain_inner(
        &self,
        mut url: Url,
        extra_headers: &[(&str, &str)],
        same_host_only: bool,
    ) -> Result<Vec<ResponseData>, ScanError> {
        strip_userinfo(&mut url);
        let start = url.clone();
        let mut current = url;
        let mut chain = Vec::new();

        for hop in 0..=MAX_REDIRECTS {
            let resp = match self.send_get(&current, extra_headers).await {
                Ok(r) => r,
                Err(_) if hop > 0 => return Ok(chain),
                Err(e) => return Err(e),
            };
            let status = resp.status().as_u16();
            let headers = extract_headers(resp.headers());
            let data = ResponseData::new(current.clone(), status, headers);
            let next = if hop < MAX_REDIRECTS {
                resolve_redirect(&current, status, data.header("location"))
                    .filter(|next_url| !same_host_only || same_host_and_port(&start, next_url))
            } else {
                None
            };
            chain.push(data);
            match next {
                Some(next_url) => current = next_url,
                None => break,
            }
        }

        Ok(chain)
    }

    /// Sends GET requests starting at `url`, manually following up to 5 HTTP/HTTPS redirects.
    ///
    /// Response bodies are never read. Non-HTTP(S) redirect targets terminate the chain safely,
    /// and errors on later hops (`hop > 0`) return the partial chain gathered so far.
    pub async fn get_chain(
        &self,
        url: Url,
        extra_headers: &[(&str, &str)],
    ) -> Result<Vec<ResponseData>, ScanError> {
        self.get_chain_inner(url, extra_headers, false).await
    }

    /// Like [`Fetcher::get_chain`], but stops before following any cross-host/port redirect.
    pub(crate) async fn get_same_host_chain(
        &self,
        url: Url,
        extra_headers: &[(&str, &str)],
    ) -> Result<Vec<ResponseData>, ScanError> {
        self.get_chain_inner(url, extra_headers, true).await
    }

    /// Fetches `/.well-known/security.txt` relative to `base`, capping the body at 64 KiB.
    ///
    /// Follows up to 5 same-host HTTP/HTTPS redirects. Returns `None` on cross-host redirects
    /// or any network or read failure.
    pub async fn security_txt(&self, base: &Url) -> Option<SecTxtResponse> {
        let mut current = base.join("/.well-known/security.txt").ok()?;
        strip_userinfo(&mut current);
        let start = current.clone();

        for hop in 0..=MAX_REDIRECTS {
            let mut resp = self.send_get(&current, &[]).await.ok()?;
            let status = resp.status().as_u16();
            let headers = extract_headers(resp.headers());
            let data = ResponseData::new(current.clone(), status, headers);

            if hop < MAX_REDIRECTS
                && let Some(next) = resolve_redirect(&current, status, data.header("location"))
            {
                if !same_host_and_port(&start, &next) {
                    return None;
                }
                current = next;
                continue;
            }

            let content_type = data.header("content-type").map(str::to_string);
            let mut buf = Vec::new();
            while let Some(chunk) = resp.chunk().await.ok()? {
                let remaining = MAX_SECURITY_TXT_BYTES.saturating_sub(buf.len());
                if remaining == 0 {
                    break;
                }
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
                if buf.len() >= MAX_SECURITY_TXT_BYTES {
                    break;
                }
            }

            let body = truncate_utf8_bytes(
                String::from_utf8_lossy(&buf).into_owned(),
                MAX_SECURITY_TXT_BYTES,
            );
            return Some(SecTxtResponse {
                url: current,
                status,
                content_type,
                body,
            });
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::PeerIncompatible;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn classify_peer_incompatible_is_incompatible() {
        let err = io::Error::new(
            ErrorKind::InvalidData,
            RustlsError::PeerIncompatible(PeerIncompatible::Tls12NotOfferedOrEnabled),
        );
        assert!(matches!(
            classify_tls_error(&err, TEST_TIMEOUT),
            TlsErrorClass::Incompatible(_)
        ));
    }

    #[test]
    fn classify_alert_protocol_version_is_incompatible() {
        let err = io::Error::new(
            ErrorKind::InvalidData,
            RustlsError::AlertReceived(AlertDescription::ProtocolVersion),
        );
        assert!(matches!(
            classify_tls_error(&err, TEST_TIMEOUT),
            TlsErrorClass::Incompatible(_)
        ));
    }

    #[test]
    fn classify_alert_handshake_failure_is_incompatible() {
        let err = io::Error::new(
            ErrorKind::InvalidData,
            RustlsError::AlertReceived(AlertDescription::HandshakeFailure),
        );
        assert!(matches!(
            classify_tls_error(&err, TEST_TIMEOUT),
            TlsErrorClass::Incompatible(_)
        ));
    }

    #[test]
    fn classify_expired_cert_is_cert_expired() {
        let err = io::Error::new(
            ErrorKind::InvalidData,
            RustlsError::InvalidCertificate(CertificateError::Expired),
        );
        assert!(matches!(
            classify_tls_error(&err, TEST_TIMEOUT),
            TlsErrorClass::Cert(CertError::Expired)
        ));
    }

    #[test]
    fn classify_unknown_issuer() {
        let err = io::Error::new(
            ErrorKind::InvalidData,
            RustlsError::InvalidCertificate(CertificateError::UnknownIssuer),
        );
        assert!(matches!(
            classify_tls_error(&err, TEST_TIMEOUT),
            TlsErrorClass::Cert(CertError::UnknownIssuer)
        ));
    }

    #[test]
    fn classify_io_error_is_scan_error() {
        let err = io::Error::new(ErrorKind::ConnectionRefused, "connection refused");
        assert!(matches!(
            classify_tls_error(&err, TEST_TIMEOUT),
            TlsErrorClass::Network(ScanError::Connect(_))
        ));
    }

    #[test]
    fn classify_timeout_is_scan_error() {
        let timeout = Duration::from_secs(7);
        let err = io::Error::new(ErrorKind::TimedOut, "timed out");
        assert!(matches!(
            classify_tls_error(&err, timeout),
            TlsErrorClass::Network(ScanError::Timeout(d)) if d == timeout
        ));
    }

    #[test]
    fn redirect_with_userinfo_is_stripped() {
        let base = Url::parse("https://host.example/start").expect("valid base URL");
        let abs = resolve_redirect(&base, 302, Some("https://a:b@host.example/next"))
            .expect("redirect should resolve");
        assert_eq!(abs.username(), "");
        assert_eq!(abs.password(), None);
        assert_eq!(abs.as_str(), "https://host.example/next");

        let base_with_auth = Url::parse("https://u:p@host.example/start").expect("valid URL");
        let rel = resolve_redirect(&base_with_auth, 302, Some("/login"))
            .expect("relative redirect should resolve");
        assert_eq!(rel.username(), "");
        assert_eq!(rel.password(), None);
        assert_eq!(rel.as_str(), "https://host.example/login");
    }
}
