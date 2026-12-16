//! Network layer: HTTP fetching and TLS probing.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Once};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError,
    ProtocolVersion, RootCertStore, SignatureScheme,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::checks::tls::{CertError, TlsInfo, TlsVersion};
use crate::error::ScanError;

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
pub(crate) fn classify_tls_error(e: &io::Error) -> TlsErrorClass {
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
        TlsErrorClass::Network(ScanError::Timeout(Duration::ZERO))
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
) -> Result<TlsOutcome, TlsErrorClass> {
    let stream = TcpStream::connect(addrs)
        .await
        .map_err(|e| TlsErrorClass::Network(ScanError::Connect(e.to_string())))?;
    let connector = TlsConnector::from(Arc::new(config));
    let tls_stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| classify_tls_error(&e))?;

    let (_io, conn) = tls_stream.get_ref();
    extract_tls_info(conn, verify_error).map_err(TlsErrorClass::Network)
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

        match handshake_once(&addrs, server_name.clone(), strict_cfg, None).await {
            Ok(outcome) => Ok(outcome),
            Err(TlsErrorClass::Incompatible(reason)) => Ok(TlsOutcome::Incompatible(reason)),
            Err(TlsErrorClass::Network(scan_err)) => Err(scan_err),
            Err(TlsErrorClass::Cert(cert_err)) => {
                let unverified_cfg = build_unverified_config(enable_sni)?;
                match handshake_once(&addrs, server_name, unverified_cfg, Some(cert_err)).await {
                    Ok(outcome) => Ok(outcome),
                    Err(TlsErrorClass::Incompatible(reason)) => {
                        Ok(TlsOutcome::Incompatible(reason))
                    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::PeerIncompatible;

    #[test]
    fn classify_peer_incompatible_is_incompatible() {
        let err = io::Error::new(
            ErrorKind::InvalidData,
            RustlsError::PeerIncompatible(PeerIncompatible::Tls12NotOfferedOrEnabled),
        );
        assert!(matches!(
            classify_tls_error(&err),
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
            classify_tls_error(&err),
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
            classify_tls_error(&err),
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
            classify_tls_error(&err),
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
            classify_tls_error(&err),
            TlsErrorClass::Cert(CertError::UnknownIssuer)
        ));
    }

    #[test]
    fn classify_io_error_is_scan_error() {
        let err = io::Error::new(ErrorKind::ConnectionRefused, "connection refused");
        assert!(matches!(
            classify_tls_error(&err),
            TlsErrorClass::Network(ScanError::Connect(_))
        ));
    }

    #[test]
    fn classify_timeout_is_scan_error() {
        let err = io::Error::new(ErrorKind::TimedOut, "timed out");
        assert!(matches!(
            classify_tls_error(&err),
            TlsErrorClass::Network(ScanError::Timeout(_))
        ));
    }
}
