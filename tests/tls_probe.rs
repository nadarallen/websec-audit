use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{CertificateParams, KeyPair};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::PrivateKeyDer;
use rustls::server::Acceptor;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::LazyConfigAcceptor;

use websec_audit::checks::tls::{CertError, TlsVersion};
use websec_audit::model::Severity;
use websec_audit::net::{TlsOutcome, init_crypto, probe_tls};
use websec_audit::scan::{ScanOptions, scan};

fn make_cert(
    sans: Vec<String>,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
) -> (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let key_pair = KeyPair::generate().expect("generate rcgen key pair");
    let mut params = CertificateParams::new(sans).expect("valid SANs");
    params.not_before = not_before;
    params.not_after = not_after;
    let cert = params.self_signed(&key_pair).expect("self-sign cert");
    let key = PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());
    (vec![cert.der().clone()], key)
}

async fn try_spawn_tls_server(
    bind_addr: &str,
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> io::Result<(SocketAddr, Arc<Mutex<Vec<Option<String>>>>, JoinHandle<()>)> {
    init_crypto();
    let provider = CryptoProvider::get_default()
        .expect("crypto provider initialized")
        .clone();
    let cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe TLS versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("valid test server cert"),
    );
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    let observed_snis = Arc::new(Mutex::new(Vec::new()));
    let snis_clone = Arc::clone(&observed_snis);

    let handle = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let cfg = Arc::clone(&cfg);
            let snis = Arc::clone(&snis_clone);
            tokio::spawn(async move {
                let acceptor = LazyConfigAcceptor::new(Acceptor::default(), stream);
                if let Ok(start) = acceptor.await {
                    let sni = start.client_hello().server_name().map(str::to_string);
                    snis.lock().expect("sni mutex").push(sni);
                    let _ = start.into_stream(cfg).await;
                }
            });
        }
    });

    Ok((addr, observed_snis, handle))
}

async fn spawn_tls_server(
    bind_addr: &str,
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> (SocketAddr, Arc<Mutex<Vec<Option<String>>>>, JoinHandle<()>) {
    try_spawn_tls_server(bind_addr, certs, key)
        .await
        .expect("bind local TLS listener")
}

#[tokio::test]
async fn self_signed_is_untrusted() {
    let now = OffsetDateTime::now_utc();
    let (certs, key) = make_cert(
        vec!["localhost".to_string(), "127.0.0.1".to_string()],
        now - TimeDuration::days(1),
        now + TimeDuration::days(30),
    );
    let (addr, _snis, server) = spawn_tls_server("127.0.0.1:0", certs, key).await;

    let outcome = probe_tls("localhost", addr.port(), Duration::from_secs(5))
        .await
        .expect("probe should succeed via unverified retry");

    match outcome {
        TlsOutcome::Handshake(info) => {
            assert_eq!(info.verify_error, Some(CertError::UnknownIssuer));
        }
        other => panic!("expected Handshake, got {other:?}"),
    }

    server.abort();
}

#[tokio::test]
async fn expired_cert_detected() {
    let now = OffsetDateTime::now_utc();
    let (certs, key) = make_cert(
        vec!["localhost".to_string()],
        now - TimeDuration::days(90),
        now - TimeDuration::days(2),
    );
    let (addr, _snis, server) = spawn_tls_server("127.0.0.1:0", certs, key).await;

    let outcome = probe_tls("127.0.0.1", addr.port(), Duration::from_secs(5))
        .await
        .expect("probe should succeed via unverified retry");

    match outcome {
        TlsOutcome::Handshake(info) => {
            assert_eq!(info.verify_error, Some(CertError::Expired));
            assert!(info.not_after < now);
        }
        other => panic!("expected Handshake, got {other:?}"),
    }

    server.abort();
}

#[tokio::test]
async fn short_lived_cert_dates_read() {
    let now = OffsetDateTime::now_utc();
    let expected_nb = now - TimeDuration::days(2);
    let expected_na = now + TimeDuration::days(4);
    let (certs, key) = make_cert(vec!["localhost".to_string()], expected_nb, expected_na);
    let (addr, _snis, server) = spawn_tls_server("127.0.0.1:0", certs, key).await;

    let outcome = probe_tls("localhost", addr.port(), Duration::from_secs(5))
        .await
        .expect("probe should succeed");

    match outcome {
        TlsOutcome::Handshake(info) => {
            assert!((info.not_before - expected_nb).abs() <= TimeDuration::seconds(1));
            assert!((info.not_after - expected_na).abs() <= TimeDuration::seconds(1));
        }
        other => panic!("expected Handshake, got {other:?}"),
    }

    server.abort();
}

#[tokio::test]
async fn tls13_negotiated_by_default() {
    let now = OffsetDateTime::now_utc();
    let (certs, key) = make_cert(
        vec!["localhost".to_string()],
        now - TimeDuration::days(1),
        now + TimeDuration::days(30),
    );
    let (addr, _snis, server) = spawn_tls_server("127.0.0.1:0", certs, key).await;

    let outcome = probe_tls("localhost", addr.port(), Duration::from_secs(5))
        .await
        .expect("probe should succeed");

    match outcome {
        TlsOutcome::Handshake(info) => {
            assert_eq!(info.version, TlsVersion::Tls13);
        }
        other => panic!("expected Handshake, got {other:?}"),
    }

    server.abort();
}

#[tokio::test]
async fn ip_literal_sends_no_sni_and_ipv6_works() {
    let now = OffsetDateTime::now_utc();
    let (certs, key) = make_cert(
        vec!["127.0.0.1".to_string(), "::1".to_string()],
        now - TimeDuration::days(1),
        now + TimeDuration::days(30),
    );

    let (addr_v4, snis_v4, server_v4) =
        spawn_tls_server("127.0.0.1:0", certs.clone(), key.clone_key()).await;
    let outcome_v4 = probe_tls("127.0.0.1", addr_v4.port(), Duration::from_secs(5))
        .await
        .expect("IPv4 probe should succeed on non-default port");
    assert!(matches!(outcome_v4, TlsOutcome::Handshake(_)));
    let recorded_v4 = snis_v4.lock().expect("sni mutex").clone();
    assert!(!recorded_v4.is_empty());
    assert!(recorded_v4.iter().all(Option::is_none));
    server_v4.abort();

    let (addr_v6, snis_v6, server_v6) = match try_spawn_tls_server("[::1]:0", certs, key).await {
        Ok(server) => server,
        Err(e) => {
            eprintln!("skipping IPv6 SNI test (cannot bind [::1]:0: {e})");
            return;
        }
    };
    let outcome_v6 = probe_tls("[::1]", addr_v6.port(), Duration::from_secs(5))
        .await
        .expect("bracketed IPv6 literal probe should succeed");
    assert!(matches!(outcome_v6, TlsOutcome::Handshake(_)));

    let outcome_v6_unbracketed = probe_tls("::1", addr_v6.port(), Duration::from_secs(5))
        .await
        .expect("unbracketed IPv6 literal probe should succeed");
    assert!(matches!(outcome_v6_unbracketed, TlsOutcome::Handshake(_)));

    let recorded_v6 = snis_v6.lock().expect("sni mutex").clone();
    assert!(!recorded_v6.is_empty());
    assert!(recorded_v6.iter().all(Option::is_none));
    server_v6.abort();
}

#[tokio::test]
async fn incompatible_server_yields_tls006_not_error() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock TLS alert listener");
    let addr = listener.local_addr().expect("local_addr");
    let connections = Arc::new(AtomicUsize::new(0));
    let connections_clone = Arc::clone(&connections);

    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            connections_clone.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            // TLS fatal alert: ContentType=Alert(0x15), TLS 1.2(0x0303), len=2, Fatal(0x02), protocol_version(0x46)
            let _ = stream
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                .await;
            let _ = stream.shutdown().await;
        }
    });

    // Direct probe check on DNS host ("localhost") vs IP literal ("127.0.0.1")
    let ip_outcome = probe_tls("127.0.0.1", addr.port(), Duration::from_secs(5))
        .await
        .expect("probe_tls should classify protocol_version alert as Incompatible");
    match ip_outcome {
        TlsOutcome::Incompatible(reason) => {
            assert!(reason.contains("ProtocolVersion"), "reason: {reason}");
            assert!(
                reason.contains("no SNI sent"),
                "expected IP target note in reason, got: {reason}"
            );
        }
        other => panic!("expected Incompatible, got {other:?}"),
    }

    // Full scan check: emits WSA-TLS-006, error == None, and makes no HTTP requests after TLS fails.
    connections.store(0, Ordering::SeqCst);
    let target = format!("https://127.0.0.1:{}/", addr.port());
    let report = scan(&target, &ScanOptions::default()).await;

    assert_eq!(report.error, None);
    assert_eq!(report.final_url, None);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule_id, "WSA-TLS-006");
    assert_eq!(report.findings[0].severity, Severity::High);
    assert!(report.findings[0].detail.contains("ProtocolVersion"));
    assert!(report.findings[0].detail.contains("no SNI sent"));
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "scan must not make HTTP requests after TLS incompatibility"
    );

    server.abort();
}

#[tokio::test]
async fn connection_refused_is_error() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local_addr");
    drop(listener);

    let target = format!("https://127.0.0.1:{}/", addr.port());
    let report = scan(&target, &ScanOptions::default()).await;

    assert!(report.error.is_some());
    assert!(report.final_url.is_none());
    assert!(report.findings.is_empty());
}

#[tokio::test]
async fn dns_failure_is_error() {
    let opts = ScanOptions {
        timeout: Duration::from_secs(2),
        ignore: Vec::new(),
        now: None,
    };
    let report = scan("https://nonexistent.invalid/", &opts).await;

    assert!(report.error.is_some());
    assert!(report.final_url.is_none());
    assert!(report.findings.is_empty());
}
