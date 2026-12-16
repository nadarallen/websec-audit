use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{CertificateParams, KeyPair};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::PrivateKeyDer;
use rustls::server::Acceptor;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::LazyConfigAcceptor;

use websec_audit::checks::tls::{CertError, TlsVersion};
use websec_audit::net::{TlsOutcome, init_crypto, probe_tls};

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

async fn spawn_tls_server(
    bind_addr: &str,
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> (SocketAddr, Arc<Mutex<Vec<Option<String>>>>, JoinHandle<()>) {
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
    let listener = TcpListener::bind(bind_addr)
        .await
        .expect("bind local TLS listener");
    let addr = listener.local_addr().expect("local_addr");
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

    (addr, observed_snis, handle)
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

    let (addr_v6, snis_v6, server_v6) = spawn_tls_server("[::1]:0", certs, key).await;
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
