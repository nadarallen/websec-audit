use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use rcgen::{CertificateParams, KeyPair};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::PrivateKeyDer;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use url::Url;

use websec_audit::net::init_crypto;

pub async fn spawn_http_server(app: Router) -> (SocketAddr, Url, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local HTTP test listener");
    let addr = listener.local_addr().expect("local_addr");
    let base_url =
        Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).expect("valid base URL");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, base_url, handle)
}

struct TlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.listener.accept().await {
                Ok((stream, addr)) => {
                    if let Ok(tls) = self.acceptor.accept(stream).await {
                        return (tls, addr);
                    }
                }
                Err(_) => tokio::task::yield_now().await,
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

pub async fn spawn_https_server(app: Router) -> (SocketAddr, Url, JoinHandle<()>) {
    init_crypto();
    let now = OffsetDateTime::now_utc();
    let key_pair = KeyPair::generate().expect("generate rcgen key pair");
    let mut params = CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])
        .expect("valid SANs");
    params.not_before = now - TimeDuration::days(1);
    params.not_after = now + TimeDuration::days(30);
    let cert = params.self_signed(&key_pair).expect("self-sign cert");
    let key = PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());

    let provider = CryptoProvider::get_default()
        .expect("crypto provider initialized")
        .clone();
    let cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .expect("valid test server cert"),
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local HTTPS test listener");
    let addr = listener.local_addr().expect("local_addr");
    let base_url =
        Url::parse(&format!("https://127.0.0.1:{}/", addr.port())).expect("valid base URL");
    let tls_listener = TlsListener {
        listener,
        acceptor: TlsAcceptor::from(cfg),
    };
    let handle = tokio::spawn(async move {
        let _ = axum::serve(tls_listener, app).await;
    });
    (addr, base_url, handle)
}
