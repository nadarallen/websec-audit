use std::net::SocketAddr;

use axum::Router;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use url::Url;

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
