mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use websec_audit::net::Fetcher;

fn redirect_response(status: StatusCode, location: &str, cookie: Option<&str>) -> Response {
    let mut resp = (status, "").into_response();
    resp.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(location).expect("valid header value"),
    );
    if let Some(c) = cookie {
        resp.headers_mut().insert(
            header::SET_COOKIE,
            HeaderValue::from_str(c).expect("valid cookie header"),
        );
    }
    resp
}

#[tokio::test]
async fn follows_redirects_and_keeps_every_hop() {
    let app = Router::new()
        .route(
            "/start",
            get(|| async { redirect_response(StatusCode::FOUND, "/mid", Some("a=1; Secure")) }),
        )
        .route(
            "/mid",
            get(|| async {
                redirect_response(StatusCode::MOVED_PERMANENTLY, "/end", Some("b=2; HttpOnly"))
            }),
        )
        .route(
            "/end",
            get(|| async {
                let mut resp = (StatusCode::OK, "done").into_response();
                resp.headers_mut()
                    .insert("x-final", HeaderValue::from_static("yes"));
                resp
            }),
        );

    let (_addr, base, server) = common::spawn_http_server(app).await;
    let fetcher = Fetcher::new(Duration::from_secs(5), false).expect("build fetcher");
    let hops = fetcher
        .get_chain(base.join("start").expect("url"), &[])
        .await
        .expect("get_chain should succeed");

    assert_eq!(hops.len(), 3);
    assert_eq!(hops[0].status, 302);
    assert_eq!(hops[0].url.path(), "/start");
    assert_eq!(hops[0].header("set-cookie"), Some("a=1; Secure"));

    assert_eq!(hops[1].status, 301);
    assert_eq!(hops[1].url.path(), "/mid");
    assert_eq!(hops[1].header("set-cookie"), Some("b=2; HttpOnly"));

    assert_eq!(hops[2].status, 200);
    assert_eq!(hops[2].url.path(), "/end");
    assert_eq!(hops[2].header("x-final"), Some("yes"));

    server.abort();
}

#[tokio::test]
async fn stops_after_five_redirects() {
    let visited = Arc::new(Mutex::new(Vec::<usize>::new()));
    let visited_clone = Arc::clone(&visited);

    let app = Router::new().route(
        "/hop/{n}",
        get(move |Path(n): Path<usize>| {
            let visited = Arc::clone(&visited_clone);
            async move {
                visited.lock().expect("visited mutex").push(n);
                if n < 10 {
                    redirect_response(StatusCode::FOUND, &format!("/hop/{}", n + 1), None)
                } else {
                    (StatusCode::OK, "end").into_response()
                }
            }
        }),
    );

    let (_addr, base, server) = common::spawn_http_server(app).await;
    let fetcher = Fetcher::new(Duration::from_secs(5), false).expect("build fetcher");
    let hops = fetcher
        .get_chain(base.join("hop/0").expect("url"), &[])
        .await
        .expect("get_chain should succeed");

    assert_eq!(hops.len(), 6);
    assert_eq!(hops[0].url.path(), "/hop/0");
    assert_eq!(hops[5].url.path(), "/hop/5");

    let recorded = visited.lock().expect("visited mutex").clone();
    assert_eq!(recorded, vec![0, 1, 2, 3, 4, 5]);

    server.abort();
}

#[tokio::test]
async fn refuses_non_http_redirect() {
    let app = Router::new().route(
        "/evil",
        get(|| async { redirect_response(StatusCode::FOUND, "file:///etc/passwd", None) }),
    );

    let (_addr, base, server) = common::spawn_http_server(app).await;
    let fetcher = Fetcher::new(Duration::from_secs(5), false).expect("build fetcher");
    let hops = fetcher
        .get_chain(base.join("evil").expect("url"), &[])
        .await
        .expect("get_chain should stop safely without error");

    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].status, 302);
    assert_eq!(hops[0].header("location"), Some("file:///etc/passwd"));

    server.abort();
}

#[tokio::test]
async fn security_txt_capped_at_64k() {
    let payload = format!(
        "Contact: mailto:security@t.test\nExpires: 2028-01-01T00:00:00Z\n# {}",
        "a".repeat(1024 * 1024)
    );
    let payload = Arc::new(payload);
    let payload_clone = Arc::clone(&payload);

    let app = Router::new().route(
        "/.well-known/security.txt",
        get(move || {
            let body = Arc::clone(&payload_clone);
            async move {
                let mut resp = (StatusCode::OK, (*body).clone()).into_response();
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                resp
            }
        }),
    );

    let (_addr, base, server) = common::spawn_http_server(app).await;
    let fetcher = Fetcher::new(Duration::from_secs(5), false).expect("build fetcher");
    let sec_txt = fetcher
        .security_txt(&base)
        .await
        .expect("security_txt should return Some");

    assert_eq!(sec_txt.status, 200);
    assert!(
        sec_txt.body.len() <= 65_536,
        "body length {} exceeded 64 KiB cap",
        sec_txt.body.len()
    );
    assert_eq!(sec_txt.body.len(), 65_536);
    assert!(sec_txt.body.starts_with("Contact: mailto:security@t.test"));

    server.abort();
}

#[tokio::test]
async fn user_agent_is_identifiable() {
    let seen_ua = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen_ua);

    let app = Router::new().route(
        "/",
        get(move |req: Request| {
            let seen = Arc::clone(&seen_clone);
            async move {
                if let Some(ua) = req
                    .headers()
                    .get(header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                {
                    seen.lock().expect("ua mutex").push(ua.to_string());
                }
                StatusCode::OK
            }
        }),
    );

    let (_addr, base, server) = common::spawn_http_server(app).await;
    let fetcher = Fetcher::new(Duration::from_secs(5), false).expect("build fetcher");
    fetcher
        .get_chain(base, &[])
        .await
        .expect("get_chain should succeed");

    let recorded = seen_ua.lock().expect("ua mutex").clone();
    assert_eq!(recorded.len(), 1);
    assert!(
        recorded[0].starts_with("websec-audit/"),
        "unexpected UA: {}",
        recorded[0]
    );
    assert!(
        recorded[0].contains(env!("CARGO_PKG_REPOSITORY")),
        "UA missing repo URL: {}",
        recorded[0]
    );

    server.abort();
}

#[tokio::test]
async fn only_get_requests_sent() {
    let methods = Arc::new(Mutex::new(Vec::<String>::new()));
    let methods_clone = Arc::clone(&methods);

    let record_method = middleware::from_fn(move |req: Request, next: Next| {
        let methods = Arc::clone(&methods_clone);
        async move {
            methods
                .lock()
                .expect("methods mutex")
                .push(req.method().as_str().to_string());
            next.run(req).await
        }
    });

    let app = Router::new()
        .route(
            "/",
            get(|| async { redirect_response(StatusCode::FOUND, "/next", None) }),
        )
        .route("/next", get(|| async { StatusCode::OK }))
        .route(
            "/.well-known/security.txt",
            get(|| async { (StatusCode::NOT_FOUND, "") }),
        )
        .layer(record_method);

    let (_addr, base, server) = common::spawn_http_server(app).await;
    let fetcher = Fetcher::new(Duration::from_secs(5), false).expect("build fetcher");
    fetcher
        .get_chain(base.clone(), &[])
        .await
        .expect("get_chain should succeed");
    let _ = fetcher.security_txt(&base).await;

    let recorded = methods.lock().expect("methods mutex").clone();
    assert_eq!(recorded.len(), 3);
    assert!(recorded.iter().all(|m| m == "GET"));

    server.abort();
}
