mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use websec_audit::model::Severity;
use websec_audit::net::Fetcher;
use websec_audit::scan::{ScanOptions, scan};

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

#[tokio::test]
async fn good_config_server_has_no_medium_or_higher() {
    let app = Router::new()
        .route(
            "/",
            get(|| async {
                let mut resp = (StatusCode::OK, "ok").into_response();
                let h = resp.headers_mut();
                h.insert(
                    "strict-transport-security",
                    HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"),
                );
                h.insert(
                    "content-security-policy",
                    HeaderValue::from_static(
                        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
                    ),
                );
                h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
                h.insert("referrer-policy", HeaderValue::from_static("strict-origin-when-cross-origin"));
                h.insert("permissions-policy", HeaderValue::from_static("geolocation=()"));
                h.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
                h.insert("cross-origin-embedder-policy", HeaderValue::from_static("require-corp"));
                h.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
                h.insert(
                    header::SET_COOKIE,
                    HeaderValue::from_static("__Host-sid=abc; Secure; HttpOnly; SameSite=Strict; Path=/"),
                );
                resp
            }),
        )
        .route(
            "/.well-known/security.txt",
            get(|| async {
                let mut resp = (
                    StatusCode::OK,
                    "Contact: mailto:security@t.test\nExpires: 2030-01-01T00:00:00Z\n",
                )
                    .into_response();
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                resp
            }),
        );

    let (_addr, base, server) = common::spawn_https_server(app).await;
    // Local rcgen certificate is untrusted by webpki-roots; ignore WSA-TLS-003 in this hermetic test.
    let opts = ScanOptions {
        timeout: Duration::from_secs(5),
        ignore: vec!["WSA-TLS-003".to_string()],
        now: None,
    };
    let report = scan(base.as_str(), &opts).await;

    assert_eq!(report.error, None);
    assert_eq!(report.final_url.as_deref(), Some(base.as_str()));
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.severity < Severity::Medium),
        "unexpected medium+ findings: {:?}",
        report.findings
    );
    assert!(
        report.findings.is_empty(),
        "expected 0 findings, got {:?}",
        report.findings
    );

    server.abort();
}

#[tokio::test]
async fn bad_config_server_reports_expected_rules() {
    let app = Router::new().route(
        "/",
        get(|req: Request| async move {
            let mut resp = (StatusCode::OK, "bad").into_response();
            let h = resp.headers_mut();
            h.insert("server", HeaderValue::from_static("Apache/2.4.58"));
            h.insert("x-powered-by", HeaderValue::from_static("PHP/8.2"));
            h.insert(header::SET_COOKIE, HeaderValue::from_static("sid=123"));
            if let Some(origin) = req.headers().get("origin").cloned() {
                h.insert("access-control-allow-origin", origin);
                h.insert(
                    "access-control-allow-credentials",
                    HeaderValue::from_static("true"),
                );
            }
            resp
        }),
    );

    let (_addr, base, server) = common::spawn_https_server(app).await;
    let opts = ScanOptions {
        timeout: Duration::from_secs(5),
        ignore: Vec::new(),
        now: None,
    };
    let report = scan(base.as_str(), &opts).await;

    assert_eq!(report.error, None);
    assert_eq!(report.final_url.as_deref(), Some(base.as_str()));

    let actual_ids: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id).collect();
    let expected_ids: BTreeSet<&str> = [
        "WSA-TLS-003",
        "WSA-CORS-001",
        "WSA-CORS-003",
        "WSA-HSTS-001",
        "WSA-CSP-001",
        "WSA-HDR-002",
        "WSA-COOKIE-001",
        "WSA-COOKIE-002",
        "WSA-HDR-001",
        "WSA-HDR-004",
        "WSA-LEAK-001",
        "WSA-LEAK-002",
        "WSA-SECTXT-001",
        "WSA-HDR-006",
        "WSA-HDR-007",
        "WSA-HDR-008",
        "WSA-HDR-009",
        "WSA-COOKIE-003",
    ]
    .into_iter()
    .collect();

    assert_eq!(actual_ids, expected_ids);

    server.abort();
}

#[tokio::test]
async fn hsts_checked_on_every_https_hop() {
    let app = Router::new()
        .route(
            "/apex",
            get(|| async { redirect_response(StatusCode::MOVED_PERMANENTLY, "/www", None) }),
        )
        .route(
            "/www",
            get(|| async {
                let mut resp = (StatusCode::OK, "www").into_response();
                resp.headers_mut().insert(
                    "strict-transport-security",
                    HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"),
                );
                resp
            }),
        );

    let (_addr, base, server) = common::spawn_https_server(app).await;
    let apex_url = base.join("apex").expect("valid apex url");
    let opts = ScanOptions {
        timeout: Duration::from_secs(5),
        ignore: Vec::new(),
        now: None,
    };
    let report = scan(apex_url.as_str(), &opts).await;

    assert_eq!(report.error, None);
    let hsts = report
        .findings
        .iter()
        .find(|f| f.rule_id == "WSA-HSTS-001")
        .expect("expected WSA-HSTS-001 from apex hop");
    assert!(
        hsts.detail.contains("/apex"),
        "expected detail to name apex hop, got: {}",
        hsts.detail
    );

    server.abort();
}

#[tokio::test]
async fn duplicate_cookie_across_hops_reported_once() {
    let app = Router::new()
        .route(
            "/hop1",
            get(|| async { redirect_response(StatusCode::FOUND, "/hop2", Some("sid=1")) }),
        )
        .route(
            "/hop2",
            get(|| async {
                let mut resp = (StatusCode::OK, "done").into_response();
                resp.headers_mut()
                    .insert(header::SET_COOKIE, HeaderValue::from_static("sid=1"));
                resp
            }),
        );

    let (_addr, base, server) = common::spawn_https_server(app).await;
    let start_url = base.join("hop1").expect("valid hop1 url");
    let opts = ScanOptions {
        timeout: Duration::from_secs(5),
        ignore: Vec::new(),
        now: None,
    };
    let report = scan(start_url.as_str(), &opts).await;

    assert_eq!(report.error, None);
    for rule_id in ["WSA-COOKIE-001", "WSA-COOKIE-002", "WSA-COOKIE-003"] {
        let count = report
            .findings
            .iter()
            .filter(|f| f.rule_id == rule_id && f.key == "sid")
            .count();
        assert_eq!(
            count, 1,
            "expected exactly 1 {rule_id} finding for cookie 'sid', got {count}"
        );
    }

    server.abort();
}
