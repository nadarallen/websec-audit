mod common;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tokio::net::TcpListener;

use websec_audit::model::Severity;
use websec_audit::net::Fetcher;
use websec_audit::scan::{ScanOptions, probe_http_redirect_at, scan};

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

#[tokio::test]
async fn cors_probe_stays_on_original_host() {
    let saw_origin = Arc::new(AtomicBool::new(false));
    let saw_origin_clone = Arc::clone(&saw_origin);
    let saw_sectxt = Arc::new(AtomicBool::new(false));
    let saw_sectxt_clone = Arc::clone(&saw_sectxt);

    let app_b = Router::new()
        .route(
            "/",
            get(move |req: Request| {
                let saw_origin = Arc::clone(&saw_origin_clone);
                async move {
                    let mut resp = (StatusCode::OK, "b").into_response();
                    if let Some(origin) = req.headers().get("origin").cloned() {
                        saw_origin.store(true, Ordering::SeqCst);
                        let h = resp.headers_mut();
                        h.insert("access-control-allow-origin", origin);
                        h.insert(
                            "access-control-allow-credentials",
                            HeaderValue::from_static("true"),
                        );
                    }
                    resp
                }
            }),
        )
        .route(
            "/security.txt",
            get(move || {
                let saw_sectxt = Arc::clone(&saw_sectxt_clone);
                async move {
                    saw_sectxt.store(true, Ordering::SeqCst);
                    let mut resp = (
                        StatusCode::OK,
                        "Contact: mailto:security@t.test\nExpires: 2030-01-01T00:00:00Z\n",
                    )
                        .into_response();
                    resp.headers_mut()
                        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                    resp
                }
            }),
        );

    let (addr_b, _base_b, server_b) = common::spawn_http_server(app_b).await;
    let target_b = format!("http://localhost:{}/", addr_b.port());
    let sectxt_b = format!("http://localhost:{}/security.txt", addr_b.port());

    let app_a = Router::new()
        .route(
            "/",
            get(move || {
                let target = target_b.clone();
                async move { redirect_response(StatusCode::FOUND, &target, None) }
            }),
        )
        .route(
            "/.well-known/security.txt",
            get(move || {
                let target = sectxt_b.clone();
                async move { redirect_response(StatusCode::FOUND, &target, None) }
            }),
        );

    let (_addr_a, base_a, server_a) = common::spawn_http_server(app_a).await;
    let opts = ScanOptions {
        timeout: Duration::from_secs(5),
        ignore: Vec::new(),
        now: None,
    };
    let report = scan(base_a.as_str(), &opts).await;

    assert_eq!(report.error, None);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("WSA-CORS")),
        "unexpected CORS findings: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "WSA-SECTXT-001"),
        "expected WSA-SECTXT-001 when security.txt redirects cross-host"
    );
    assert!(
        !saw_origin.load(Ordering::SeqCst),
        "CORS probe must not follow cross-host redirects"
    );
    assert!(
        !saw_sectxt.load(Ordering::SeqCst),
        "security.txt probe must not follow cross-host redirects"
    );

    server_a.abort();
    server_b.abort();
}

#[tokio::test]
async fn redirect_to_unreachable_host_keeps_partial_chain() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let closed_port = listener.local_addr().expect("local_addr").port();
    drop(listener);

    let closed_target = format!("http://127.0.0.1:{closed_port}/");
    let closed_for_http = closed_target.clone();
    let app_http = Router::new().route(
        "/",
        get(move || {
            let target = closed_for_http.clone();
            async move { redirect_response(StatusCode::FOUND, &target, None) }
        }),
    );

    let (_addr, base, server) = common::spawn_http_server(app_http).await;
    let fetcher = Fetcher::new(Duration::from_secs(5), false).expect("build fetcher");
    let chain = fetcher
        .get_chain(base.clone(), &[])
        .await
        .expect("partial chain should be returned as Ok");
    assert_eq!(chain.len(), 1);
    assert_eq!(chain[0].status, 302);

    let opts = ScanOptions {
        timeout: Duration::from_secs(5),
        ignore: Vec::new(),
        now: None,
    };
    let report = scan(base.as_str(), &opts).await;
    assert_eq!(report.error, None);
    assert_eq!(report.final_url.as_deref(), Some(base.as_str()));
    assert!(
        report.findings.iter().any(|f| f.rule_id == "WSA-CSP-001"),
        "expected findings from hop 0"
    );
    server.abort();

    // HTTPS target redirecting to an unreachable host keeps TLS findings too.
    let app_https = Router::new().route(
        "/",
        get(move || {
            let target = closed_target.clone();
            async move { redirect_response(StatusCode::MOVED_PERMANENTLY, &target, None) }
        }),
    );
    let (_addr_tls, base_tls, server_tls) = common::spawn_https_server(app_https).await;
    let report_tls = scan(base_tls.as_str(), &opts).await;
    assert_eq!(report_tls.error, None);
    assert!(
        report_tls
            .findings
            .iter()
            .any(|f| f.rule_id == "WSA-TLS-003"),
        "expected TLS findings to be preserved on partial chain"
    );
    server_tls.abort();
}

#[tokio::test]
async fn final_url_is_sanitized_and_capped() {
    let long_path = format!("/{}", "a".repeat(400));
    let long_path_clone = long_path.clone();
    let app = Router::new()
        .route(
            "/",
            get(move || {
                let p = long_path_clone.clone();
                async move { redirect_response(StatusCode::FOUND, &p, None) }
            }),
        )
        .route(&long_path, get(|| async { StatusCode::OK }));

    let (_addr, base, server) = common::spawn_http_server(app).await;
    let report = scan(base.as_str(), &ScanOptions::default()).await;
    assert_eq!(report.error, None);
    let final_url = report.final_url.expect("final_url should be Some");
    assert_eq!(final_url.chars().count(), 301);
    assert!(final_url.ends_with('…'));

    server.abort();
}

#[tokio::test]
async fn scan_only_sends_get_requests_within_nfr001_limit() {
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

    let (_addr, base, server) = common::spawn_https_server(app).await;
    let report = scan(base.as_str(), &ScanOptions::default()).await;
    assert_eq!(report.error, None);

    let recorded = methods.lock().expect("methods mutex").clone();
    assert!(!recorded.is_empty());
    assert!(recorded.iter().all(|m| m == "GET"));
    assert!(
        recorded.len() <= 30,
        "NFR-001 request count exceeded ~30: {}",
        recorded.len()
    );

    server.abort();
}

#[tokio::test]
async fn http_probe_without_redirect_is_tls001() {
    let app = Router::new().route("/", get(|| async { (StatusCode::OK, "plain http") }));
    let (_addr, base, server) = common::spawn_http_server(app).await;
    let fetcher = Fetcher::new(Duration::from_secs(5), false).expect("build fetcher");

    let findings = probe_http_redirect_at(&fetcher, base).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "WSA-TLS-001");
    assert_eq!(findings[0].severity, Severity::High);

    server.abort();
}

#[tokio::test]
async fn http_probe_redirect_to_https_no_finding() {
    let https_app = Router::new().route("/", get(|| async { (StatusCode::OK, "secure") }));
    let (_https_addr, https_base, https_server) = common::spawn_https_server(https_app).await;
    let target_https = https_base.to_string();

    let http_app = Router::new().route(
        "/",
        get(move || {
            let target = target_https.clone();
            async move { redirect_response(StatusCode::MOVED_PERMANENTLY, &target, None) }
        }),
    );
    let (_http_addr, http_base, http_server) = common::spawn_http_server(http_app).await;

    let fetcher = Fetcher::new(Duration::from_secs(5), true).expect("build fetcher");
    let findings = probe_http_redirect_at(&fetcher, http_base).await;
    assert!(
        findings.is_empty(),
        "expected no findings when HTTP redirects to HTTPS 200, got: {findings:?}"
    );

    http_server.abort();
    https_server.abort();
}
