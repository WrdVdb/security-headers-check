//! End-to-end tests against a local HTTP server.

use std::net::SocketAddr;

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect};
use axum::routing::get;
use security_headers_check::analysis::Status;
use security_headers_check::{BasicAuth, Grade, ScanOptions, Scanner};

async fn strong() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; \
                 frame-ancestors 'none'; form-action 'self'; report-to csp",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "strict-origin-when-cross-origin"),
            (
                header::HeaderName::from_static("permissions-policy"),
                "camera=(), microphone=(), geolocation=(), payment=(), usb=(), display-capture=()",
            ),
            (
                header::HeaderName::from_static("cross-origin-opener-policy"),
                "same-origin",
            ),
            (
                header::HeaderName::from_static("cross-origin-resource-policy"),
                "same-origin",
            ),
        ],
        "<html><body>hello</body></html>",
    )
}

async fn weak(headers: HeaderMap) -> impl IntoResponse {
    // Reflects the Origin header, like a badly configured CORS middleware.
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    (
        [
            (header::CONTENT_TYPE, "text/html".to_string()),
            (header::SERVER, "Apache/2.4.41 (Ubuntu)".to_string()),
            (
                header::HeaderName::from_static("x-powered-by"),
                "PHP/7.4.3".to_string(),
            ),
            (header::SET_COOKIE, "PHPSESSID=abc; path=/".to_string()),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, origin),
            (header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true".to_string()),
        ],
        r#"<html><head><meta http-equiv="Content-Security-Policy" content="default-src * 'unsafe-inline'"></head></html>"#,
    )
}

/// `alice:s3cret`, base64-encoded.
const ALICE: &str = "Basic YWxpY2U6czNjcmV0";

/// Strong headers behind HTTP Basic authentication.
async fn protected(headers: HeaderMap) -> axum::response::Response {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if auth == Some(ALICE) {
        strong().await.into_response()
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"test\"")],
            "unauthorized",
        )
            .into_response()
    }
}

/// Redirects from 127.0.0.1 to localhost: another host, so credentials must be dropped.
async fn to_other_host(headers: HeaderMap) -> impl IntoResponse {
    let host = headers.get(header::HOST).unwrap().to_str().unwrap();
    let port = host.rsplit(':').next().unwrap();
    Redirect::temporary(&format!("http://localhost:{port}/protected"))
}

async fn start() -> SocketAddr {
    let app = Router::new()
        .route("/strong", get(strong))
        .route("/weak", get(weak))
        .route("/protected", get(protected))
        .route("/to-other-host", get(to_other_host))
        .route(
            "/redirect",
            get(|| async { Redirect::permanent("/strong") }),
        )
        .route(
            "/loop",
            get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/loop")]) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

fn local_options() -> ScanOptions {
    ScanOptions {
        check_http_redirect: false,
        allow_private: true,
        ..ScanOptions::default()
    }
}

#[tokio::test]
async fn strong_headers_only_miss_https() {
    let addr = start().await;
    let scanner = Scanner::new(local_options()).unwrap();
    let report = scanner
        .scan(&format!("http://{addr}/strong"))
        .await
        .unwrap();

    let failures: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(failures.len(), 1, "{failures:#?}");
    assert_eq!(failures[0].header, "HTTPS");
    assert_eq!(report.score, 70);
    assert_eq!(report.grade, Grade::B);
    assert!(
        report
            .headers
            .iter()
            .any(|h| h.name == "Content-Security-Policy")
    );
}

#[tokio::test]
async fn weak_headers_are_detected() {
    let addr = start().await;
    let scanner = Scanner::new(local_options()).unwrap();
    let report = scanner.scan(&format!("http://{addr}/weak")).await.unwrap();

    let titles: Vec<&str> = report.findings.iter().map(|f| f.title.as_str()).collect();
    let has = |s: &str| titles.iter().any(|t| t.contains(s));
    assert!(
        has("CORS reflects any Origin and allows credentials"),
        "{titles:#?}"
    );
    assert!(has("CSP is only set via a <meta> tag"));
    assert!(has("script-src allows 'unsafe-inline'"));
    assert!(has("Server header reveals a version"));
    assert!(has("X-Powered-By"));
    assert!(has("Cookie 'PHPSESSID' has insecure flags"));
    assert_eq!(report.grade, Grade::F);
}

#[tokio::test]
async fn follows_redirects() {
    let addr = start().await;
    let scanner = Scanner::new(local_options()).unwrap();
    let report = scanner
        .scan(&format!("http://{addr}/redirect"))
        .await
        .unwrap();
    assert_eq!(report.redirects.len(), 1);
    assert_eq!(report.redirects[0].status, 308);
    assert!(report.final_url.ends_with("/strong"));

    let err = scanner
        .scan(&format!("http://{addr}/loop"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("too many redirects"));
}

#[tokio::test]
async fn private_addresses_are_blocked_when_not_allowed() {
    let addr = start().await;
    let scanner = Scanner::new(ScanOptions {
        allow_private: false,
        ..local_options()
    })
    .unwrap();

    let err = scanner
        .scan(&format!("http://{addr}/strong"))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("private"), "{err:#}");

    let err = scanner
        .scan(&format!("http://localhost:{}/strong", addr.port()))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("public address"), "{err:#}");
}

#[tokio::test]
async fn web_ui_scores_well_on_itself() {
    let app = security_headers_check::web::router(local_options()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let scanner = Scanner::new(local_options()).unwrap();
    let report = scanner.scan(&format!("http://{addr}/")).await.unwrap();
    // Only HTTPS (and therefore HSTS) is missing on a local http:// server.
    let failures: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(failures.len(), 1, "{failures:#?}");
    assert_eq!(failures[0].header, "HTTPS");
}

fn has_title(report: &security_headers_check::Report, title: &str) -> bool {
    report.findings.iter().any(|f| f.title.contains(title))
}

#[tokio::test]
async fn basic_auth() {
    let addr = start().await;
    let url = format!("http://{addr}/protected");

    // Without credentials: the 401 page is analysed and the user is told why.
    let scanner = Scanner::new(local_options()).unwrap();
    let report = scanner.scan(&url).await.unwrap();
    assert_eq!(report.status, 401);
    assert!(report.basic_auth_user.is_none());
    assert!(has_title(&report, "Site requires authentication"));
    assert!(has_title(
        &report,
        "Basic authentication over unencrypted HTTP"
    ));

    // Credentials in the options.
    let scanner = Scanner::new(ScanOptions {
        basic_auth: Some(BasicAuth::new("alice", "s3cret")),
        ..local_options()
    })
    .unwrap();
    let report = scanner.scan(&url).await.unwrap();
    assert_eq!(report.status, 200);
    assert_eq!(report.basic_auth_user.as_deref(), Some("alice"));
    assert!(has_title(&report, "Scanned with HTTP Basic authentication"));
    assert!(
        report
            .headers
            .iter()
            .any(|h| h.name == "Content-Security-Policy")
    );

    // Per-scan credentials, and wrong ones.
    let scanner = Scanner::new(local_options()).unwrap();
    let report = scanner
        .scan_with_auth(&url, Some(&BasicAuth::new("alice", "s3cret")))
        .await
        .unwrap();
    assert_eq!(report.status, 200);
    let report = scanner
        .scan_with_auth(&url, Some(&BasicAuth::new("alice", "wrong")))
        .await
        .unwrap();
    assert_eq!(report.status, 401);
    assert!(has_title(&report, "Credentials were rejected"));

    // Credentials in the URL take precedence, and are removed from the report.
    let report = scanner
        .scan_with_auth(
            &format!("http://alice:s3cret@{addr}/protected"),
            Some(&BasicAuth::new("alice", "wrong")),
        )
        .await
        .unwrap();
    assert_eq!(report.status, 200);
    assert_eq!(report.url, url);
    assert!(!report.input.contains("s3cret"));
    assert!(!serde_json::to_string(&report).unwrap().contains("s3cret"));
}

#[tokio::test]
async fn basic_auth_is_not_sent_to_other_hosts() {
    let addr = start().await;
    let scanner = Scanner::new(ScanOptions {
        basic_auth: Some(BasicAuth::new("alice", "s3cret")),
        ..local_options()
    })
    .unwrap();
    let report = scanner
        .scan(&format!("http://{addr}/to-other-host"))
        .await
        .unwrap();
    assert!(report.final_url.starts_with("http://localhost:"));
    assert_eq!(report.status, 401);
    assert!(has_title(&report, "Site requires authentication"));
    let auth = report
        .findings
        .iter()
        .find(|f| f.title.contains("Site requires authentication"))
        .unwrap();
    assert!(auth.detail.contains("not sent"), "{auth:#?}");
}

#[tokio::test]
async fn web_api_accepts_credentials_in_post_body() {
    let target = start().await;
    let app = security_headers_check::web::router(local_options()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let res = reqwest::Client::new()
        .post(format!("http://{addr}/api/scan"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(
            serde_json::json!({
                "url": format!("http://{target}/protected"),
                "username": "alice",
                "password": "s3cret",
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert!(res.status().is_success());
    let body: serde_json::Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body["status"], 200);
    assert_eq!(body["basic_auth_user"], "alice");
}

#[tokio::test]
async fn web_api_renders_the_scanned_report_as_pdf() {
    let target = start().await;
    let app = security_headers_check::web::router(local_options()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::new();

    // The JSON from /api/scan goes back to /api/report.pdf unchanged, like the web page does.
    let report = client
        .get(format!("http://{addr}/api/scan"))
        .query(&[("url", format!("http://{target}/weak"))])
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let res = client
        .post(format!("http://{addr}/api/report.pdf"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(report)
        .send()
        .await
        .unwrap();
    assert!(res.status().is_success(), "{}", res.status());
    assert_eq!(res.headers()[header::CONTENT_TYPE], "application/pdf");
    assert_eq!(
        res.headers()[header::CONTENT_DISPOSITION],
        "attachment; filename=\"security-headers-127.0.0.1.pdf\""
    );
    let pdf = res.bytes().await.unwrap();
    assert!(pdf.starts_with(b"%PDF-"));
    assert!(pdf.ends_with(b"%%EOF\n"));
    let text = String::from_utf8_lossy(&pdf);
    assert!(text.contains("(PHP/7.4.3)"), "raw headers are in the PDF");

    // Something that is not a report is refused.
    let res = client
        .post(format!("http://{addr}/api/report.pdf"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(r#"{"url": "x"}"#)
        .send()
        .await
        .unwrap();
    assert!(res.status().is_client_error(), "{}", res.status());
}
