//! Small web interface + JSON API (`shcheck serve`).
//!
//! By default it refuses to scan private/internal addresses, because a
//! scanner that fetches arbitrary URLs is a textbook SSRF vector.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Semaphore;

use crate::pdf;
use crate::report::Report;
use crate::scanner::{BasicAuth, ScanOptions, Scanner};

const INDEX_HTML: &str = include_str!("../static/index.html");
const APP_JS: &str = include_str!("../static/app.js");
const APP_CSS: &str = include_str!("../static/app.css");

/// Maximum number of scans running at the same time.
const MAX_CONCURRENT_SCANS: usize = 8;

/// Maximum size of a report sent to `POST /api/report.pdf`.
const MAX_REPORT_BYTES: usize = 1024 * 1024;

struct AppState {
    scanner: Scanner,
    /// Same options, but accepts invalid TLS certificates (for local and
    /// test sites). Only the result of that one scan is affected.
    insecure_scanner: Scanner,
    limiter: Semaphore,
}

impl AppState {
    fn scanner(&self, insecure: bool) -> &Scanner {
        if insecure {
            &self.insecure_scanner
        } else {
            &self.scanner
        }
    }
}

#[derive(Deserialize)]
struct ScanQuery {
    url: String,
    #[serde(default)]
    insecure: bool,
}

#[derive(Deserialize)]
struct ScanRequest {
    url: String,
    /// HTTP Basic authentication for this scan only; never stored or logged.
    username: Option<String>,
    password: Option<String>,
    /// Accept invalid TLS certificates for this scan.
    #[serde(default)]
    insecure: bool,
}

pub fn router(opts: ScanOptions) -> Result<Router> {
    let state = Arc::new(AppState {
        insecure_scanner: Scanner::new(ScanOptions {
            insecure: true,
            ..opts.clone()
        })?,
        scanner: Scanner::new(opts)?,
        limiter: Semaphore::new(MAX_CONCURRENT_SCANS),
    });
    Ok(Router::new()
        .route("/", get(|| async { Html(INDEX_HTML) }))
        .route(
            "/app.js",
            get(|| async { ([(CONTENT_TYPE, "text/javascript; charset=utf-8")], APP_JS) }),
        )
        .route(
            "/app.css",
            get(|| async { ([(CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS) }),
        )
        .route("/api/scan", get(scan).post(scan_post))
        .route(
            "/api/report.pdf",
            post(report_pdf).layer(DefaultBodyLimit::max(MAX_REPORT_BYTES)),
        )
        .route("/healthz", get(|| async { "ok" }))
        .layer(middleware::from_fn(security_headers))
        .with_state(state))
}

pub async fn serve(bind: SocketAddr, opts: ScanOptions) -> Result<()> {
    let allow_private = opts.allow_private;
    let app = router(opts)?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("cannot listen on {bind}"))?;
    println!(
        "Security headers check is running on http://{}",
        listener.local_addr()?
    );
    if allow_private {
        println!("Warning: scanning private/internal addresses is ALLOWED (--allow-private).");
    }
    println!("Press Ctrl+C to stop.");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

async fn scan(State(state): State<Arc<AppState>>, Query(q): Query<ScanQuery>) -> Response {
    run_scan(&state, &q.url, None, q.insecure).await
}

/// `POST /api/scan` with a JSON body, so credentials stay out of URLs
/// (browser history, server and proxy logs).
async fn scan_post(State(state): State<Arc<AppState>>, Json(req): Json<ScanRequest>) -> Response {
    let username = req.username.unwrap_or_default();
    let password = req.password.unwrap_or_default();
    if username.len() > 1024 || password.len() > 1024 {
        return error(StatusCode::BAD_REQUEST, "credentials are too long".into());
    }
    if username.contains(':') {
        return error(
            StatusCode::BAD_REQUEST,
            "the username for Basic authentication cannot contain ':'".into(),
        );
    }
    let auth =
        (!username.is_empty() || !password.is_empty()).then(|| BasicAuth::new(username, password));
    run_scan(&state, &req.url, auth.as_ref(), req.insecure).await
}

async fn run_scan(
    state: &AppState,
    url: &str,
    auth: Option<&BasicAuth>,
    insecure: bool,
) -> Response {
    if url.len() > 2048 {
        return error(StatusCode::BAD_REQUEST, "URL is too long".into());
    }
    let Ok(_permit) = state.limiter.acquire().await else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "server is shutting down".into(),
        );
    };
    match state.scanner(insecure).scan_with_auth(url, auth).await {
        Ok(report) => Json(report).into_response(),
        Err(e) => error(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    }
}

/// `POST /api/report.pdf` with a report (as returned by `/api/scan`) as
/// JSON: the same report as a PDF. Nothing is scanned again, so the PDF shows
/// exactly the scan the page is showing.
async fn report_pdf(Json(report): Json<Report>) -> Response {
    let file_name = pdf::file_name(&report);
    let bytes = tokio::task::spawn_blocking(move || pdf::render_report(&report)).await;
    let Ok(bytes) = bytes else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not create the PDF".into(),
        );
    };
    let disposition = HeaderValue::from_str(&format!("attachment; filename=\"{file_name}\""))
        .unwrap_or_else(|_| HeaderValue::from_static("attachment"));
    (
        [
            (CONTENT_TYPE, HeaderValue::from_static("application/pdf")),
            (CONTENT_DISPOSITION, disposition),
        ],
        bytes,
    )
        .into_response()
}

fn error(status: StatusCode, message: String) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// Practise what we preach: this UI should score well itself.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let set = |h: &mut axum::http::HeaderMap, name: &'static str, value: &'static str| {
        h.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    };
    set(
        h,
        "content-security-policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; \
         base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'",
    );
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(
        h,
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), display-capture=()",
    );
    set(h, "cross-origin-opener-policy", "same-origin");
    set(h, "cross-origin-resource-policy", "same-origin");
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}
