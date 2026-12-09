//! Network layer: fetch a URL (following redirects manually so the chain can
//! be inspected), probe the plain-HTTP variant and hand everything to the
//! analysis.

use std::error::Error as StdError;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, LOCATION, ORIGIN,
};
use reqwest::redirect::Policy;
use reqwest::{Client, Response};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::analysis::{self, AnalysisInput, Credentials};
use crate::report::{RawHeader, Report, canonical_header_name};

/// Origin sent along with the request to detect CORS configurations that
/// reflect any origin. `.invalid` is reserved and can never be registered.
pub const CORS_PROBE_ORIGIN: &str = "https://cors-probe.security-headers-check.invalid";

pub const DEFAULT_USER_AGENT: &str = concat!(
    "Mozilla/5.0 (compatible; security-headers-check/",
    env!("CARGO_PKG_VERSION"),
    ")"
);

/// Only the first part of the body is read (to look for a `<meta>` CSP).
const MAX_BODY: usize = 512 * 1024;

/// Username and password for HTTP Basic authentication.
#[derive(Clone, PartialEq, Eq)]
pub struct BasicAuth {
    pub username: String,
    pub password: String,
}

impl BasicAuth {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        BasicAuth {
            username: username.into(),
            password: password.into(),
        }
    }

    /// Parse `user:password` (the password may contain colons). Without a
    /// colon, the whole string is the username and the password is empty.
    pub fn parse(s: &str) -> BasicAuth {
        match s.split_once(':') {
            Some((u, p)) => BasicAuth::new(u, p),
            None => BasicAuth::new(s, ""),
        }
    }

    /// Credentials embedded in a URL (`https://user:pass@host/`), percent-decoded.
    fn from_url(url: &Url) -> Option<BasicAuth> {
        if url.username().is_empty() && url.password().is_none() {
            return None;
        }
        Some(BasicAuth::new(
            percent_decode(url.username()),
            percent_decode(url.password().unwrap_or("")),
        ))
    }
}

/// Decode `%XX` escapes (as used in the user info of a URL).
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%'
            && let (Some(h), Some(l)) = (
                bytes.get(i + 1).and_then(|&b| hex(b)),
                bytes.get(i + 2).and_then(|&b| hex(b)),
            )
        {
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Never print the password.
impl std::fmt::Debug for BasicAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BasicAuth")
            .field("username", &self.username)
            .field("password", &"***")
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub timeout: Duration,
    pub user_agent: String,
    pub follow_redirects: bool,
    pub max_redirects: usize,
    /// Accept invalid TLS certificates.
    pub insecure: bool,
    /// Extra request headers as `(name, value)`.
    pub extra_headers: Vec<(String, String)>,
    /// Credentials for HTTP Basic authentication. They are only sent to the
    /// host of the scanned URL: never to another host after a redirect, and
    /// never over plain HTTP when the scanned URL is https://.
    pub basic_auth: Option<BasicAuth>,
    /// For https:// URLs, also check that http:// redirects to HTTPS.
    pub check_http_redirect: bool,
    /// Send a fake Origin header to detect reflecting CORS.
    pub cors_probe: bool,
    /// Allow scanning private / loopback / link-local addresses.
    /// Should be `false` for anything exposed to other users (SSRF).
    pub allow_private: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            timeout: Duration::from_secs(15),
            user_agent: DEFAULT_USER_AGENT.to_string(),
            follow_redirects: true,
            max_redirects: 10,
            insecure: false,
            extra_headers: Vec::new(),
            basic_auth: None,
            check_http_redirect: true,
            cors_probe: true,
            allow_private: true,
        }
    }
}

/// One redirect in the chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hop {
    pub url: String,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// Result of requesting the http:// variant of an https:// URL.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum HttpProbe {
    /// Ends up on HTTPS. `direct` = the first redirect goes straight to
    /// https:// on the same host (required for HSTS preloading).
    RedirectsToHttps {
        url: String,
        status: u16,
        location: String,
        direct: bool,
    },
    /// Content is served over plain HTTP.
    ServesHttp {
        url: String,
        final_url: String,
        status: u16,
    },
    Unreachable {
        url: String,
        error: String,
    },
}

struct Fetched {
    final_url: Url,
    /// Whether the credentials were sent with the final request.
    auth_sent: bool,
    status: u16,
    ip: Option<IpAddr>,
    headers: HeaderMap,
    body: Option<String>,
    chain: Vec<Hop>,
}

pub struct Scanner {
    client: Client,
    extra_headers: HeaderMap,
    opts: ScanOptions,
}

impl Scanner {
    pub fn new(opts: ScanOptions) -> Result<Scanner> {
        let mut extra_headers = HeaderMap::new();
        for (name, value) in &opts.extra_headers {
            let n = HeaderName::from_bytes(name.trim().as_bytes())
                .with_context(|| format!("invalid header name '{name}'"))?;
            let v = HeaderValue::from_str(value.trim())
                .with_context(|| format!("invalid value for header '{name}'"))?;
            extra_headers.append(n, v);
        }

        let mut builder = Client::builder()
            .redirect(Policy::none())
            .timeout(opts.timeout)
            .connect_timeout(opts.timeout.min(Duration::from_secs(10)))
            .user_agent(opts.user_agent.clone())
            .danger_accept_invalid_certs(opts.insecure);
        if !opts.allow_private {
            builder = builder.dns_resolver(Arc::new(PublicOnlyResolver));
        }

        Ok(Scanner {
            client: builder.build().context("failed to build HTTP client")?,
            extra_headers,
            opts,
        })
    }

    pub fn options(&self) -> &ScanOptions {
        &self.opts
    }

    /// Scan a single URL. The scheme is optional (`example.com` → `https://example.com/`).
    ///
    /// Credentials in the URL (`https://user:pass@host/`) take precedence over
    /// [`ScanOptions::basic_auth`].
    pub async fn scan(&self, input: &str) -> Result<Report> {
        self.scan_with_auth(input, None).await
    }

    /// Like [`Scanner::scan`], with Basic authentication credentials for this
    /// scan only. Order of precedence: credentials in the URL, then `auth`,
    /// then [`ScanOptions::basic_auth`].
    pub async fn scan_with_auth(&self, input: &str, auth: Option<&BasicAuth>) -> Result<Report> {
        let started = Instant::now();
        let mut url = normalize_url(input)?;
        let url_auth = BasicAuth::from_url(&url);
        // Keep the credentials out of the report and out of error messages.
        let _ = url.set_username("");
        let _ = url.set_password(None);
        let auth = url_auth
            .as_ref()
            .or(auth)
            .or(self.opts.basic_auth.as_ref())
            .filter(|a| !a.username.is_empty() || !a.password.is_empty());

        let probe_http =
            self.opts.check_http_redirect && url.scheme() == "https" && url.port().is_none();
        let (fetched, http_probe) = tokio::join!(self.fetch(&url, auth), async {
            if probe_http {
                Some(self.probe_http(&url).await)
            } else {
                None
            }
        });
        let fetched = fetched?;

        let probe_origin = self.opts.cors_probe.then_some(CORS_PROBE_ORIGIN);
        let credentials = match auth {
            None => Credentials::None,
            Some(_) if fetched.auth_sent => Credentials::Sent,
            Some(_) => Credentials::NotSent,
        };
        let findings = analysis::analyze(&AnalysisInput {
            requested_url: &url,
            final_url: &fetched.final_url,
            status: fetched.status,
            credentials,
            headers: &fetched.headers,
            body: fetched.body.as_deref(),
            redirect_chain: &fetched.chain,
            http_probe: http_probe.as_ref(),
            cors_probe_origin: probe_origin,
        });
        let (score, grade) = Report::compute_grade(&findings);

        Ok(Report {
            input: redact_credentials(input),
            url: url.to_string(),
            basic_auth_user: auth.map(|a| a.username.clone()),
            final_url: fetched.final_url.to_string(),
            ip: fetched.ip.map(|ip| ip.to_string()),
            status: fetched.status,
            scanned_at: httpdate::fmt_http_date(SystemTime::now()),
            duration_ms: started.elapsed().as_millis(),
            redirects: fetched.chain,
            http_probe,
            score,
            grade,
            summary: Report::summarize(&findings),
            findings,
            headers: fetched
                .headers
                .iter()
                .map(|(n, v)| RawHeader {
                    name: canonical_header_name(n.as_str()),
                    value: String::from_utf8_lossy(v.as_bytes()).into_owned(),
                })
                .collect(),
        })
    }

    fn request(&self, url: &Url, auth: Option<&BasicAuth>) -> reqwest::RequestBuilder {
        let mut rb = self.client.get(url.clone()).header(
            ACCEPT,
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        );
        if self.opts.cors_probe {
            rb = rb.header(ORIGIN, CORS_PROBE_ORIGIN);
        }
        let mut extra = self.extra_headers.clone();
        match auth {
            Some(auth) => {
                // The Basic credentials replace an Authorization header given with -H.
                extra.remove(AUTHORIZATION);
                rb.headers(extra)
                    .basic_auth(&auth.username, Some(&auth.password))
            }
            None => rb.headers(extra),
        }
    }

    /// Reject non-HTTP schemes and (unless allowed) literal private IPs.
    /// Host names are checked by [`PublicOnlyResolver`].
    fn check_target(&self, url: &Url) -> Result<()> {
        if !matches!(url.scheme(), "http" | "https") {
            bail!("unsupported scheme '{}' in {url}", url.scheme());
        }
        if !self.opts.allow_private {
            let ip = match url.host() {
                Some(Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
                Some(Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
                _ => None,
            };
            if let Some(ip) = ip.filter(|ip| !is_public_ip(*ip)) {
                bail!("{ip} is a private or reserved address; scanning it is not allowed");
            }
        }
        Ok(())
    }

    async fn fetch(&self, start: &Url, auth: Option<&BasicAuth>) -> Result<Fetched> {
        let mut current = start.clone();
        let mut chain = Vec::new();
        loop {
            self.check_target(&current)?;
            let hop_auth = auth.filter(|_| may_send_credentials(start, &current));
            let resp = self.request(&current, hop_auth).send().await.map_err(|e| {
                let msg = describe_request_error(e);
                let hint = if !self.opts.insecure && is_certificate_error(&msg) {
                    " (the TLS certificate is not trusted: for a local or test site, \
                     enable \"Accept invalid TLS certificates\" or use --insecure)"
                } else {
                    ""
                };
                anyhow::anyhow!("request to {current} failed: {msg}{hint}")
            })?;
            let status = resp.status();

            if self.opts.follow_redirects && status.is_redirection() {
                let location = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|l| current.join(l.trim()).ok());
                if let Some(next) = location {
                    chain.push(Hop {
                        url: current.to_string(),
                        status: status.as_u16(),
                        location: Some(next.to_string()),
                    });
                    if chain.len() > self.opts.max_redirects {
                        bail!("too many redirects (more than {})", self.opts.max_redirects);
                    }
                    current = next;
                    continue;
                }
            }

            let ip = resp.remote_addr().map(|a| a.ip());
            let headers = resp.headers().clone();
            let is_html = headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("html"));
            let body = if is_html {
                read_limited(resp, MAX_BODY).await
            } else {
                None
            };

            return Ok(Fetched {
                final_url: current,
                auth_sent: hop_auth.is_some(),
                status: status.as_u16(),
                ip,
                headers,
                body,
                chain,
            });
        }
    }

    async fn probe_http(&self, https_url: &Url) -> HttpProbe {
        let mut start = https_url.clone();
        // https → http is always allowed for special schemes.
        let _ = start.set_scheme("http");
        let start_str = start.to_string();

        let mut current = start.clone();
        let mut first: Option<(u16, Url)> = None;
        for _ in 0..=self.opts.max_redirects {
            if let Err(e) = self.check_target(&current) {
                return HttpProbe::Unreachable {
                    url: start_str,
                    error: e.to_string(),
                };
            }
            // Never send credentials here: this request is plain HTTP.
            let resp = match self.request(&current, None).send().await {
                Ok(r) => r,
                Err(e) => {
                    return HttpProbe::Unreachable {
                        url: start_str,
                        error: describe_request_error(e),
                    };
                }
            };
            let status = resp.status();
            let next = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|l| current.join(l.trim()).ok());

            match next {
                Some(next) if status.is_redirection() => {
                    let first = first.get_or_insert((status.as_u16(), next.clone()));
                    if next.scheme() == "https" {
                        return HttpProbe::RedirectsToHttps {
                            url: start_str,
                            status: first.0,
                            location: next.to_string(),
                            direct: first.1.scheme() == "https"
                                && first.1.host_str() == start.host_str(),
                        };
                    }
                    current = next;
                }
                _ => {
                    return HttpProbe::ServesHttp {
                        url: start_str,
                        final_url: current.to_string(),
                        status: status.as_u16(),
                    };
                }
            }
        }
        HttpProbe::Unreachable {
            url: start_str,
            error: "too many redirects".into(),
        }
    }
}

async fn read_limited(mut resp: Response, limit: usize) -> Option<String> {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        buf.extend_from_slice(&chunk);
        if buf.len() >= limit {
            break;
        }
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Basic credentials only go to the host of the scanned URL, like browsers
/// and curl do, so a redirect to another site cannot capture them. They are
/// never downgraded either: from an https:// start they only go over HTTPS.
fn may_send_credentials(start: &Url, target: &Url) -> bool {
    if start.host_str() != target.host_str() {
        return false;
    }
    match (start.scheme(), target.scheme()) {
        (_, "https") => true,
        ("http", "http") => start.port_or_known_default() == target.port_or_known_default(),
        _ => false,
    }
}

/// Remove `user:password@` from a URL-like input so it can be shown safely.
pub fn redact_credentials(input: &str) -> String {
    let s = input.trim();
    let (scheme, rest) = match s.find("://") {
        Some(i) => s.split_at(i + 3),
        None => ("", s),
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{scheme}{}", &rest[at + 1..]),
        None => s.to_string(),
    }
}

/// Add `https://` when no scheme is given and validate the URL.
pub fn normalize_url(input: &str) -> Result<Url> {
    let s = input.trim();
    if s.is_empty() {
        bail!("empty URL");
    }
    let with_scheme = if s.contains("://") {
        s.to_string()
    } else {
        format!("https://{s}")
    };
    let url = Url::parse(&with_scheme)
        .with_context(|| format!("invalid URL '{}'", redact_credentials(s)))?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!(
            "unsupported scheme '{}' (only http and https)",
            url.scheme()
        );
    }
    if url.host_str().is_none_or(str::is_empty) {
        bail!("URL '{}' has no host", redact_credentials(s));
    }
    Ok(url)
}

/// Human friendly description of a request error, without repeating the URL
/// and without hyper's internal wrapper messages.
pub fn describe_request_error(e: reqwest::Error) -> String {
    if e.is_timeout() {
        return "timed out".into();
    }
    let e = e.without_url();
    let mut parts: Vec<String> = Vec::new();
    let mut current: Option<&dyn StdError> = Some(&e);
    while let Some(err) = current {
        let msg = err.to_string();
        let noise = msg == "error sending request" || msg.starts_with("client error (");
        if !noise && !parts.iter().any(|p| p.contains(&msg)) {
            parts.push(msg);
        }
        current = err.source();
    }
    if parts.is_empty() {
        e.to_string()
    } else {
        parts.join(": ")
    }
}

/// Does this (described) request error come from TLS certificate validation?
fn is_certificate_error(msg: &str) -> bool {
    msg.to_ascii_lowercase().contains("certificate")
}

/// Is this address publicly routable? Used to prevent SSRF in web mode.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)) // 192.0.0.0/24
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link local
                || seg0 == 0x2001 && v6.segments()[1] == 0x0db8) // documentation
        }
    }
}

/// DNS resolver that drops private addresses. Because reqwest resolves every
/// hop (including redirects) through it, this also covers DNS rebinding and
/// redirects to internal hosts.
struct PublicOnlyResolver;

impl Resolve for PublicOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let host = name.as_str().to_string();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| is_public_ip(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(
                    format!("{host} does not resolve to a public address (blocked)").into(),
                );
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize() {
        assert_eq!(
            normalize_url("example.com").unwrap().as_str(),
            "https://example.com/"
        );
        assert_eq!(
            normalize_url(" http://a.b/x ").unwrap().as_str(),
            "http://a.b/x"
        );
        assert!(normalize_url("ftp://example.com").is_err());
        assert!(normalize_url("").is_err());
    }

    #[test]
    fn credentials_scope() {
        let u = |s: &str| Url::parse(s).unwrap();
        let start = u("https://a.example/login");
        assert!(may_send_credentials(&start, &u("https://a.example/home")));
        assert!(may_send_credentials(&start, &u("https://a.example:8443/")));
        assert!(!may_send_credentials(&start, &u("http://a.example/")));
        assert!(!may_send_credentials(&start, &u("https://b.example/")));
        assert!(!may_send_credentials(&start, &u("https://sub.a.example/")));

        let start = u("http://a.example/");
        assert!(may_send_credentials(&start, &u("http://a.example/x")));
        assert!(may_send_credentials(&start, &u("https://a.example/")));
        assert!(!may_send_credentials(&start, &u("http://a.example:8080/")));
    }

    #[test]
    fn credentials_from_url_and_redaction() {
        let url = normalize_url("https://us%40er:p%3Ass+w&x@example.com/x").unwrap();
        let auth = BasicAuth::from_url(&url).unwrap();
        assert_eq!(auth.username, "us@er");
        assert_eq!(auth.password, "p:ss+w&x");
        assert!(BasicAuth::from_url(&normalize_url("example.com").unwrap()).is_none());

        assert_eq!(
            redact_credentials("https://user:secret@example.com/a@b"),
            "https://example.com/a@b"
        );
        assert_eq!(redact_credentials("user:pw@example.com"), "example.com");
        assert_eq!(redact_credentials(" example.com/x "), "example.com/x");

        assert_eq!(BasicAuth::parse("u:p:q"), BasicAuth::new("u", "p:q"));
        assert_eq!(BasicAuth::parse("u"), BasicAuth::new("u", ""));
        assert!(!format!("{:?}", BasicAuth::new("u", "secret")).contains("secret"));
    }

    #[test]
    fn certificate_errors() {
        assert!(is_certificate_error(
            "invalid peer certificate: UnknownIssuer"
        ));
        assert!(!is_certificate_error("dns error: No such host is known."));
        assert!(!is_certificate_error("timed out"));
    }

    #[test]
    fn public_ips() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip} should be private");
        }
        for ip in ["1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip} should be public");
        }
    }
}
