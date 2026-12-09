//! Analysis of a fetched response. Everything in here is pure (no network),
//! which keeps it easy to unit test.

pub mod cookies;
pub mod cors;
pub mod csp;
pub mod headers;
pub mod hsts;
pub mod transport;

use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::scanner::{Hop, HttpProbe};

/// Outcome of a single check. The declaration order is the display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Fail,
    Warning,
    Pass,
    Info,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Fail => "Failed",
            Status::Warning => "Warnings",
            Status::Pass => "Passed",
            Status::Info => "Info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Transport,
    Headers,
    Csp,
    Cookies,
    Cors,
    Disclosure,
    Deprecated,
}

impl Category {
    pub const ALL: [Category; 7] = [
        Category::Transport,
        Category::Headers,
        Category::Csp,
        Category::Cookies,
        Category::Cors,
        Category::Disclosure,
        Category::Deprecated,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::Transport => "Transport",
            Category::Headers => "Headers",
            Category::Csp => "CSP",
            Category::Cookies => "Cookies",
            Category::Cors => "CORS",
            Category::Disclosure => "Information disclosure",
            Category::Deprecated => "Deprecated",
        }
    }
}

/// A single result of the analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub category: Category,
    pub status: Status,
    /// The header (or topic) the finding is about, e.g. `Content-Security-Policy`.
    pub header: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<String>,
    /// Points subtracted from the score of 100.
    pub penalty: u32,
}

impl Finding {
    pub fn new(
        category: Category,
        status: Status,
        header: impl Into<String>,
        title: impl Into<String>,
    ) -> Self {
        Finding {
            category,
            status,
            header: header.into(),
            title: title.into(),
            detail: String::new(),
            recommendation: None,
            penalty: 0,
        }
    }

    pub fn pass(c: Category, h: impl Into<String>, t: impl Into<String>) -> Self {
        Self::new(c, Status::Pass, h, t)
    }
    pub fn warn(c: Category, h: impl Into<String>, t: impl Into<String>) -> Self {
        Self::new(c, Status::Warning, h, t)
    }
    pub fn fail(c: Category, h: impl Into<String>, t: impl Into<String>) -> Self {
        Self::new(c, Status::Fail, h, t)
    }
    pub fn info(c: Category, h: impl Into<String>, t: impl Into<String>) -> Self {
        Self::new(c, Status::Info, h, t)
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }

    pub fn fix(mut self, recommendation: impl Into<String>) -> Self {
        self.recommendation = Some(recommendation.into());
        self
    }

    pub fn penalty(mut self, penalty: u32) -> Self {
        self.penalty = penalty;
        self
    }
}

/// Use of HTTP Basic authentication credentials for the final request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credentials {
    /// No credentials were configured.
    None,
    /// Credentials were sent with the final request.
    Sent,
    /// Credentials were configured but withheld, because a redirect left the
    /// host of the scanned URL (or went from HTTPS to HTTP).
    NotSent,
}

/// Everything the analysis needs from the network layer.
pub struct AnalysisInput<'a> {
    /// The URL as requested (after normalisation).
    pub requested_url: &'a Url,
    /// The URL of the final response after following redirects.
    pub final_url: &'a Url,
    /// HTTP status of the final response.
    pub status: u16,
    /// Whether Basic authentication credentials were used.
    pub credentials: Credentials,
    pub headers: &'a HeaderMap,
    /// (Start of) the response body, only for HTML responses.
    pub body: Option<&'a str>,
    pub redirect_chain: &'a [Hop],
    pub http_probe: Option<&'a HttpProbe>,
    /// The `Origin` header that was sent to detect reflecting CORS configurations.
    pub cors_probe_origin: Option<&'a str>,
}

/// Run all checks and return the findings, sorted by status (fail first).
pub fn analyze(input: &AnalysisInput) -> Vec<Finding> {
    let mut out = Vec::new();
    let h = input.headers;

    transport::analyze(input, &mut out);
    transport::authentication(input, &mut out);
    hsts::analyze(input.final_url, h, &mut out);
    let csp = csp::analyze(h, input.body, &mut out);
    headers::clickjacking(h, csp.frame_ancestors.as_deref(), &mut out);
    headers::content_type_options(h, &mut out);
    headers::referrer_policy(h, &mut out);
    headers::permissions_policy(h, &mut out);
    headers::cross_origin_isolation(h, &mut out);
    headers::misc(h, &mut out);
    headers::disclosure(h, &mut out);
    headers::deprecated(h, &mut out);
    cookies::analyze(input.final_url, h, &mut out);
    cors::analyze(h, input.cors_probe_origin, &mut out);

    out.sort_by_key(|f| f.status);
    out
}

/// All values of a header, decoded lossily and trimmed.
pub(crate) fn header_values(headers: &HeaderMap, name: &str) -> Vec<String> {
    headers
        .get_all(name)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()).trim().to_string())
        .collect()
}

/// The first value of a header.
pub(crate) fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    header_values(headers, name).into_iter().next()
}

#[cfg(test)]
pub(crate) mod test_util {
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

    use super::{Finding, Status};

    pub fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    pub fn has(findings: &[Finding], status: Status, needle: &str) -> bool {
        findings
            .iter()
            .any(|f| f.status == status && f.title.contains(needle))
    }
}
