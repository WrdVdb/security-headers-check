//! The result of scanning one URL.

use serde::{Deserialize, Serialize};

use crate::analysis::{Finding, Status};
use crate::grade::{self, Grade};
use crate::scanner::{Hop, HttpProbe};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub passed: usize,
    pub warnings: usize,
    pub failed: usize,
    pub info: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// What the user typed.
    pub input: String,
    /// Normalised URL that was requested.
    pub url: String,
    /// URL of the analysed response (after redirects).
    pub final_url: String,
    /// Username used for HTTP Basic authentication, if any. The password is
    /// never stored in the report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basic_auth_user: Option<String>,
    pub ip: Option<String>,
    pub status: u16,
    pub scanned_at: String,
    pub duration_ms: u128,
    pub redirects: Vec<Hop>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_probe: Option<HttpProbe>,
    pub score: u32,
    pub grade: Grade,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub headers: Vec<RawHeader>,
}

impl Report {
    pub fn summarize(findings: &[Finding]) -> Summary {
        let mut s = Summary::default();
        for f in findings {
            match f.status {
                Status::Pass => s.passed += 1,
                Status::Warning => s.warnings += 1,
                Status::Fail => s.failed += 1,
                Status::Info => s.info += 1,
            }
        }
        s
    }

    pub fn compute_grade(findings: &[Finding]) -> (u32, Grade) {
        grade::grade(findings)
    }

    pub fn findings_with(&self, status: Status) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(move |f| f.status == status)
    }
}

/// `content-security-policy` → `Content-Security-Policy`.
pub fn canonical_header_name(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    first.to_ascii_uppercase().to_string() + &chars.as_str().to_ascii_lowercase()
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::canonical_header_name;

    #[test]
    fn canonical() {
        assert_eq!(
            canonical_header_name("content-security-policy"),
            "Content-Security-Policy"
        );
        assert_eq!(canonical_header_name("x-frame-options"), "X-Frame-Options");
    }
}
