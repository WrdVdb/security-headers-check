//! Strict-Transport-Security.

use reqwest::header::HeaderMap;
use url::Url;

use super::{Category, Finding, header_values};

const H: &str = "Strict-Transport-Security";
const C: Category = Category::Headers;
pub const SIX_MONTHS: u64 = 15_552_000;
pub const ONE_YEAR: u64 = 31_536_000;

#[derive(Debug, Default, PartialEq)]
pub struct Hsts {
    pub max_age: Option<u64>,
    pub include_subdomains: bool,
    pub preload: bool,
    pub problems: Vec<String>,
}

impl Hsts {
    pub fn parse(value: &str) -> Hsts {
        let mut h = Hsts::default();
        for part in value.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (name, val) = match part.split_once('=') {
                Some((n, v)) => (
                    n.trim().to_ascii_lowercase(),
                    Some(v.trim().trim_matches('"')),
                ),
                None => (part.to_ascii_lowercase(), None),
            };
            match name.as_str() {
                "max-age" => {
                    if h.max_age.is_some() {
                        h.problems
                            .push("max-age is specified more than once".into());
                    }
                    match val.and_then(|v| v.parse::<u64>().ok()) {
                        Some(n) => h.max_age = Some(n),
                        None => h
                            .problems
                            .push(format!("invalid max-age value '{}'", val.unwrap_or(""))),
                    }
                }
                "includesubdomains" => h.include_subdomains = true,
                "preload" => h.preload = true,
                other => h.problems.push(format!("unknown directive '{other}'")),
            }
        }
        h
    }

    pub fn preload_eligible(&self) -> bool {
        self.include_subdomains && self.max_age.is_some_and(|m| m >= ONE_YEAR)
    }
}

pub fn human_duration(secs: u64) -> String {
    let days = secs / 86_400;
    if days >= 365 {
        let years = secs as f64 / ONE_YEAR as f64;
        if (years - years.round()).abs() < 0.05 {
            let y = years.round() as u64;
            format!("{y} year{}", if y == 1 { "" } else { "s" })
        } else {
            format!("{years:.1} years")
        }
    } else if days >= 1 {
        format!("{days} day{}", if days == 1 { "" } else { "s" })
    } else {
        format!("{secs} seconds")
    }
}

pub fn analyze(final_url: &Url, headers: &HeaderMap, out: &mut Vec<Finding>) {
    let values = header_values(headers, "strict-transport-security");

    if final_url.scheme() != "https" {
        if !values.is_empty() {
            out.push(
                Finding::info(C, H, "HSTS header is ignored over plain HTTP")
                    .detail("Browsers only honour Strict-Transport-Security when it is received over HTTPS."),
            );
        }
        return;
    }

    let Some(first) = values.first() else {
        out.push(
            Finding::fail(C, H, "Missing Strict-Transport-Security header")
                .detail(
                    "HSTS tells browsers to only connect over HTTPS from now on. Without it, the first \
                     request (or a typed http:// link) can be intercepted by SSL-stripping attacks.",
                )
                .fix("Strict-Transport-Security: max-age=31536000; includeSubDomains")
                .penalty(20),
        );
        return;
    };

    if values.len() > 1 {
        out.push(
            Finding::warn(
                C,
                H,
                "Multiple HSTS headers; browsers only use the first one",
            )
            .detail(values.join("\n"))
            .penalty(1),
        );
    }

    let hsts = Hsts::parse(first);
    match hsts.max_age {
        None => {
            out.push(
                Finding::fail(C, H, "HSTS header has no valid max-age")
                    .detail(format!("{first}\n{}", hsts.problems.join("; ")))
                    .fix("Strict-Transport-Security: max-age=31536000; includeSubDomains")
                    .penalty(20),
            );
            return;
        }
        Some(0) => {
            out.push(
                Finding::fail(C, H, "HSTS is disabled (max-age=0)")
                    .detail("max-age=0 tells browsers to forget the HSTS policy.")
                    .fix("Strict-Transport-Security: max-age=31536000; includeSubDomains")
                    .penalty(20),
            );
            return;
        }
        Some(n) if n < SIX_MONTHS => out.push(
            Finding::warn(
                C,
                H,
                format!("HSTS max-age is short ({})", human_duration(n)),
            )
            .detail(first.clone())
            .fix("Use a max-age of at least 6 months, preferably 1 year (31536000).")
            .penalty(5),
        ),
        Some(n) => out.push(
            Finding::pass(
                C,
                H,
                format!("HSTS is enabled (max-age {})", human_duration(n)),
            )
            .detail(first.clone()),
        ),
    }

    if !hsts.include_subdomains {
        out.push(
            Finding::warn(C, H, "HSTS does not include subdomains")
                .detail(
                    "Without includeSubDomains, subdomains (and cookies scoped to the parent domain) \
                     remain vulnerable to downgrade attacks.",
                )
                .fix("Add includeSubDomains once all subdomains support HTTPS.")
                .penalty(1),
        );
    }

    if hsts.preload {
        if hsts.preload_eligible() {
            out.push(
                Finding::info(C, H, "HSTS preload requirements are met")
                    .detail("Check or submit the domain at https://hstspreload.org/ (applies to the registrable domain)."),
            );
        } else {
            out.push(
                Finding::warn(
                    C,
                    H,
                    "HSTS has 'preload' but does not meet the preload requirements",
                )
                .detail("Preloading requires max-age >= 31536000 and includeSubDomains.")
                .penalty(2),
            );
        }
    } else if hsts.preload_eligible() {
        out.push(
            Finding::info(C, H, "Domain could be added to the HSTS preload list").detail(
                "With preloading, browsers use HTTPS even for the very first visit. \
                     Add 'preload' and submit at https://hstspreload.org/ (hard to undo!).",
            ),
        );
    }

    for p in &hsts.problems {
        out.push(Finding::warn(C, H, format!("HSTS: {p}")).penalty(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Status;
    use crate::analysis::test_util::{has, hm};

    #[test]
    fn parses_directives() {
        let h = Hsts::parse("max-age=\"63072000\"; includeSubDomains; preload");
        assert_eq!(h.max_age, Some(63_072_000));
        assert!(h.include_subdomains && h.preload && h.problems.is_empty());
        assert!(h.preload_eligible());
    }

    #[test]
    fn missing_and_short() {
        let url = Url::parse("https://example.com").unwrap();
        let mut out = vec![];
        analyze(&url, &hm(&[]), &mut out);
        assert!(has(&out, Status::Fail, "Missing Strict-Transport-Security"));

        let mut out = vec![];
        analyze(
            &url,
            &hm(&[("strict-transport-security", "max-age=300")]),
            &mut out,
        );
        assert!(has(&out, Status::Warning, "short"));
    }

    #[test]
    fn ignored_over_http() {
        let url = Url::parse("http://example.com").unwrap();
        let mut out = vec![];
        analyze(&url, &hm(&[]), &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn durations() {
        assert_eq!(human_duration(ONE_YEAR), "1 year");
        assert_eq!(human_duration(2 * ONE_YEAR), "2 years");
        assert_eq!(human_duration(86_400 * 30), "30 days");
    }
}
