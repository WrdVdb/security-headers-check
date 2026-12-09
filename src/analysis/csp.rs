//! Content-Security-Policy: parsing and a reasonably deep evaluation
//! (unsafe-inline, unsafe-eval, wildcards, object-src, base-uri, ...).
//! Also detects policies that are only set via a `<meta>` tag.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use reqwest::header::HeaderMap;

use super::{Category, Finding, header_values};

const C: Category = Category::Csp;
const H: &str = "Content-Security-Policy";

const KNOWN_DIRECTIVES: &[&str] = &[
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "font-src",
    "connect-src",
    "media-src",
    "object-src",
    "frame-src",
    "child-src",
    "worker-src",
    "manifest-src",
    "fenced-frame-src",
    "base-uri",
    "form-action",
    "frame-ancestors",
    "sandbox",
    "upgrade-insecure-requests",
    "report-uri",
    "report-to",
    "require-trusted-types-for",
    "trusted-types",
    "webrtc",
];

const DEPRECATED_DIRECTIVES: &[&str] = &[
    "block-all-mixed-content",
    "plugin-types",
    "prefetch-src",
    "referrer",
    "reflected-xss",
    "disown-opener",
    "navigate-to",
    "require-sri-for",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Directive {
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Policy {
    pub directives: Vec<Directive>,
}

impl Policy {
    /// Parse a single serialized policy. Duplicate directives are ignored,
    /// as browsers do.
    pub fn parse(s: &str) -> Policy {
        let mut directives: Vec<Directive> = Vec::new();
        for part in s.split(';') {
            let mut tokens = part.split_ascii_whitespace();
            let Some(name) = tokens.next() else { continue };
            let name = name.to_ascii_lowercase();
            if directives.iter().any(|d| d.name == name) {
                continue;
            }
            directives.push(Directive {
                name,
                values: tokens.map(str::to_owned).collect(),
            });
        }
        Policy { directives }
    }

    pub fn get(&self, name: &str) -> Option<&Directive> {
        self.directives.iter().find(|d| d.name == name)
    }

    /// A fetch directive, falling back to `default-src`.
    pub fn fetch(&self, name: &str) -> Option<&Directive> {
        self.get(name).or_else(|| self.get("default-src"))
    }
}

/// Parse all policies from (possibly multiple, comma separated) header values.
pub fn parse_policies(values: &[String]) -> Vec<Policy> {
    values
        .iter()
        .flat_map(|v| v.split(','))
        .map(Policy::parse)
        .filter(|p| !p.directives.is_empty())
        .collect()
}

/// Classification of a source list.
#[derive(Debug, Default)]
pub struct Sources {
    pub unsafe_inline: bool,
    pub unsafe_eval: bool,
    pub nonce_or_hash: bool,
    pub strict_dynamic: bool,
    pub none: bool,
    /// Wildcards and scheme-only sources (`*`, `https:`, `data:`, ...).
    pub broad: Vec<String>,
    /// Hosts loaded over plain http://.
    pub insecure: Vec<String>,
}

impl Sources {
    pub fn classify(values: &[String]) -> Sources {
        let mut s = Sources::default();
        for v in values {
            let l = v.to_ascii_lowercase();
            match l.as_str() {
                "'unsafe-inline'" => s.unsafe_inline = true,
                "'unsafe-eval'" => s.unsafe_eval = true,
                "'strict-dynamic'" => s.strict_dynamic = true,
                "'none'" => s.none = true,
                "*" | "http:" | "https:" | "data:" | "blob:" | "filesystem:" | "ws:" | "wss:"
                | "http://*" | "https://*" => s.broad.push(v.clone()),
                _ if l.starts_with("'nonce-")
                    || l.starts_with("'sha256-")
                    || l.starts_with("'sha384-")
                    || l.starts_with("'sha512-") =>
                {
                    s.nonce_or_hash = true
                }
                _ if l.starts_with("http://") => s.insecure.push(v.clone()),
                _ => {}
            }
        }
        s
    }

    /// 'unsafe-inline' is ignored by CSP2+ browsers when a nonce/hash or
    /// 'strict-dynamic' is present.
    pub fn effective_unsafe_inline(&self) -> bool {
        self.unsafe_inline && !self.nonce_or_hash && !self.strict_dynamic
    }

    /// With 'strict-dynamic', host and scheme sources are ignored.
    pub fn effective_broad(&self) -> bool {
        !self.broad.is_empty() && !self.strict_dynamic
    }

    pub fn is_only_none(values: &[String]) -> bool {
        values.len() == 1 && values[0].eq_ignore_ascii_case("'none'")
    }
}

/// What other checks need to know about the CSP.
#[derive(Debug, Default)]
pub struct CspSummary {
    /// `frame-ancestors` of the enforced header policy (ignored in `<meta>`).
    pub frame_ancestors: Option<Vec<String>>,
}

pub fn analyze(headers: &HeaderMap, body: Option<&str>, out: &mut Vec<Finding>) -> CspSummary {
    let enforced_raw = header_values(headers, "content-security-policy");
    let enforced = parse_policies(&enforced_raw);
    let report_only = parse_policies(&header_values(
        headers,
        "content-security-policy-report-only",
    ));
    let meta = parse_policies(&body.map(extract_meta_csp).unwrap_or_default());

    let summary = CspSummary {
        frame_ancestors: enforced
            .iter()
            .find_map(|p| p.get("frame-ancestors"))
            .map(|d| d.values.clone()),
    };

    if !enforced.is_empty() {
        out.push(
            Finding::pass(C, H, "Content-Security-Policy is set").detail(enforced_raw.join("\n")),
        );
        evaluate(&enforced, H, out);
        if !meta.is_empty() {
            out.push(
                Finding::info(C, H, "Page also defines a CSP in a <meta> tag")
                    .detail("Both the header and the <meta> policy are enforced; content must satisfy both."),
            );
        }
        if !report_only.is_empty() {
            out.push(Finding::info(
                C,
                "Content-Security-Policy-Report-Only",
                "A report-only policy is being tested as well",
            ));
        }
    } else if !meta.is_empty() {
        out.push(
            Finding::warn(C, H, "CSP is only set via a <meta> tag")
                .detail(
                    "A <meta> CSP is better than nothing, but it cannot use frame-ancestors, \
                     report-uri/report-to or sandbox, and only protects content after the tag.",
                )
                .fix("Send the policy as an HTTP response header instead.")
                .penalty(15),
        );
        evaluate(&meta, "Content-Security-Policy (<meta>)", out);
        for ignored in ["frame-ancestors", "report-uri", "sandbox"] {
            if meta.iter().any(|p| p.get(ignored).is_some()) {
                out.push(Finding::info(
                    C,
                    "Content-Security-Policy (<meta>)",
                    format!("'{ignored}' is ignored in a <meta> policy"),
                ));
            }
        }
    } else if !report_only.is_empty() {
        out.push(
            Finding::fail(C, H, "Content-Security-Policy is only in report-only mode")
                .detail("Violations are reported but not blocked, so the policy offers no protection yet.")
                .fix("Once the violation reports are clean, send the same policy as Content-Security-Policy.")
                .penalty(20),
        );
    } else {
        out.push(
            Finding::fail(C, H, "Missing Content-Security-Policy header")
                .detail(
                    "CSP is the most effective defence against cross-site scripting (XSS) and data \
                     injection: it controls which scripts, styles and other resources may be loaded.",
                )
                .fix(
                    "Start with e.g. Content-Security-Policy: default-src 'self'; object-src 'none'; \
                     base-uri 'self'; frame-ancestors 'self'; form-action 'self' - then tighten scripts \
                     with nonces or hashes.",
                )
                .penalty(25),
        );
    }

    summary
}

/// Evaluate enforced policies. With multiple policies, content has to satisfy
/// all of them, so a weakness only counts if *every* policy has it.
fn evaluate(policies: &[Policy], h: &str, out: &mut Vec<Finding>) {
    if policies.iter().all(|p| p.get("default-src").is_none()) {
        out.push(
            Finding::warn(C, h, "No default-src fallback")
                .detail(
                    "Resource types without their own directive (e.g. connect-src, img-src, frame-src) \
                     are not restricted at all.",
                )
                .fix("Add default-src 'self' (or 'none') as a safe fallback.")
                .penalty(3),
        );
    }

    // --- Scripts ---------------------------------------------------------
    let script: Vec<(Sources, &Directive)> = policies
        .iter()
        .filter_map(|p| p.fetch("script-src"))
        .map(|d| (Sources::classify(&d.values), d))
        .collect();

    if script.is_empty() {
        out.push(
            Finding::fail(C, h, "Scripts are not restricted")
                .detail(
                    "Neither script-src nor default-src is defined, so scripts can be loaded from anywhere \
                     and inline scripts run: the policy offers no XSS protection.",
                )
                .fix("Add script-src 'self' and use nonces or hashes for inline scripts.")
                .penalty(10),
        );
    } else {
        let mut issues = false;
        if script.iter().all(|(s, _)| s.effective_unsafe_inline()) {
            issues = true;
            out.push(
                Finding::warn(C, h, "script-src allows 'unsafe-inline'")
                    .detail(
                        "Inline <script> blocks and event handlers (onclick=...) are allowed, which makes \
                         most XSS attacks possible again.",
                    )
                    .fix("Remove 'unsafe-inline'; use nonces ('nonce-...') or hashes ('sha256-...'), optionally with 'strict-dynamic'.")
                    .penalty(10),
            );
        } else if script.iter().any(|(s, _)| s.unsafe_inline) {
            out.push(
                Finding::info(C, h, "'unsafe-inline' is neutralised by a nonce, hash or 'strict-dynamic'")
                    .detail("Modern browsers ignore 'unsafe-inline' in that case; it only acts as a fallback for very old browsers."),
            );
        }
        if script.iter().all(|(s, _)| s.unsafe_eval) {
            issues = true;
            out.push(
                Finding::warn(C, h, "script-src allows 'unsafe-eval'")
                    .detail("eval(), new Function(), setTimeout(string) and similar string-to-code APIs are allowed.")
                    .fix("Refactor to avoid eval and remove 'unsafe-eval' (use 'wasm-unsafe-eval' if only WebAssembly needs it).")
                    .penalty(5),
            );
        }
        if script.iter().all(|(s, _)| s.effective_broad()) {
            issues = true;
            out.push(
                Finding::warn(C, h, format!("script-src allows overly broad sources: {}", script[0].0.broad.join(" ")))
                    .detail(
                        "Wildcards and scheme-only sources (like https: or data:) allow scripts from practically \
                         any origin, so an attacker can host a payload anywhere.",
                    )
                    .fix("List specific hosts, or better: use nonces/hashes with 'strict-dynamic'.")
                    .penalty(10),
            );
        }
        if script.iter().all(|(s, _)| !s.insecure.is_empty()) {
            issues = true;
            out.push(
                Finding::warn(C, h, "script-src allows scripts over plain HTTP")
                    .detail(script[0].0.insecure.join(" "))
                    .fix("Only load scripts over https://.")
                    .penalty(3),
            );
        }
        if !issues {
            let (s, d) = &script[0];
            let how = if s.nonce_or_hash || s.strict_dynamic {
                "Scripts are restricted with nonces/hashes"
            } else {
                "Scripts are restricted"
            };
            out.push(Finding::pass(C, h, how).detail(format!("{} {}", d.name, d.values.join(" "))));
        }
    }

    // --- object-src --------------------------------------------------------
    if policies.iter().any(|p| {
        p.fetch("object-src")
            .is_some_and(|d| Sources::is_only_none(&d.values))
    }) {
        out.push(Finding::pass(
            C,
            h,
            "object-src is 'none' (plugins blocked)",
        ));
    } else {
        out.push(
            Finding::warn(C, h, "object-src is not 'none'")
                .detail("Plugin content (<object>, <embed>) can be abused to bypass script restrictions.")
                .fix("Add object-src 'none'.")
                .penalty(3),
        );
    }

    // --- base-uri (does not fall back to default-src) ----------------------
    if policies.iter().any(|p| {
        p.get("base-uri")
            .is_some_and(|d| Sources::classify(&d.values).broad.is_empty())
    }) {
        out.push(Finding::pass(C, h, "base-uri is restricted"));
    } else {
        out.push(
            Finding::warn(C, h, "base-uri is not restricted")
                .detail(
                    "An injected <base href> tag can redirect all relative script URLs to an attacker's \
                     server. base-uri does not fall back to default-src.",
                )
                .fix("Add base-uri 'self' (or 'none').")
                .penalty(3),
        );
    }

    // --- form-action (does not fall back to default-src) -------------------
    if policies.iter().all(|p| p.get("form-action").is_none()) {
        out.push(
            Finding::info(C, h, "form-action is not set")
                .detail("Forms may submit data to any origin; form-action does not fall back to default-src.")
                .fix("Add form-action 'self'."),
        );
    }

    // --- styles ------------------------------------------------------------
    if policies.iter().all(|p| {
        p.fetch("style-src")
            .is_some_and(|d| Sources::classify(&d.values).effective_unsafe_inline())
    }) {
        out.push(
            Finding::info(C, h, "style-src allows 'unsafe-inline'")
                .detail(
                    "Inline styles enable CSS injection (e.g. data exfiltration via attribute selectors). \
                     Lower risk than inline scripts, but worth tightening.",
                ),
        );
    }

    // --- extras --------------------------------------------------------------
    if policies
        .iter()
        .any(|p| p.get("require-trusted-types-for").is_some())
    {
        out.push(
            Finding::pass(C, h, "Trusted Types are enforced")
                .detail("Excellent: strong protection against DOM-based XSS."),
        );
    }
    if policies
        .iter()
        .any(|p| p.get("upgrade-insecure-requests").is_some())
    {
        out.push(Finding::info(C, h, "upgrade-insecure-requests is enabled"));
    }
    if policies
        .iter()
        .all(|p| p.get("report-uri").is_none() && p.get("report-to").is_none())
    {
        out.push(
            Finding::info(C, h, "No CSP violation reporting configured")
                .fix("Add report-to (with a Reporting-Endpoints header) to be notified of violations and attacks."),
        );
    }

    // --- unknown / deprecated directives -----------------------------------
    let mut seen = HashSet::new();
    for d in policies.iter().flat_map(|p| &p.directives) {
        if !seen.insert(d.name.as_str()) {
            continue;
        }
        if DEPRECATED_DIRECTIVES.contains(&d.name.as_str()) {
            out.push(Finding::info(
                C,
                h,
                format!("Deprecated directive '{}'", d.name),
            ));
        } else if !KNOWN_DIRECTIVES.contains(&d.name.as_str()) {
            out.push(
                Finding::warn(C, h, format!("Unknown directive '{}'", d.name))
                    .detail("Browsers ignore unknown directives. Is this a typo?")
                    .penalty(1),
            );
        }
    }
}

static META_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<meta\b[^>]*>").unwrap());
static HTTP_EQUIV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)\bhttp-equiv\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>/]+))"#).unwrap()
});
static CONTENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).unwrap()
});

fn attr(re: &Regex, tag: &str) -> Option<String> {
    let caps = re.captures(tag)?;
    let m = caps
        .get(1)
        .or_else(|| caps.get(2))
        .or_else(|| caps.get(3))?;
    Some(decode_entities(m.as_str()))
}

fn decode_entities(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Extract CSP policies set via `<meta http-equiv="Content-Security-Policy">`.
pub fn extract_meta_csp(html: &str) -> Vec<String> {
    META_TAG
        .find_iter(html)
        .filter_map(|m| {
            let tag = m.as_str();
            let equiv = attr(&HTTP_EQUIV, tag)?;
            if !equiv.trim().eq_ignore_ascii_case("content-security-policy") {
                return None;
            }
            attr(&CONTENT, tag)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Status;
    use crate::analysis::test_util::{has, hm};

    fn run(csp: &str) -> Vec<Finding> {
        let mut out = vec![];
        analyze(&hm(&[("content-security-policy", csp)]), None, &mut out);
        out
    }

    #[test]
    fn parse_ignores_duplicates() {
        let p = Policy::parse("script-src 'self'; SCRIPT-SRC *; img-src data:");
        assert_eq!(p.get("script-src").unwrap().values, vec!["'self'"]);
        assert_eq!(p.directives.len(), 2);
    }

    #[test]
    fn missing() {
        let mut out = vec![];
        analyze(&hm(&[]), None, &mut out);
        assert!(has(&out, Status::Fail, "Missing Content-Security-Policy"));
    }

    #[test]
    fn weak_policy() {
        let out = run("default-src * 'unsafe-inline' 'unsafe-eval'");
        assert!(has(&out, Status::Warning, "'unsafe-inline'"));
        assert!(has(&out, Status::Warning, "'unsafe-eval'"));
        assert!(has(&out, Status::Warning, "overly broad"));
        assert!(has(&out, Status::Warning, "object-src"));
        assert!(has(&out, Status::Warning, "base-uri"));
    }

    #[test]
    fn strict_policy() {
        let out = run(
            "default-src 'none'; script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https:; \
             object-src 'none'; base-uri 'none'; form-action 'self'; report-to csp",
        );
        assert!(
            out.iter()
                .all(|f| f.status != Status::Warning && f.status != Status::Fail),
            "{out:#?}"
        );
        assert!(has(&out, Status::Pass, "nonces/hashes"));
        assert!(has(&out, Status::Info, "neutralised"));
    }

    #[test]
    fn multiple_policies_intersect() {
        // The second policy fixes the weakness of the first one.
        let out = run("script-src 'unsafe-inline', script-src 'self'");
        assert!(!has(&out, Status::Warning, "'unsafe-inline'"));
    }

    #[test]
    fn unknown_directive() {
        let out = run("default-src 'self'; script-scr 'self'");
        assert!(has(&out, Status::Warning, "Unknown directive 'script-scr'"));
    }

    #[test]
    fn report_only() {
        let mut out = vec![];
        analyze(
            &hm(&[("content-security-policy-report-only", "default-src 'self'")]),
            None,
            &mut out,
        );
        assert!(has(&out, Status::Fail, "report-only"));
    }

    #[test]
    fn meta_tag() {
        let html = r#"<html><head><meta charset="utf-8"><META HTTP-EQUIV='Content-Security-Policy' content="default-src 'self'; frame-ancestors 'none'"></head></html>"#;
        assert_eq!(
            extract_meta_csp(html),
            vec!["default-src 'self'; frame-ancestors 'none'"]
        );
        let mut out = vec![];
        let summary = analyze(&hm(&[]), Some(html), &mut out);
        assert!(has(&out, Status::Warning, "only set via a <meta>"));
        assert!(has(&out, Status::Info, "'frame-ancestors' is ignored"));
        assert!(summary.frame_ancestors.is_none());
    }

    #[test]
    fn meta_report_only_is_not_matched() {
        let html = r#"<meta http-equiv="Content-Security-Policy-Report-Only" content="default-src 'self'">"#;
        assert!(extract_meta_csp(html).is_empty());
    }
}
