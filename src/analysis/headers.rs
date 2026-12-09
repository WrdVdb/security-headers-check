//! The "classic" security headers plus information disclosure and
//! deprecated headers.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use reqwest::header::HeaderMap;

use super::{Category, Finding, header_value, header_values};

const C: Category = Category::Headers;

// ---------------------------------------------------------------------------
// Clickjacking: X-Frame-Options / CSP frame-ancestors
// ---------------------------------------------------------------------------

pub fn clickjacking(
    headers: &HeaderMap,
    frame_ancestors: Option<&[String]>,
    out: &mut Vec<Finding>,
) {
    let xfo_values = header_values(headers, "x-frame-options");

    if let Some(fa) = frame_ancestors {
        let broad = fa
            .iter()
            .any(|v| matches!(v.to_ascii_lowercase().as_str(), "*" | "https:" | "http:"));
        if broad {
            out.push(
                Finding::warn(C, "Content-Security-Policy", "frame-ancestors allows any site to frame this page")
                    .detail(format!("frame-ancestors {}", fa.join(" ")))
                    .fix("Use frame-ancestors 'self' or 'none' unless embedding by any site is intended.")
                    .penalty(5),
            );
        } else {
            out.push(
                Finding::pass(
                    C,
                    "Content-Security-Policy",
                    "Clickjacking protection via CSP frame-ancestors",
                )
                .detail(format!("frame-ancestors {}", fa.join(" "))),
            );
        }
        if xfo_values.is_empty() {
            out.push(
                Finding::info(
                    C,
                    "X-Frame-Options",
                    "X-Frame-Options not set (covered by frame-ancestors)",
                )
                .detail("frame-ancestors supersedes X-Frame-Options in all modern browsers."),
            );
        }
        return;
    }

    let Some(first) = xfo_values.first() else {
        out.push(
            Finding::fail(C, "X-Frame-Options", "Missing X-Frame-Options header (and no CSP frame-ancestors)")
                .detail("The page can be embedded in an <iframe> on any site, which enables clickjacking attacks.")
                .fix("X-Frame-Options: DENY (or SAMEORIGIN), or better: Content-Security-Policy: frame-ancestors 'none'")
                .penalty(15),
        );
        return;
    };

    let distinct: HashSet<String> = xfo_values
        .iter()
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_ascii_uppercase())
        .collect();
    if distinct.len() > 1 {
        out.push(
            Finding::fail(C, "X-Frame-Options", "Conflicting X-Frame-Options values")
                .detail(format!(
                    "{}: browsers may ignore the header entirely.",
                    xfo_values.join(", ")
                ))
                .fix("Send exactly one X-Frame-Options header with DENY or SAMEORIGIN.")
                .penalty(12),
        );
        return;
    }

    let upper = first.to_ascii_uppercase();
    match upper.as_str() {
        "DENY" | "SAMEORIGIN" => out.push(Finding::pass(
            C,
            "X-Frame-Options",
            format!("X-Frame-Options: {first}"),
        )),
        s if s.starts_with("ALLOW-FROM") => out.push(
            Finding::warn(
                C,
                "X-Frame-Options",
                "X-Frame-Options ALLOW-FROM is not supported by modern browsers",
            )
            .detail("Modern browsers ignore ALLOW-FROM, which leaves the page unprotected.")
            .fix("Use Content-Security-Policy: frame-ancestors https://allowed.example instead.")
            .penalty(12),
        ),
        _ => out.push(
            Finding::fail(
                C,
                "X-Frame-Options",
                format!("Invalid X-Frame-Options value '{first}'"),
            )
            .fix("X-Frame-Options: DENY or SAMEORIGIN")
            .penalty(15),
        ),
    }
}

// ---------------------------------------------------------------------------
// X-Content-Type-Options
// ---------------------------------------------------------------------------

pub fn content_type_options(headers: &HeaderMap, out: &mut Vec<Finding>) {
    const H: &str = "X-Content-Type-Options";
    match header_value(headers, "x-content-type-options") {
        Some(v) if v.eq_ignore_ascii_case("nosniff") => out.push(Finding::pass(C, H, "X-Content-Type-Options: nosniff")),
        Some(v) => out.push(
            Finding::fail(C, H, format!("Invalid X-Content-Type-Options value '{v}'"))
                .fix("X-Content-Type-Options: nosniff")
                .penalty(10),
        ),
        None => out.push(
            Finding::fail(C, H, "Missing X-Content-Type-Options header")
                .detail(
                    "Without nosniff, browsers may guess (sniff) the content type and e.g. execute an \
                     uploaded file as a script or stylesheet (MIME confusion).",
                )
                .fix("X-Content-Type-Options: nosniff")
                .penalty(10),
        ),
    }
}

// ---------------------------------------------------------------------------
// Referrer-Policy
// ---------------------------------------------------------------------------

const REFERRER_POLICIES: &[&str] = &[
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

pub fn referrer_policy(headers: &HeaderMap, out: &mut Vec<Finding>) {
    const H: &str = "Referrer-Policy";
    let values = header_values(headers, "referrer-policy");
    if values.is_empty() {
        out.push(
            Finding::fail(C, H, "Missing Referrer-Policy header")
                .detail(
                    "Controls how much of the URL is sent to other sites in the Referer header. URLs can \
                     contain tokens, IDs or search terms. Browsers default to strict-origin-when-cross-origin, \
                     but setting it explicitly guarantees consistent behaviour.",
                )
                .fix("Referrer-Policy: strict-origin-when-cross-origin (or no-referrer / same-origin)")
                .penalty(8),
        );
        return;
    }

    // With a list, the last value the browser understands wins.
    let effective = values
        .iter()
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .rfind(|t| REFERRER_POLICIES.contains(&t.as_str()));

    match effective.as_deref() {
        None => out.push(
            Finding::fail(C, H, format!("Invalid Referrer-Policy value '{}'", values.join(", ")))
                .fix("Referrer-Policy: strict-origin-when-cross-origin")
                .penalty(8),
        ),
        Some("unsafe-url") => out.push(
            Finding::fail(C, H, "Referrer-Policy: unsafe-url leaks full URLs")
                .detail("The full URL (path and query string) is sent to every site, even over plain HTTP.")
                .fix("Referrer-Policy: strict-origin-when-cross-origin")
                .penalty(8),
        ),
        Some("no-referrer-when-downgrade") => out.push(
            Finding::warn(C, H, "Referrer-Policy: no-referrer-when-downgrade sends full URLs to other sites")
                .fix("Referrer-Policy: strict-origin-when-cross-origin")
                .penalty(4),
        ),
        Some(p @ ("origin" | "origin-when-cross-origin")) => out.push(
            Finding::warn(C, H, format!("Referrer-Policy: {p} also sends the origin on HTTPS → HTTP"))
                .fix("Use the strict- variant: strict-origin or strict-origin-when-cross-origin.")
                .penalty(1),
        ),
        Some(p) => out.push(Finding::pass(C, H, format!("Referrer-Policy: {p}"))),
    }
}

// ---------------------------------------------------------------------------
// Permissions-Policy (and Feature-Policy)
// ---------------------------------------------------------------------------

const POWERFUL_FEATURES: &[&str] = &[
    "camera",
    "microphone",
    "geolocation",
    "payment",
    "usb",
    "display-capture",
];

pub fn permissions_policy(headers: &HeaderMap, out: &mut Vec<Finding>) {
    const H: &str = "Permissions-Policy";
    let values = header_values(headers, "permissions-policy");
    if values.is_empty() {
        if header_value(headers, "feature-policy").is_some() {
            out.push(
                Finding::warn(C, H, "Only the deprecated Feature-Policy header is set")
                    .detail("Feature-Policy was replaced by Permissions-Policy (with a different syntax).")
                    .fix("Permissions-Policy: camera=(), microphone=(), geolocation=()")
                    .penalty(6),
            );
        } else {
            out.push(
                Finding::fail(C, H, "Missing Permissions-Policy header")
                    .detail(
                        "Permissions-Policy controls which browser features (camera, microphone, \
                         geolocation, payment, ...) the page and embedded iframes may use. It limits the \
                         damage of XSS and malicious third-party scripts.",
                    )
                    .fix("Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()")
                    .penalty(8),
            );
        }
        return;
    }

    let joined = values.join(", ");
    let items: Vec<&str> = joined
        .split(',')
        .map(str::trim)
        .filter(|i| !i.is_empty())
        .collect();
    let invalid: Vec<&str> = items.iter().copied().filter(|i| !i.contains('=')).collect();
    if invalid.is_empty() {
        out.push(Finding::pass(C, H, "Permissions-Policy is set").detail(joined.clone()));
    } else {
        out.push(
            Finding::warn(C, H, "Permissions-Policy has invalid syntax")
                .detail(format!(
                    "Invalid items: {}. This looks like the old Feature-Policy syntax (e.g. \"camera 'none'\").",
                    invalid.join(", ")
                ))
                .fix("Use the structured syntax: camera=(), geolocation=(self)")
                .penalty(5),
        );
    }

    let mut configured = HashSet::new();
    let mut wildcard = Vec::new();
    for item in &items {
        if let Some((feature, allow)) = item.split_once('=') {
            let feature = feature.trim().to_ascii_lowercase();
            if allow.trim() == "*" {
                wildcard.push(feature.clone());
            }
            configured.insert(feature);
        }
    }
    if !wildcard.is_empty() {
        out.push(
            Finding::info(C, H, format!("Features allowed for every origin: {}", wildcard.join(", ")))
                .detail("'*' lets any embedded iframe use these features (after the user grants permission)."),
        );
    }
    let missing: Vec<&str> = POWERFUL_FEATURES
        .iter()
        .copied()
        .filter(|f| !configured.contains(*f))
        .collect();
    if !missing.is_empty() && invalid.is_empty() {
        out.push(
            Finding::info(
                C,
                H,
                format!("Powerful features not restricted: {}", missing.join(", ")),
            )
            .fix("Disable features you don't use, e.g. camera=(), microphone=()"),
        );
    }
}

// ---------------------------------------------------------------------------
// COOP / COEP / CORP
// ---------------------------------------------------------------------------

/// The value of a structured header without parameters (`same-origin; report-to="x"`).
fn token(headers: &HeaderMap, name: &str) -> Option<String> {
    header_value(headers, name).map(|v| {
        v.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .to_ascii_lowercase()
    })
}

pub fn cross_origin_isolation(headers: &HeaderMap, out: &mut Vec<Finding>) {
    const COOP: &str = "Cross-Origin-Opener-Policy";
    const COEP: &str = "Cross-Origin-Embedder-Policy";
    const CORP: &str = "Cross-Origin-Resource-Policy";

    let coop = token(headers, "cross-origin-opener-policy");
    match coop.as_deref() {
        Some(v @ ("same-origin" | "same-origin-allow-popups" | "noopener-allow-popups")) => {
            out.push(Finding::pass(C, COOP, format!("Cross-Origin-Opener-Policy: {v}")))
        }
        Some("unsafe-none") => out.push(
            Finding::warn(C, COOP, "Cross-Origin-Opener-Policy is explicitly unsafe-none")
                .fix("Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups)")
                .penalty(3),
        ),
        Some(v) => out.push(
            Finding::warn(C, COOP, format!("Invalid Cross-Origin-Opener-Policy value '{v}'"))
                .fix("Cross-Origin-Opener-Policy: same-origin")
                .penalty(3),
        ),
        None => out.push(
            Finding::warn(C, COOP, "Missing Cross-Origin-Opener-Policy header")
                .detail(
                    "COOP isolates your window from cross-origin windows (popups and openers), protecting \
                     against XS-Leaks, Spectre-style attacks and window.opener abuse.",
                )
                .fix("Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups if you rely on OAuth/payment popups)")
                .penalty(3),
        ),
    }

    match token(headers, "cross-origin-resource-policy").as_deref() {
        Some(v @ ("same-origin" | "same-site")) => {
            out.push(Finding::pass(C, CORP, format!("Cross-Origin-Resource-Policy: {v}")))
        }
        Some("cross-origin") => out.push(
            Finding::info(C, CORP, "Cross-Origin-Resource-Policy: cross-origin")
                .detail("Any site may embed this resource. Fine for public assets and CDNs."),
        ),
        Some(v) => out.push(
            Finding::warn(C, CORP, format!("Invalid Cross-Origin-Resource-Policy value '{v}'"))
                .fix("Cross-Origin-Resource-Policy: same-origin")
                .penalty(2),
        ),
        None => out.push(
            Finding::warn(C, CORP, "Missing Cross-Origin-Resource-Policy header")
                .detail(
                    "CORP stops other sites from loading this resource with no-cors requests (<img>, <script>, ...), \
                     mitigating Spectre-style side-channel leaks.",
                )
                .fix("Cross-Origin-Resource-Policy: same-origin (or same-site)")
                .penalty(2),
        ),
    }

    match token(headers, "cross-origin-embedder-policy").as_deref() {
        Some(v @ ("require-corp" | "credentialless")) => {
            let isolated = coop.as_deref() == Some("same-origin");
            out.push(
                Finding::pass(C, COEP, format!("Cross-Origin-Embedder-Policy: {v}")).detail(if isolated {
                    "Together with COOP same-origin, the page is cross-origin isolated."
                } else {
                    "Add Cross-Origin-Opener-Policy: same-origin to become cross-origin isolated."
                }),
            );
        }
        Some(v) => out.push(Finding::info(C, COEP, format!("Cross-Origin-Embedder-Policy: {v}"))),
        None => out.push(
            Finding::info(C, COEP, "Cross-Origin-Embedder-Policy is not set")
                .detail(
                    "Only needed for cross-origin isolation (SharedArrayBuffer, precise timers). It can break \
                     third-party embeds, so it is not required.",
                ),
        ),
    }
}

// ---------------------------------------------------------------------------
// Miscellaneous
// ---------------------------------------------------------------------------

pub fn misc(headers: &HeaderMap, out: &mut Vec<Finding>) {
    match header_value(headers, "content-type") {
        None => out.push(
            Finding::warn(C, "Content-Type", "Missing Content-Type header")
                .detail("Browsers have to guess the content type (MIME sniffing).")
                .penalty(2),
        ),
        Some(ct) => {
            let l = ct.to_ascii_lowercase();
            if l.starts_with("text/html") && !l.contains("charset") {
                out.push(
                    Finding::info(C, "Content-Type", "Content-Type has no charset")
                        .detail(ct)
                        .fix("Content-Type: text/html; charset=utf-8"),
                );
            }
        }
    }

    // Responses that set cookies should not be stored in shared caches.
    if headers.contains_key("set-cookie") {
        let cc = header_values(headers, "cache-control")
            .join(", ")
            .to_ascii_lowercase();
        if !(cc.contains("no-store") || cc.contains("private")) {
            out.push(
                Finding::warn(C, "Cache-Control", "Response sets cookies but may be stored in shared caches")
                    .detail(
                        "Without Cache-Control: private or no-store, a CDN or proxy might cache this response \
                         (including Set-Cookie) and serve it to other users.",
                    )
                    .fix("Cache-Control: no-store (or private) on responses that set session cookies.")
                    .penalty(2),
            );
        }
    }

    if headers.contains_key("reporting-endpoints") || headers.contains_key("report-to") {
        out.push(Finding::pass(
            C,
            "Reporting-Endpoints",
            "Reporting API is configured",
        ));
    }
    if headers.contains_key("nel") {
        out.push(Finding::info(C, "NEL", "Network Error Logging is enabled"));
    }
    if headers.contains_key("clear-site-data") {
        out.push(
            Finding::info(C, "Clear-Site-Data", "Clear-Site-Data is sent")
                .detail("Usually only wanted on logout responses; on a regular page it wipes the visitor's data."),
        );
    }
}

// ---------------------------------------------------------------------------
// Information disclosure
// ---------------------------------------------------------------------------

static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+\.\d+|/\s*v?\d").unwrap());

/// (header, display name, explanation, penalty)
const LEAKY_HEADERS: &[(&str, &str, &str, u32)] = &[
    (
        "x-powered-by",
        "X-Powered-By",
        "reveals the framework or language in use",
        3,
    ),
    (
        "x-aspnet-version",
        "X-AspNet-Version",
        "reveals the exact ASP.NET version",
        3,
    ),
    (
        "x-aspnetmvc-version",
        "X-AspNetMvc-Version",
        "reveals the exact ASP.NET MVC version",
        3,
    ),
    (
        "x-generator",
        "X-Generator",
        "reveals the CMS or generator",
        2,
    ),
    (
        "x-runtime",
        "X-Runtime",
        "reveals server timing / framework (Rails)",
        1,
    ),
    (
        "x-backend-server",
        "X-Backend-Server",
        "reveals internal host names",
        3,
    ),
    (
        "x-debug-token",
        "X-Debug-Token",
        "indicates a debug profiler is enabled (Symfony)",
        5,
    ),
    (
        "x-debug-token-link",
        "X-Debug-Token-Link",
        "exposes a link to the debug profiler",
        5,
    ),
    (
        "sourcemap",
        "SourceMap",
        "exposes source maps with the original source code",
        2,
    ),
    (
        "x-sourcemap",
        "X-SourceMap",
        "exposes source maps with the original source code",
        2,
    ),
];

pub fn disclosure(headers: &HeaderMap, out: &mut Vec<Finding>) {
    const D: Category = Category::Disclosure;

    if let Some(server) = header_value(headers, "server") {
        if VERSION.is_match(&server) {
            out.push(
                Finding::warn(D, "Server", format!("Server header reveals a version: {server}"))
                    .detail("Version numbers make it easy to look up known vulnerabilities (CVEs) for your exact software.")
                    .fix("Hide the version (nginx: server_tokens off; Apache: ServerTokens Prod; IIS: removeServerHeader).")
                    .penalty(3),
            );
        } else {
            out.push(
                Finding::info(D, "Server", format!("Server: {server}"))
                    .detail("Reveals the software in use, but no version."),
            );
        }
    }

    for (name, display, why, penalty) in LEAKY_HEADERS {
        if let Some(v) = header_value(headers, name) {
            out.push(
                Finding::warn(D, *display, format!("{display}: {v}"))
                    .detail(format!(
                        "This header {why}, which helps attackers fingerprint the stack."
                    ))
                    .fix(format!("Remove the {display} header."))
                    .penalty(*penalty),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Deprecated headers
// ---------------------------------------------------------------------------

pub fn deprecated(headers: &HeaderMap, out: &mut Vec<Finding>) {
    const D: Category = Category::Deprecated;

    if let Some(v) = header_value(headers, "x-xss-protection") {
        if v.starts_with('0') {
            out.push(Finding::pass(
                D,
                "X-XSS-Protection",
                "X-XSS-Protection: 0 (legacy XSS auditor disabled)",
            ));
        } else {
            out.push(
                Finding::warn(D, "X-XSS-Protection", format!("X-XSS-Protection: {v} is deprecated"))
                    .detail(
                        "The XSS auditor has been removed from all modern browsers. In older browsers it could \
                         even introduce XS-Leak and XSS vulnerabilities.",
                    )
                    .fix("Remove the header or set X-XSS-Protection: 0, and rely on Content-Security-Policy.")
                    .penalty(1),
            );
        }
    }

    if header_value(headers, "expect-ct").is_some() {
        out.push(
            Finding::info(D, "Expect-CT", "Expect-CT is deprecated").detail(
                "Browsers enforce Certificate Transparency by default; the header can be removed.",
            ),
        );
    }

    for name in ["public-key-pins", "public-key-pins-report-only"] {
        if header_value(headers, name).is_some() {
            out.push(
                Finding::warn(D, "Public-Key-Pins", "HTTP Public Key Pinning (HPKP) is deprecated and dangerous")
                    .detail("HPKP was removed from browsers; a misconfiguration could lock users out of the site.")
                    .fix("Remove the header.")
                    .penalty(2),
            );
            break;
        }
    }

    if header_value(headers, "feature-policy").is_some()
        && headers.contains_key("permissions-policy")
    {
        out.push(
            Finding::info(D, "Feature-Policy", "Feature-Policy is deprecated")
                .detail("Permissions-Policy is already set; the old header can be removed."),
        );
    }

    if header_value(headers, "p3p").is_some() {
        out.push(Finding::info(
            D,
            "P3P",
            "P3P is obsolete and can be removed",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Status;
    use crate::analysis::test_util::{has, hm};

    #[test]
    fn clickjacking_variants() {
        let mut out = vec![];
        clickjacking(&hm(&[]), None, &mut out);
        assert!(has(&out, Status::Fail, "Missing X-Frame-Options"));

        let mut out = vec![];
        clickjacking(&hm(&[("x-frame-options", "sameorigin")]), None, &mut out);
        assert!(has(&out, Status::Pass, "X-Frame-Options"));

        let mut out = vec![];
        clickjacking(
            &hm(&[("x-frame-options", "ALLOW-FROM https://a.example")]),
            None,
            &mut out,
        );
        assert!(has(&out, Status::Warning, "ALLOW-FROM"));

        let mut out = vec![];
        clickjacking(&hm(&[]), Some(&["'none'".to_string()]), &mut out);
        assert!(has(&out, Status::Pass, "frame-ancestors"));

        let mut out = vec![];
        clickjacking(
            &hm(&[
                ("x-frame-options", "DENY"),
                ("x-frame-options", "SAMEORIGIN"),
            ]),
            None,
            &mut out,
        );
        assert!(has(&out, Status::Fail, "Conflicting"));
    }

    #[test]
    fn referrer() {
        let mut out = vec![];
        referrer_policy(
            &hm(&[(
                "referrer-policy",
                "no-referrer, strict-origin-when-cross-origin",
            )]),
            &mut out,
        );
        assert!(has(&out, Status::Pass, "strict-origin-when-cross-origin"));

        let mut out = vec![];
        referrer_policy(&hm(&[("referrer-policy", "unsafe-url")]), &mut out);
        assert!(has(&out, Status::Fail, "unsafe-url"));

        let mut out = vec![];
        referrer_policy(&hm(&[("referrer-policy", "bogus")]), &mut out);
        assert!(has(&out, Status::Fail, "Invalid"));
    }

    #[test]
    fn permissions() {
        let mut out = vec![];
        permissions_policy(
            &hm(&[("permissions-policy", "camera 'none'; microphone 'none'")]),
            &mut out,
        );
        assert!(has(&out, Status::Warning, "invalid syntax"));

        let mut out = vec![];
        permissions_policy(
            &hm(&[("permissions-policy", "camera=(), geolocation=*")]),
            &mut out,
        );
        assert!(has(&out, Status::Pass, "Permissions-Policy is set"));
        assert!(has(&out, Status::Info, "every origin: geolocation"));
        assert!(has(&out, Status::Info, "microphone"));
    }

    #[test]
    fn server_version() {
        let mut out = vec![];
        disclosure(
            &hm(&[
                ("server", "Apache/2.4.41 (Ubuntu)"),
                ("x-powered-by", "PHP/8.1"),
            ]),
            &mut out,
        );
        assert!(has(&out, Status::Warning, "reveals a version"));
        assert!(has(&out, Status::Warning, "X-Powered-By"));

        let mut out = vec![];
        disclosure(&hm(&[("server", "cloudflare")]), &mut out);
        assert!(has(&out, Status::Info, "Server: cloudflare"));
    }

    #[test]
    fn xss_protection() {
        let mut out = vec![];
        deprecated(&hm(&[("x-xss-protection", "1; mode=block")]), &mut out);
        assert!(has(&out, Status::Warning, "deprecated"));
        let mut out = vec![];
        deprecated(&hm(&[("x-xss-protection", "0")]), &mut out);
        assert!(has(&out, Status::Pass, "X-XSS-Protection: 0"));
    }

    #[test]
    fn coop_with_params() {
        let mut out = vec![];
        cross_origin_isolation(
            &hm(&[
                (
                    "cross-origin-opener-policy",
                    "same-origin; report-to=\"coop\"",
                ),
                ("cross-origin-embedder-policy", "require-corp"),
                ("cross-origin-resource-policy", "same-site"),
            ]),
            &mut out,
        );
        assert!(out.iter().all(|f| f.status == Status::Pass), "{out:#?}");
    }
}
