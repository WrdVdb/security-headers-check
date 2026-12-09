//! CORS misconfiguration. The scanner sends a made-up `Origin` header; if the
//! server echoes it back, it trusts *any* origin.

use reqwest::header::HeaderMap;

use super::{Category, Finding, header_value};

const C: Category = Category::Cors;
const H: &str = "Access-Control-Allow-Origin";

pub fn analyze(headers: &HeaderMap, probe_origin: Option<&str>, out: &mut Vec<Finding>) {
    let Some(acao) = header_value(headers, "access-control-allow-origin") else {
        if let Some(origin) = probe_origin {
            out.push(
                Finding::pass(C, H, "CORS does not trust arbitrary origins").detail(format!(
                    "A request with Origin: {origin} got no Access-Control-Allow-Origin back."
                )),
            );
        }
        return;
    };

    let credentials = header_value(headers, "access-control-allow-credentials")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    if let Some(origin) = probe_origin.filter(|o| acao.eq_ignore_ascii_case(o)) {
        if credentials {
            out.push(
                Finding::fail(C, H, "CORS reflects any Origin and allows credentials")
                    .detail(format!(
                        "The server echoed our test origin ({origin}) together with \
                         Access-Control-Allow-Credentials: true. Any website can make authenticated requests on \
                         behalf of logged-in visitors and read the responses."
                    ))
                    .fix("Check the Origin against an explicit allowlist before echoing it.")
                    .penalty(20),
            );
        } else {
            out.push(
                Finding::warn(C, H, "CORS reflects any Origin")
                    .detail(format!(
                        "The server echoed our test origin ({origin}), so any website can read responses from \
                         this URL (without cookies)."
                    ))
                    .fix("Check the Origin against an explicit allowlist, or use * deliberately for public data.")
                    .penalty(5),
            );
        }
    } else if acao == "*" {
        if credentials {
            out.push(
                Finding::warn(
                    C,
                    H,
                    "Access-Control-Allow-Origin: * combined with Allow-Credentials: true",
                )
                .detail("Browsers reject this combination; it points to a CORS misconfiguration.")
                .penalty(2),
            );
        } else {
            out.push(Finding::info(C, H, "CORS allows any origin (*)").detail(
                "Fine for public resources and APIs, but make sure no private data is served here.",
            ));
        }
    } else if acao.eq_ignore_ascii_case("null") {
        out.push(
            Finding::new(
                C,
                if credentials {
                    super::Status::Fail
                } else {
                    super::Status::Warning
                },
                H,
                "CORS trusts the 'null' origin",
            )
            .detail("Any site can obtain the 'null' origin via sandboxed iframes or data: URLs.")
            .fix("Never allow the 'null' origin.")
            .penalty(if credentials { 15 } else { 5 }),
        );
    } else {
        out.push(Finding::pass(C, H, format!("CORS is restricted to {acao}")));
        let vary = header_value(headers, "vary")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !(vary.contains("origin") || vary.contains('*')) {
            out.push(
                Finding::warn(C, "Vary", "Vary: Origin is missing for a specific CORS origin")
                    .detail(
                        "When Access-Control-Allow-Origin depends on the request, caches must know the response \
                         varies per Origin; otherwise a cached response can be served for the wrong origin.",
                    )
                    .fix("Vary: Origin")
                    .penalty(1),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Status;
    use crate::analysis::test_util::{has, hm};

    const PROBE: &str = "https://probe.invalid";

    #[test]
    fn reflected_with_credentials() {
        let mut out = vec![];
        analyze(
            &hm(&[
                ("access-control-allow-origin", PROBE),
                ("access-control-allow-credentials", "true"),
            ]),
            Some(PROBE),
            &mut out,
        );
        assert!(has(&out, Status::Fail, "reflects any Origin"));
    }

    #[test]
    fn specific_origin_without_vary() {
        let mut out = vec![];
        analyze(
            &hm(&[("access-control-allow-origin", "https://app.example")]),
            Some(PROBE),
            &mut out,
        );
        assert!(has(&out, Status::Pass, "restricted"));
        assert!(has(&out, Status::Warning, "Vary"));
    }

    #[test]
    fn no_cors() {
        let mut out = vec![];
        analyze(&hm(&[]), Some(PROBE), &mut out);
        assert!(has(&out, Status::Pass, "does not trust"));
        let mut out = vec![];
        analyze(&hm(&[]), None, &mut out);
        assert!(out.is_empty());
    }
}
