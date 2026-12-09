//! Set-Cookie flags: Secure, HttpOnly, SameSite and cookie prefixes.

use reqwest::header::HeaderMap;
use url::Url;

use super::{Category, Finding, Status, header_values};

const C: Category = Category::Cookies;

#[derive(Debug, Default, PartialEq)]
pub struct SetCookie {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    pub domain: Option<String>,
    pub path: Option<String>,
}

impl SetCookie {
    pub fn parse(raw: &str) -> Option<SetCookie> {
        let mut parts = raw.split(';');
        let (name, _value) = parts.next()?.split_once('=')?;
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        let mut c = SetCookie {
            name: name.to_string(),
            ..Default::default()
        };
        for attr in parts {
            let (key, val) = match attr.split_once('=') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), Some(v.trim().to_string())),
                None => (attr.trim().to_ascii_lowercase(), None),
            };
            match key.as_str() {
                "secure" => c.secure = true,
                "httponly" => c.http_only = true,
                "samesite" => c.same_site = val.map(|v| v.to_ascii_lowercase()),
                "domain" => c.domain = val,
                "path" => c.path = val,
                _ => {}
            }
        }
        Some(c)
    }

    /// Heuristic: does the name look like a session / auth cookie?
    /// (CSRF token cookies are excluded: those often must be readable by JS.)
    pub fn looks_sensitive(&self) -> bool {
        let n = self.name.to_ascii_lowercase();
        if ["csrf", "xsrf", "forgery"].iter().any(|k| n.contains(k)) {
            return false;
        }
        ["sess", "sid", "auth", "token", "jwt", "login", "remember"]
            .iter()
            .any(|k| n.contains(k))
    }
}

pub fn analyze(final_url: &Url, headers: &HeaderMap, out: &mut Vec<Finding>) {
    let https = final_url.scheme() == "https";

    for raw in header_values(headers, "set-cookie") {
        let Some(c) = SetCookie::parse(&raw) else {
            continue;
        };
        let header = format!("Set-Cookie: {}", c.name);
        let mut problems: Vec<String> = Vec::new();
        let mut penalty = 0;
        let mut status = Status::Warning;
        let sensitive = c.looks_sensitive();

        if https && !c.secure {
            problems
                .push("missing Secure: the cookie can also be sent over unencrypted HTTP".into());
            penalty += if sensitive { 5 } else { 3 };
        }
        if !c.http_only {
            if sensitive {
                problems.push("missing HttpOnly on what looks like a session/auth cookie: readable by JavaScript (and XSS)".into());
                penalty += 4;
            } else {
                problems.push(
                    "missing HttpOnly: readable by JavaScript (fine only if scripts need it)"
                        .into(),
                );
                penalty += 1;
            }
        }
        match c.same_site.as_deref() {
            None => {
                problems.push(
                    "no SameSite attribute (browsers default to Lax; set it explicitly)".into(),
                );
                penalty += 1;
            }
            Some("none") if !c.secure => {
                problems.push("SameSite=None without Secure: browsers reject this cookie".into());
                penalty += 3;
                status = Status::Fail;
            }
            Some("none") => {
                problems.push("SameSite=None: sent along with cross-site requests (CSRF risk if this is a session cookie)".into());
                if sensitive {
                    penalty += 1;
                }
            }
            Some("lax" | "strict") => {}
            Some(other) => {
                problems.push(format!("invalid SameSite value '{other}'"));
                penalty += 1;
            }
        }
        if c.name.starts_with("__Secure-") && !c.secure {
            problems.push(
                "__Secure- prefix requires the Secure attribute: browsers reject this cookie"
                    .into(),
            );
            penalty += 3;
            status = Status::Fail;
        }
        if c.name.starts_with("__Host-")
            && (!c.secure || c.domain.is_some() || c.path.as_deref() != Some("/"))
        {
            problems.push(
                "__Host- prefix requires Secure, Path=/ and no Domain: browsers reject this cookie"
                    .into(),
            );
            penalty += 3;
            status = Status::Fail;
        }

        if problems.is_empty() {
            let flags = format!(
                "{}HttpOnly; SameSite={}",
                if c.secure { "Secure; " } else { "" },
                c.same_site.as_deref().unwrap_or("")
            );
            out.push(
                Finding::pass(C, header, format!("Cookie '{}' has secure flags", c.name))
                    .detail(flags),
            );
        } else {
            let title = format!("Cookie '{}' has insecure flags", c.name);
            out.push(
                Finding::new(C, status, header, title)
                    .detail(problems.iter().map(|p| format!("• {p}")).collect::<Vec<_>>().join("\n"))
                    .fix(format!(
                        "Set-Cookie: {}=...; Secure; HttpOnly; SameSite=Lax; Path=/ (consider the __Host- prefix)",
                        c.name
                    ))
                    .penalty(penalty),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::test_util::{has, hm};

    #[test]
    fn parse() {
        let c =
            SetCookie::parse("__Host-id=abc; Path=/; Secure; HttpOnly; SameSite=Strict").unwrap();
        assert_eq!(c.name, "__Host-id");
        assert!(c.secure && c.http_only);
        assert_eq!(c.same_site.as_deref(), Some("strict"));
        assert_eq!(c.path.as_deref(), Some("/"));
        assert!(SetCookie::parse("garbage").is_none());
    }

    #[test]
    fn flags() {
        let url = Url::parse("https://example.com").unwrap();
        let mut out = vec![];
        analyze(
            &url,
            &hm(&[
                ("set-cookie", "PHPSESSID=1; path=/"),
                ("set-cookie", "ok=1; Secure; HttpOnly; SameSite=Lax"),
                ("set-cookie", "x=1; SameSite=None"),
                ("set-cookie", "__Host-a=1; Secure; Path=/app"),
            ]),
            &mut out,
        );
        assert!(has(&out, Status::Warning, "'PHPSESSID' has insecure"));
        assert!(has(&out, Status::Pass, "'ok' has secure"));
        assert!(has(&out, Status::Fail, "'x'"));
        assert!(has(&out, Status::Fail, "'__Host-a'"));
    }
}
