//! HTTPS usage, redirect chain, the HTTP → HTTPS redirect and HTTP authentication.

use super::{AnalysisInput, Category, Credentials, Finding, header_values};
use crate::scanner::HttpProbe;

const T: Category = Category::Transport;
const AUTH: &str = "Authentication";

/// Findings about HTTP authentication (`401` / `WWW-Authenticate`).
pub fn authentication(input: &AnalysisInput, out: &mut Vec<Finding>) {
    let challenges = header_values(input.headers, "www-authenticate");
    let basic_challenge = challenges
        .iter()
        .any(|c| c.to_ascii_lowercase().starts_with("basic"));
    let plain_http = input.final_url.scheme() == "http";

    // Basic credentials are only base64-encoded, so over HTTP they are readable
    // by anyone on the network path.
    if plain_http && (basic_challenge || input.credentials == Credentials::Sent) {
        out.push(
            Finding::fail(T, AUTH, "Basic authentication over unencrypted HTTP")
                .detail(
                    "Basic authentication sends the username and password base64-encoded \
                     (not encrypted) with every request. Over plain HTTP anyone on the network \
                     path can read them.",
                )
                .fix("Only offer authentication over HTTPS.")
                .penalty(10),
        );
    }

    if input.status != 401 {
        if input.credentials == Credentials::Sent {
            out.push(Finding::info(
                T,
                AUTH,
                "Scanned with HTTP Basic authentication",
            ));
        }
        return;
    }

    let scheme = challenges
        .first()
        .and_then(|c| c.split_whitespace().next())
        .unwrap_or("unknown");
    let (title, detail) = match input.credentials {
        Credentials::Sent => (
            "Credentials were rejected (401)",
            "The server answered 401 Unauthorized although Basic credentials were sent. \
             Check the username and password. The analysed headers are those of the error \
             response, which can differ from the protected pages."
                .to_string(),
        ),
        Credentials::NotSent => (
            "Site requires authentication (401)",
            "Credentials were configured but not sent, because a redirect left the host of \
             the scanned URL (or switched from HTTPS to HTTP). Scan the final URL directly to \
             authenticate there."
                .to_string(),
        ),
        Credentials::None => (
            "Site requires authentication (401)",
            format!(
                "The server asks for authentication (scheme: {scheme}). The analysed headers \
                 are those of the 401 response, which can differ from the protected pages.{}",
                if basic_challenge {
                    " Scan again with Basic authentication credentials to analyse the real pages."
                } else {
                    ""
                }
            ),
        ),
    };
    out.push(Finding::info(T, AUTH, title).detail(detail));
}

pub fn analyze(input: &AnalysisInput, out: &mut Vec<Finding>) {
    let https = input.final_url.scheme() == "https";

    if https {
        out.push(Finding::pass(T, "HTTPS", "Site is served over HTTPS"));
    } else {
        out.push(
            Finding::fail(T, "HTTPS", "Site is not served over HTTPS")
                .detail(
                    "All traffic, including cookies and form data, can be read and modified by anyone \
                     on the network path. Most security headers (like HSTS) only work over HTTPS.",
                )
                .fix("Get a TLS certificate (e.g. Let's Encrypt) and redirect all HTTP traffic to HTTPS.")
                .penalty(30),
        );
    }

    // HTTPS → HTTP downgrades somewhere in the redirect chain.
    for hop in input.redirect_chain {
        if let Some(location) = &hop.location
            && hop.url.starts_with("https://")
            && location.starts_with("http://")
        {
            out.push(
                Finding::fail(T, "Redirects", "Redirect downgrades from HTTPS to HTTP")
                    .detail(format!("{} → {} ({})", hop.url, location, hop.status))
                    .fix("Never redirect from HTTPS to plain HTTP.")
                    .penalty(10),
            );
        }
    }

    if input.requested_url.scheme() == "http" && https {
        out.push(Finding::pass(
            T,
            "HTTP → HTTPS",
            "HTTP request was redirected to HTTPS",
        ));
    }

    let Some(probe) = input.http_probe else {
        return;
    };
    match probe {
        HttpProbe::RedirectsToHttps {
            url,
            status,
            location,
            direct,
        } => {
            out.push(
                Finding::pass(T, "HTTP → HTTPS", "HTTP version redirects to HTTPS")
                    .detail(format!("{url} → {location} ({status})")),
            );
            if !direct {
                out.push(
                    Finding::info(T, "HTTP → HTTPS", "First HTTP redirect does not go to HTTPS on the same host")
                        .detail(
                            "The first redirect from HTTP goes to another host or stays on HTTP. \
                             Browsers then never see the HSTS header of the original host, \
                             and HSTS preloading requires a direct redirect to HTTPS on the same host.",
                        )
                        .fix("Redirect http://host/ to https://host/ first, then to any other host."),
                );
            }
            if matches!(status, 302 | 303 | 307) {
                out.push(
                    Finding::info(T, "HTTP → HTTPS", format!("HTTP → HTTPS uses a temporary redirect ({status})"))
                        .fix("Use a permanent redirect (301 or 308) so browsers and search engines remember it."),
                );
            }
        }
        HttpProbe::ServesHttp {
            url,
            final_url,
            status,
        } => {
            out.push(
                Finding::warn(T, "HTTP → HTTPS", "HTTP version is not redirected to HTTPS")
                    .detail(format!(
                        "{url} ends up at {final_url} ({status}) without switching to HTTPS. \
                         Visitors who type the domain without https:// stay on an unencrypted connection."
                    ))
                    .fix("Redirect all HTTP requests to HTTPS with a 301 or 308.")
                    .penalty(10),
            );
        }
        HttpProbe::Unreachable { url, error } => {
            out.push(
                Finding::info(T, "HTTP → HTTPS", "HTTP version is not reachable")
                    .detail(format!("{url}: {error}")),
            );
        }
    }
}
