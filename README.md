# security-headers-check (`shcheck`)

A Rust tool that checks the HTTP security headers of a website and gives it a
score from **A+ to F**.

There are three ways to use it:

- **Desktop app**: `shcheck ui` or `shcheck-gui`, a native window (egui).
- **CLI**: `shcheck scan example.com`, with text, JSON, Markdown or PDF output and exit codes for CI.
- **Web interface and JSON API**: `shcheck serve`, a web page.

## Installing and building

You need a recent Rust toolchain (edition 2024, Rust ≥ 1.88).

```sh
cargo build --release          # binary: target/release/shcheck(.exe)
cargo install --path .         # or install into ~/.cargo/bin
cargo test                     # unit and integration tests
cargo build --release --no-default-features   # without the desktop app (smaller binary, no GUI dependencies)
```

## Desktop app

```sh
shcheck ui                          # empty window
shcheck ui github.com example.com   # start scanning right away
shcheck-gui                         # separate binary, opens without a console window (Windows, release)
```

- Type one or more URLs (separated by spaces) and press Enter. Scans run in parallel in the background.
- The **history** on the left lists every scan with its grade. Right-click for "Scan again" or "Remove".
- **Summary** with grade, score, IP, status, redirects and the HTTP → HTTPS check.
- **Findings** are grouped by status, filterable by status and searchable. Failures and warnings are expanded, with a "Copy" button on each recommendation.
- Tabs for the **raw headers** and the **JSON**. "Copy as Markdown" copies the report to the clipboard.
- **"Save as PDF…"** saves a PDF report of the selected scan (see [PDF report](#pdf-report)).
- Under **Options** you can set: follow redirects, HTTP check, CORS probe, allow invalid certificates, timeout, User-Agent, extra request headers (e.g. `Cookie:` to scan behind a login) and a username and password for HTTP Basic authentication.
- Light/dark theme or the system setting is chosen at the top right.

## CLI

```sh
shcheck scan example.com                       # https:// is added automatically
shcheck scan https://a.be http://b.be -q       # multiple URLs, show only problems
shcheck scan example.com --raw -v              # with raw headers and details of passed checks
shcheck scan -i urls.txt -f markdown -o report.md
shcheck scan example.com -f pdf -o report.pdf    # PDF report (multiple URLs: with an overview page)
shcheck scan example.com -f json | jq .grade
shcheck scan example.com --min-grade A         # exit code 2 if the score is lower than A
shcheck scan intranet.local -k -H "Cookie: session=abc"   # invalid certificate, extra header
shcheck scan staging.example.com -u admin:secret          # site behind HTTP Basic authentication
SHCHECK_PASSWORD=secret shcheck scan staging.example.com -u admin   # password from an environment variable
```

### Local sites and test environments (TLS certificates)

The tool trusts the built-in root certificates (Mozilla) **and** the operating system's certificate
store (Windows certificate store, macOS Keychain, Linux CA bundle). A local development CA that your
browser already trusts, e.g. from Laravel Herd/Valet, mkcert or a corporate CA, therefore works
without extra configuration, and the certificate is still verified:

```sh
shcheck scan www.mysite.test
```

If a scan still gives `invalid peer certificate: UnknownIssuer` (or another certificate error), you
can disable the check. Only do this for local sites and test environments:

- **CLI**: `-k` / `--insecure`
- **Desktop app**: **Options** → "Accept invalid TLS certificates"
- **Web interface**: the "Accept invalid TLS certificates" checkbox below the search field (or `insecure: true` in the API)

### Sites behind Basic authentication

With `-u, --user USER[:PASSWORD]` you scan a site protected by HTTP Basic authentication (e.g. a
staging environment). If you leave out `:PASSWORD`, the password is read from `SHCHECK_PASSWORD`, so
it doesn't end up in your shell history or in CI logs. You can also put the credentials in the URL
(`https://admin:secret@staging.example.com/`); these take precedence over `-u`.

- The credentials are sent **only to the host of the scanned URL**: not after a redirect to a
  different host, and for an `https://` URL never over plain HTTP. The HTTP → HTTPS check never sends them.
- The password never appears in the report or in error messages; the report only mentions the username (`basic_auth_user`).
- If the site returns a `401`, a finding says whether credentials were missing, wrong or not sent,
  because the analysed headers are then those of the error page.

| Option | Meaning |
|---|---|
| `-f, --format text\|json\|markdown\|pdf` | Output format (JSON: object for 1 URL, array for multiple; PDF: only with `-o` or redirected stdout) |
| `-o, --output FILE` | Write output to a file |
| `-i, --input-file FILE` | Read URLs from a file (1 per line, `#` for comments) |
| `--min-grade GRADE` | Exit code 2 if a URL scores lower (handy in CI) |
| `-r, --raw` | Show raw response headers |
| `-v, --verbose` | Also show details of passed checks |
| `-q, --only-issues` | Show only failures and warnings |
| `-j, --concurrency N` | Number of URLs scanned in parallel (default 8) |
| `-u, --user USER[:PASSWORD]` | HTTP Basic authentication (without a password: from `SHCHECK_PASSWORD`) |
| `-H, --header "Name: value"` | Extra request header (repeatable), e.g. to scan behind a login |
| `-A, --user-agent` | Override the User-Agent |
| `-t, --timeout SEC` | Timeout per request (default 15) |
| `--no-follow` | Don't follow redirects |
| `-k, --insecure` | Accept invalid TLS certificates |
| `--no-http-check` | Don't check whether `http://` redirects to `https://` |
| `--no-cors-probe` | Don't send a test `Origin` header |
| `--no-color` | Disable colours (also happens automatically if output is not a terminal, or with `NO_COLOR`) |

**Exit codes:** `0` = ok, `1` = a scan failed, `2` = a score is below `--min-grade`.

### Use in CI (GitHub Actions)

```yaml
- name: Security headers
  run: |
    cargo install --git <repo-url> security-headers-check
    shcheck scan https://staging.example.com --min-grade A -f markdown >> "$GITHUB_STEP_SUMMARY"
```

## Web interface

```sh
shcheck serve                          # http://127.0.0.1:8080
shcheck serve --bind 0.0.0.0:8080      # reachable on the network
```

- `GET /` is the web page. A scan can be shared via `/?url=example.com`.
- `GET /api/scan?url=example.com` returns the report as JSON. With `&insecure=true`, invalid
  TLS certificates are accepted for that scan.
- `POST /api/scan` with JSON `{"url": "...", "username": "...", "password": "...", "insecure": false}` does
  the same with Basic authentication. This keeps the credentials out of URLs and logs. On the web page you enter them
  under "Basic authentication"; they are not stored and not put in the shareable link.
- The "Accept invalid TLS certificates" checkbox on the web page applies to that scan only and is included in the
  shareable link (`&insecure=1`). With `shcheck serve -k` it is on for all scans.
- `POST /api/report.pdf` with a report (the JSON from `/api/scan`) returns that report as a PDF.
  It does not scan again, so the PDF shows exactly the scan on screen. On the web page this is
  the "Download PDF" button.
- `GET /healthz` is a health check.

**SSRF protection:** in serve mode the tool refuses private, loopback, link-local and
CGNAT addresses by default, including cloud metadata at `169.254.169.254`. This is done through a custom DNS
resolver, so it also applies to redirects and DNS rebinding. With `--allow-private` you turn this off,
but only do so if the server is not publicly reachable. The CLI may scan internal addresses.

The web interface itself sends strict security headers (CSP without inline scripts, COOP, CORP,
and so on). Locally over http it therefore scores everything except HTTPS/HSTS.

## PDF report

The PDF report (A4) contains all the information from a scan:

- grade, score, counts per status and a score bar;
- scan details: URL, input, final URL, IP address, HTTP status, Basic authentication (username
  only), every redirect, the HTTP → HTTPS check, time and duration;
- a **score breakdown** per category, with penalty points and the maximum per category;
- **all findings**, grouped by status, with header, category, explanation, recommendation and penalty points;
- all **raw response headers**.

For multiple URLs (`shcheck scan a.be b.be -f pdf -o report.pdf`) an overview page comes first,
which also lists the URLs that could not be scanned. The PDF is written without an external library and uses
the standard fonts Helvetica and Courier that every PDF reader has built in. These only support
Western European characters (Latin-1): `→` becomes `->`, other characters outside that set become `?`.

## What is checked?

| Area | Checks |
|---|---|
| **Transport** | HTTPS; `http://` → `https://` redirect (directly to the same host? permanent 301/308?); HTTPS → HTTP downgrades in the redirect chain |
| **Authentication** | Basic authentication over unencrypted HTTP; `401` responses (missing, wrong or unsent credentials) |
| **Strict-Transport-Security** | Present, valid `max-age` (≥ 6 months), `includeSubDomains`, preload eligibility, `preload` without meeting the requirements, duplicate headers |
| **Content-Security-Policy** | Missing, report-only only, `<meta>` only; `script-src`/`default-src` with `'unsafe-inline'` (taking nonces/hashes/`'strict-dynamic'` into account), `'unsafe-eval'`, wildcards and scheme-only sources (`*`, `https:`, `data:`), scripts over `http://`; `object-src 'none'`; `base-uri`; `form-action`; `default-src` fallback; inline styles; Trusted Types; reporting; unknown (typos) and deprecated directives; multiple policies (intersection) |
| **Clickjacking** | `X-Frame-Options` (DENY/SAMEORIGIN, the no longer supported ALLOW-FROM, conflicting values) or CSP `frame-ancestors` |
| **X-Content-Type-Options** | `nosniff` |
| **Referrer-Policy** | Missing, invalid, `unsafe-url`, `no-referrer-when-downgrade`, fallback lists |
| **Permissions-Policy** | Missing, old Feature-Policy syntax, `*` features, unrestricted sensitive features (camera, microphone, geolocation, ...) |
| **COOP / CORP / COEP** | Cross-Origin-Opener, Resource and Embedder Policy, cross-origin isolation |
| **Cookies** | `Secure`, `HttpOnly` (stricter for session-like cookies), `SameSite`, `SameSite=None` without `Secure`, `__Host-`/`__Secure-` prefix rules |
| **CORS** | Does the server reflect any `Origin` (with or without credentials)? `null` origin, `*` with credentials, missing `Vary: Origin` |
| **Information leaks** | `Server` with version number, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`, debug tokens, `SourceMap`, ... |
| **Deprecated** | `X-XSS-Protection` (recommended: `0`), `Expect-CT`, HPKP (`Public-Key-Pins`), `Feature-Policy`, `P3P` |
| **Other** | `Content-Type` with charset; `Cache-Control` on responses that set cookies; Reporting API, NEL, Clear-Site-Data |

### Extra checks

- **Deeper CSP analysis**: this tool also evaluates the contents of the policy.
- **CSP via `<meta>` tag** is detected. It also indicates what does not work in a meta policy (`frame-ancestors`, `report-uri`, `sandbox`).
- **Active CORS test**: a made-up `Origin` (`*.invalid`) is sent to see whether the server reflects it.
- **Cookie analysis**, including cookie prefixes.
- **HTTP → HTTPS redirect check** and detection of downgrades in the redirect chain.
- **HSTS preload** eligibility.
- **Information leaks** through version numbers and debug headers.
- **CLI with JSON/Markdown and exit codes**, so you can use the tool in CI/CD, and batch scans from a file.
- **Self-hosted web interface** with SSRF protection.

## Scoring

Every finding has a penalty, which is subtracted from 100. Some categories have a cap, so that,
for example, ten sloppy tracking cookies don't completely dominate the score: cookies at most 15,
information leaks at most 6, deprecated headers at most 3.

| Missing / problem | Penalty |
|---|---:|
| No HTTPS | 30 |
| Content-Security-Policy (report-only only: 20, `<meta>` only: 15) | 25 |
| Strict-Transport-Security | 20 |
| Clickjacking protection (XFO or `frame-ancestors`) | 15 |
| X-Content-Type-Options | 10 |
| HTTP does not redirect to HTTPS | 10 |
| Basic authentication over unencrypted HTTP | 10 |
| Referrer-Policy / Permissions-Policy | 8 |
| CORS reflects any Origin with credentials | 20 |
| Weak CSP (`unsafe-inline` / wildcards: 10, `unsafe-eval`: 5, ...) | 3–10 |
| COOP / CORP | 3 / 2 |

| Score | ≥ 95 without failures | ≥ 85 | ≥ 70 | ≥ 55 | ≥ 40 | ≥ 25 | < 25 |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Grade | **A+** | A | B | C | D | E | F |

## Project structure

```
src/
  main.rs            CLI (clap)
  bin/shcheck-gui.rs separate desktop binary
  gui.rs             desktop app (egui/eframe, feature "gui")
  lib.rs
  scanner.rs         HTTP requests, redirects, HTTP probe, SSRF resolver
  analysis/          pure analysis (no network), easy to test
    transport.rs     HTTPS and redirects
    hsts.rs          Strict-Transport-Security
    csp.rs           Content-Security-Policy (+ <meta>)
    headers.rs       XFO, XCTO, Referrer-, Permissions-Policy, COOP/CORP/COEP, leaks, deprecated
    cookies.rs       Set-Cookie
    cors.rs          CORS
  grade.rs           score and grade
  report.rs          report structure (Serialize)
  output.rs          text, Markdown and JSON
  pdf.rs             PDF report (no external library)
  web.rs             axum web server + API
static/              web interface (HTML/CSS/JS, embedded in the binary)
tests/local_server.rs  end-to-end tests against a local server
```

## Possible extensions

- TLS analysis: certificate expiry, protocol versions, cipher suites
- Check `security.txt` (`/.well-known/security.txt`)
- Query HSTS preload status via the hstspreload.org API
- Check Subresource Integrity (SRI) on external scripts in the HTML
- Rate limiting per IP in serve mode
