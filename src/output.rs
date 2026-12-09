//! Rendering reports as coloured text, Markdown or JSON.

use std::fmt::Write;

use colored::{ColoredString, Colorize};
use serde_json::{Value, json};

use crate::analysis::{Finding, Status};
use crate::grade::Grade;
use crate::report::Report;
use crate::scanner::HttpProbe;

const WIDTH: usize = 96;

/// Result of scanning one input: a report or an error message.
pub type ScanOutcome = (String, Result<Report, String>);

#[derive(Debug, Clone, Copy, Default)]
pub struct TextOptions {
    /// Print the raw response headers.
    pub raw: bool,
    /// Also print details of passed checks.
    pub verbose: bool,
    /// Hide passed and info findings.
    pub only_issues: bool,
}

// ---------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------

fn grade_badge(g: Grade) -> ColoredString {
    let s = format!("  {:^3}  ", g.as_str()).bold();
    match g {
        Grade::APlus | Grade::A => s.black().on_green(),
        Grade::B => s.black().on_bright_green(),
        Grade::C => s.black().on_yellow(),
        Grade::D => s.black().on_bright_yellow(),
        Grade::E => s.white().on_bright_red(),
        Grade::F => s.white().on_red(),
    }
}

fn status_icon(s: Status) -> ColoredString {
    match s {
        Status::Fail => "✗".red().bold(),
        Status::Warning => "!".yellow().bold(),
        Status::Pass => "✓".green().bold(),
        Status::Info => "i".blue().bold(),
    }
}

fn status_heading(s: Status, n: usize) -> ColoredString {
    let t = format!("{} ({n})", s.label().to_uppercase());
    match s {
        Status::Fail => t.red().bold(),
        Status::Warning => t.yellow().bold(),
        Status::Pass => t.green().bold(),
        Status::Info => t.blue().bold(),
    }
}

/// Word-wrap `text` (respecting newlines) with an indent on every line.
pub fn wrap(text: &str, width: usize, indent: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for para in text.split('\n') {
        let mut line = String::new();
        for word in para.split_whitespace() {
            if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
                lines.push(format!("{indent}{line}"));
                line.clear();
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        if !line.is_empty() {
            lines.push(format!("{indent}{line}"));
        }
    }
    lines
}

fn write_finding(s: &mut String, f: &Finding, opts: &TextOptions) {
    let penalty = if f.penalty > 0 {
        format!("  -{}", f.penalty).dimmed().to_string()
    } else {
        String::new()
    };
    let _ = writeln!(
        s,
        "  {} {} {} {}{}",
        status_icon(f.status),
        f.title.bold(),
        "·".dimmed(),
        f.header.cyan(),
        penalty
    );

    let show_detail = opts.verbose || f.status != Status::Pass;
    if show_detail && !f.detail.is_empty() {
        for line in wrap(&f.detail, WIDTH - 4, "    ") {
            let _ = writeln!(s, "{}", line.dimmed());
        }
    }
    if let Some(fix) = f
        .recommendation
        .as_ref()
        .filter(|_| f.status != Status::Pass)
    {
        for (i, line) in wrap(fix, WIDTH - 10, "").into_iter().enumerate() {
            let prefix = if i == 0 { "    Fix: " } else { "         " };
            let _ = writeln!(s, "{}{}", prefix.green(), line);
        }
    }
}

pub fn describe_probe(p: &HttpProbe) -> String {
    match p {
        HttpProbe::RedirectsToHttps {
            url,
            status,
            location,
            ..
        } => {
            format!("{url} → {location} ({status})")
        }
        HttpProbe::ServesHttp {
            final_url, status, ..
        } => {
            format!("served over plain HTTP: {final_url} ({status})")
        }
        HttpProbe::Unreachable { error, .. } => format!("not reachable ({error})"),
    }
}

pub fn render_text(r: &Report, opts: &TextOptions) -> String {
    let mut s = String::new();
    let badge = grade_badge(r.grade);
    let blank = grade_badge_blank(r.grade);
    let sm = &r.summary;

    let _ = writeln!(s);
    let _ = writeln!(s, "  {blank}");
    let _ = writeln!(s, "  {badge}   {}", r.url.bold());
    let _ = writeln!(
        s,
        "  {blank}   Score {}/100 · {} · {} · {} · {}",
        r.score.to_string().bold(),
        format!("{} passed", sm.passed).green(),
        format!("{} warnings", sm.warnings).yellow(),
        format!("{} failed", sm.failed).red(),
        format!("{} info", sm.info).blue(),
    );
    let _ = writeln!(s);

    let label = |l: &str| format!("  {:<12}", l).dimmed();
    if r.final_url != r.url {
        let _ = writeln!(s, "{}{}", label("Final URL"), r.final_url);
    }
    if let Some(ip) = &r.ip {
        let _ = writeln!(s, "{}{}", label("IP address"), ip);
    }
    let reason = reqwest::StatusCode::from_u16(r.status)
        .ok()
        .and_then(|c| c.canonical_reason())
        .unwrap_or("");
    let _ = writeln!(s, "{}{} {}", label("Status"), r.status, reason);
    if let Some(user) = &r.basic_auth_user {
        let _ = writeln!(s, "{}Basic, user '{user}'", label("Auth"));
    }
    for (i, hop) in r.redirects.iter().enumerate() {
        let l = if i == 0 { "Redirects" } else { "" };
        let _ = writeln!(
            s,
            "{}{} ─{}→ {}",
            label(l),
            hop.url,
            hop.status,
            hop.location.as_deref().unwrap_or("?")
        );
    }
    if let Some(p) = &r.http_probe {
        let _ = writeln!(s, "{}{}", label("HTTP→HTTPS"), describe_probe(p));
    }
    let _ = writeln!(
        s,
        "{}{} ({} ms)",
        label("Scanned"),
        r.scanned_at,
        r.duration_ms
    );

    for status in [Status::Fail, Status::Warning, Status::Pass, Status::Info] {
        if opts.only_issues && matches!(status, Status::Pass | Status::Info) {
            continue;
        }
        let items: Vec<&Finding> = r.findings_with(status).collect();
        if items.is_empty() {
            continue;
        }
        let _ = writeln!(s);
        let _ = writeln!(s, "  {}", status_heading(status, items.len()));
        let _ = writeln!(s, "  {}", "─".repeat(WIDTH - 2).dimmed());
        for f in items {
            write_finding(&mut s, f, opts);
        }
    }

    if opts.raw {
        let _ = writeln!(s);
        let _ = writeln!(s, "  {}", "RAW HEADERS".bold());
        let _ = writeln!(s, "  {}", "─".repeat(WIDTH - 2).dimmed());
        let name_width = r
            .headers
            .iter()
            .map(|h| h.name.len())
            .max()
            .unwrap_or(0)
            .min(34);
        for h in &r.headers {
            let indent = " ".repeat(name_width + 4);
            let lines = wrap(&h.value, WIDTH.saturating_sub(name_width + 4).max(30), "");
            let first = lines.first().cloned().unwrap_or_default();
            let _ = writeln!(s, "  {:<name_width$}  {}", h.name.cyan(), first);
            for l in lines.iter().skip(1) {
                let _ = writeln!(s, "{indent}{l}");
            }
        }
    }
    s
}

fn grade_badge_blank(g: Grade) -> ColoredString {
    // Same colours as the badge, without text, to draw a block.
    let s = " ".repeat(7).normal();
    match g {
        Grade::APlus | Grade::A => s.on_green(),
        Grade::B => s.on_bright_green(),
        Grade::C => s.on_yellow(),
        Grade::D => s.on_bright_yellow(),
        Grade::E => s.on_bright_red(),
        Grade::F => s.on_red(),
    }
}

/// Short overview when several URLs were scanned.
pub fn render_text_summary(outcomes: &[ScanOutcome]) -> String {
    let mut s = String::new();
    let _ = writeln!(s);
    let _ = writeln!(s, "  {}", "SUMMARY".bold());
    let _ = writeln!(s, "  {}", "─".repeat(WIDTH - 2).dimmed());
    for (input, outcome) in outcomes {
        match outcome {
            Ok(r) => {
                let _ = writeln!(
                    s,
                    "  {}  {:>3}/100  {}",
                    grade_badge(r.grade),
                    r.score,
                    r.url
                );
            }
            Err(e) => {
                let short: String = e.chars().take(90).collect();
                let short = if short.len() < e.len() {
                    format!("{short}…")
                } else {
                    short
                };
                let _ = writeln!(
                    s,
                    "  {}  {:>7}  {}  {}",
                    "  ERR  ".white().on_red().bold(),
                    "",
                    input,
                    short.red()
                );
            }
        }
    }
    s
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

fn md_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('|', "\\|")
        .replace('\n', "<br>")
}

fn md_status(s: Status) -> &'static str {
    match s {
        Status::Fail => "❌ Fail",
        Status::Warning => "⚠️ Warning",
        Status::Pass => "✅ Pass",
        Status::Info => "ℹ️ Info",
    }
}

pub fn render_markdown(outcomes: &[ScanOutcome], opts: &TextOptions) -> String {
    let mut s = String::from("# Security headers report\n\n");
    s.push_str(
        "| URL | Grade | Score | Failed | Warnings | Passed |\n|---|:---:|---:|---:|---:|---:|\n",
    );
    for (input, outcome) in outcomes {
        match outcome {
            Ok(r) => {
                let _ = writeln!(
                    s,
                    "| {} | **{}** | {} | {} | {} | {} |",
                    md_escape(&r.url),
                    r.grade,
                    r.score,
                    r.summary.failed,
                    r.summary.warnings,
                    r.summary.passed
                );
            }
            Err(e) => {
                let _ = writeln!(
                    s,
                    "| {} | error | | | | {} |",
                    md_escape(input),
                    md_escape(e)
                );
            }
        }
    }

    for (_, outcome) in outcomes {
        let Ok(r) = outcome else { continue };
        let _ = writeln!(s, "\n## {} — {} ({}/100)\n", r.url, r.grade, r.score);
        if r.final_url != r.url {
            let _ = writeln!(s, "- **Final URL:** {}", r.final_url);
        }
        if let Some(ip) = &r.ip {
            let _ = writeln!(s, "- **IP address:** {ip}");
        }
        let _ = writeln!(s, "- **Status:** {}", r.status);
        if let Some(user) = &r.basic_auth_user {
            let _ = writeln!(
                s,
                "- **Authentication:** Basic, user `{}`",
                user.replace('`', "'")
            );
        }
        if let Some(p) = &r.http_probe {
            let _ = writeln!(s, "- **HTTP → HTTPS:** {}", describe_probe(p));
        }
        let _ = writeln!(s, "- **Scanned:** {}\n", r.scanned_at);

        s.push_str(
            "| Status | Header | Finding | Recommendation | Penalty |\n|---|---|---|---|---:|\n",
        );
        for f in &r.findings {
            if opts.only_issues && matches!(f.status, Status::Pass | Status::Info) {
                continue;
            }
            let mut finding = format!("**{}**", md_escape(&f.title));
            if !f.detail.is_empty() && (opts.verbose || f.status != Status::Pass) {
                finding.push_str("<br>");
                finding.push_str(&md_escape(&f.detail));
            }
            let _ = writeln!(
                s,
                "| {} | `{}` | {} | {} | {} |",
                md_status(f.status),
                md_escape(&f.header),
                finding,
                md_escape(f.recommendation.as_deref().unwrap_or("")),
                if f.penalty > 0 {
                    format!("-{}", f.penalty)
                } else {
                    String::new()
                }
            );
        }

        if opts.raw {
            s.push_str(
                "\n<details><summary>Raw headers</summary>\n\n| Header | Value |\n|---|---|\n",
            );
            for h in &r.headers {
                let _ = writeln!(s, "| `{}` | {} |", h.name, md_escape(&h.value));
            }
            s.push_str("\n</details>\n");
        }
    }
    s
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

/// One URL → an object, several URLs → an array.
pub fn render_json(outcomes: &[ScanOutcome]) -> String {
    let values: Vec<Value> = outcomes
        .iter()
        .map(|(input, outcome)| match outcome {
            Ok(r) => serde_json::to_value(r).unwrap_or(Value::Null),
            Err(e) => json!({ "input": input, "error": e }),
        })
        .collect();
    let v = if values.len() == 1 {
        values.into_iter().next().unwrap()
    } else {
        Value::Array(values)
    };
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::wrap;

    #[test]
    fn wraps_and_keeps_newlines() {
        let lines = wrap("aaa bbb ccc\nddd", 7, "> ");
        assert_eq!(lines, vec!["> aaa bbb", "> ccc", "> ddd"]);
    }
}
