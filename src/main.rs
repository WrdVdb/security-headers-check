use std::io::{IsTerminal, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use colored::Colorize;
use futures::StreamExt;

use security_headers_check::output::{self, ScanOutcome, TextOptions};
use security_headers_check::scanner::{
    BasicAuth, DEFAULT_USER_AGENT, ScanOptions, Scanner, redact_credentials,
};
use security_headers_check::{Grade, pdf, web};

/// Check the HTTP security headers of websites and grade them from A+ to F.
#[derive(Parser)]
#[command(name = "shcheck", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan one or more URLs
    #[command(visible_alias = "s")]
    Scan(ScanArgs),
    /// Start the web interface and JSON API
    Serve(ServeArgs),
    /// Open the desktop app
    #[cfg(feature = "gui")]
    Ui(UiArgs),
}

#[cfg(feature = "gui")]
#[derive(Args)]
struct UiArgs {
    /// URL(s) to scan immediately on start-up
    urls: Vec<String>,
}

#[derive(Args)]
struct ScanArgs {
    /// URL(s) to scan. Without a scheme, https:// is assumed.
    urls: Vec<String>,

    /// Read additional URLs from a file (one per line, # for comments)
    #[arg(short, long, value_name = "FILE")]
    input_file: Option<PathBuf>,

    /// Output format (pdf needs --output, or stdout redirected to a file)
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Write the output to a file instead of stdout
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Exit with code 2 if any URL scores below this grade (for CI)
    #[arg(long, value_name = "GRADE")]
    min_grade: Option<Grade>,

    /// Show the raw response headers
    #[arg(short, long)]
    raw: bool,

    /// Show details of passed checks too
    #[arg(short, long)]
    verbose: bool,

    /// Only show failures and warnings
    #[arg(short = 'q', long)]
    only_issues: bool,

    /// Disable coloured output
    #[arg(long)]
    no_color: bool,

    /// Number of URLs scanned in parallel
    #[arg(short = 'j', long, default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..=64))]
    concurrency: u16,

    /// HTTP Basic authentication. Without ':PASSWORD' the password is read
    /// from the SHCHECK_PASSWORD environment variable. Only sent to the host
    /// of each scanned URL. Credentials in a URL (https://user:pass@host/)
    /// take precedence.
    #[arg(short = 'u', long, value_name = "USER[:PASSWORD]")]
    user: Option<String>,

    #[command(flatten)]
    net: NetArgs,
}

/// Environment variable with the password for `--user USER`.
const PASSWORD_ENV: &str = "SHCHECK_PASSWORD";

impl ScanArgs {
    fn basic_auth(&self) -> Result<Option<BasicAuth>> {
        let Some(user) = &self.user else {
            return Ok(None);
        };
        if user.contains(':') {
            return Ok(Some(BasicAuth::parse(user)));
        }
        match std::env::var(PASSWORD_ENV) {
            Ok(password) => Ok(Some(BasicAuth::new(user, password))),
            Err(_) => bail!(
                "no password for --user '{user}': use --user '{user}:PASSWORD' \
                 or set the {PASSWORD_ENV} environment variable"
            ),
        }
    }
}

#[derive(Args)]
struct ServeArgs {
    /// Address to listen on
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    bind: SocketAddr,

    /// Allow scanning private/internal addresses (SSRF risk when exposed!)
    #[arg(long)]
    allow_private: bool,

    #[command(flatten)]
    net: NetArgs,
}

#[derive(Args)]
struct NetArgs {
    /// Extra request header, e.g. -H "Cookie: session=abc" (repeatable)
    #[arg(short = 'H', long = "header", value_name = "NAME: VALUE")]
    headers: Vec<String>,

    /// User-Agent to send
    #[arg(short = 'A', long, default_value = DEFAULT_USER_AGENT)]
    user_agent: String,

    /// Timeout per request in seconds
    #[arg(short, long, default_value_t = 15)]
    timeout: u64,

    /// Do not follow redirects; analyse the first response
    #[arg(long)]
    no_follow: bool,

    /// Accept invalid TLS certificates
    #[arg(short = 'k', long)]
    insecure: bool,

    /// Skip checking whether http:// redirects to https://
    #[arg(long)]
    no_http_check: bool,

    /// Do not send a test Origin header to detect CORS misconfigurations
    #[arg(long)]
    no_cors_probe: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Markdown,
    /// PDF report with all findings and the raw headers
    Pdf,
}

impl NetArgs {
    fn to_options(&self, allow_private: bool) -> Result<ScanOptions> {
        let extra_headers = self
            .headers
            .iter()
            .map(|h| match h.split_once(':') {
                Some((n, v)) if !n.trim().is_empty() => {
                    Ok((n.trim().to_string(), v.trim().to_string()))
                }
                _ => bail!("invalid header '{h}', expected 'Name: value'"),
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(ScanOptions {
            timeout: Duration::from_secs(self.timeout.max(1)),
            user_agent: self.user_agent.clone(),
            follow_redirects: !self.no_follow,
            extra_headers,
            insecure: self.insecure,
            check_http_redirect: !self.no_http_check,
            cors_probe: !self.no_cors_probe,
            allow_private,
            ..ScanOptions::default()
        })
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        // The GUI runs its own runtime and must own the main thread.
        #[cfg(feature = "gui")]
        Command::Ui(args) => {
            security_headers_check::gui::run(args.urls).map(|()| ExitCode::SUCCESS)
        }
        command => tokio::runtime::Runtime::new()
            .context("failed to start the async runtime")
            .and_then(|rt| {
                rt.block_on(async {
                    match command {
                        Command::Scan(args) => run_scan(args).await,
                        Command::Serve(args) => run_serve(args).await,
                        #[cfg(feature = "gui")]
                        Command::Ui(_) => unreachable!(),
                    }
                })
            }),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{} {e:#}", "error:".red().bold());
            ExitCode::from(1)
        }
    }
}

fn setup_colors(enabled: bool) {
    #[cfg(windows)]
    let _ = colored::control::set_virtual_terminal(true);
    if !enabled {
        colored::control::set_override(false);
    }
}

async fn run_serve(args: ServeArgs) -> Result<ExitCode> {
    let opts = args.net.to_options(args.allow_private)?;
    web::serve(args.bind, opts).await?;
    Ok(ExitCode::SUCCESS)
}

async fn run_scan(args: ScanArgs) -> Result<ExitCode> {
    let use_color = !args.no_color
        && args.output.is_none()
        && matches!(args.format, Format::Text)
        && std::io::stdout().is_terminal();
    setup_colors(use_color);

    let mut urls = args.urls.clone();
    if let Some(path) = &args.input_file {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        urls.extend(
            content
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(String::from),
        );
    }
    if urls.is_empty() {
        bail!("no URLs given. Usage: shcheck scan <URL>... (see --help)");
    }
    if matches!(args.format, Format::Pdf)
        && args.output.is_none()
        && std::io::stdout().is_terminal()
    {
        bail!("a PDF cannot be shown in the terminal: use --output FILE (e.g. -o report.pdf)");
    }

    let scanner = Scanner::new(ScanOptions {
        basic_auth: args.basic_auth()?,
        ..args.net.to_options(true)?
    })?;
    if urls.len() > 1 && std::io::stderr().is_terminal() {
        eprintln!("Scanning {} URLs...", urls.len());
    }

    let outcomes: Vec<ScanOutcome> = futures::stream::iter(urls)
        .map(|url| {
            let scanner = &scanner;
            async move {
                let result = scanner.scan(&url).await.map_err(|e| format!("{e:#}"));
                // Never echo credentials from the URL in the output.
                (redact_credentials(&url), result)
            }
        })
        .buffered(args.concurrency as usize)
        .collect()
        .await;

    let text_opts = TextOptions {
        raw: args.raw,
        verbose: args.verbose,
        only_issues: args.only_issues,
    };
    let rendered: Vec<u8> = match args.format {
        Format::Json => output::render_json(&outcomes).into_bytes(),
        Format::Markdown => output::render_markdown(&outcomes, &text_opts).into_bytes(),
        Format::Pdf => pdf::render(&outcomes),
        Format::Text => {
            let mut s = String::new();
            for (input, outcome) in &outcomes {
                match outcome {
                    Ok(report) => s.push_str(&output::render_text(report, &text_opts)),
                    Err(e) => s.push_str(&format!("\n  {} {input}: {e}\n", "error:".red().bold())),
                }
            }
            if outcomes.len() > 1 {
                s.push_str(&output::render_text_summary(&outcomes));
            }
            s.into_bytes()
        }
    };

    match &args.output {
        Some(path) => {
            std::fs::write(path, &rendered)
                .with_context(|| format!("cannot write {}", path.display()))?;
            eprintln!("Report written to {}", path.display());
        }
        None => {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(&rendered)
                .and_then(|()| {
                    // Text formats end with a newline, like println!.
                    if matches!(args.format, Format::Pdf) {
                        Ok(())
                    } else {
                        stdout.write_all(
                            b"
",
                        )
                    }
                })
                .and_then(|()| stdout.flush())
                .context("cannot write to stdout")?;
        }
    }

    // Exit codes: 1 = a scan failed, 2 = a grade is below --min-grade.
    if outcomes.iter().any(|(_, o)| o.is_err()) {
        return Ok(ExitCode::from(1));
    }
    if let Some(min) = args.min_grade {
        let below: Vec<&str> = outcomes
            .iter()
            .filter_map(|(_, o)| o.as_ref().ok())
            .filter(|r| r.grade < min)
            .map(|r| r.url.as_str())
            .collect();
        if !below.is_empty() {
            eprintln!(
                "{} grade below {min} for: {}",
                "fail:".red().bold(),
                below.join(", ")
            );
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}
