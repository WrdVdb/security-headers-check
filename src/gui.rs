//! Native desktop UI (egui / eframe): `shcheck ui` or the `shcheck-gui` binary.
//!
//! Scans run on a small tokio runtime in the background; results come back
//! over a channel so the UI never blocks.

use std::sync::mpsc::{self, Receiver};

use eframe::egui::{
    self, Align, Align2, Color32, FontId, Key, Layout, RichText, ScrollArea, Sense, TextEdit,
    TextFormat, Vec2, text::LayoutJob,
};

use crate::analysis::{Finding, Status};
use crate::grade::Grade;
use crate::output::{self, TextOptions};
use crate::pdf;
use crate::report::Report;
use crate::scanner::{
    BasicAuth, DEFAULT_USER_AGENT, HttpProbe, ScanOptions, Scanner, redact_credentials,
};

const STATUSES: [Status; 4] = [Status::Fail, Status::Warning, Status::Pass, Status::Info];

/// Start the desktop app, optionally scanning `urls` right away.
/// Blocks until the window is closed. Must not be called from inside a tokio runtime.
pub fn run(urls: Vec<String>) -> anyhow::Result<()> {
    let initial_url = (!urls.is_empty()).then(|| urls.join(" "));
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Security Headers Check")
            .with_inner_size([1180.0, 820.0])
            .with_min_inner_size([760.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "security-headers-check",
        options,
        Box::new(move |cc| Ok(Box::new(GuiApp::new(cc, initial_url)))),
    )
    .map_err(|e| anyhow::anyhow!("failed to start the GUI: {e}"))
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

struct Settings {
    follow_redirects: bool,
    check_http: bool,
    cors_probe: bool,
    insecure: bool,
    timeout_secs: u64,
    user_agent: String,
    /// One `Name: value` per line.
    extra_headers: String,
    /// HTTP Basic authentication; unused while both are empty.
    auth_user: String,
    auth_password: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            follow_redirects: true,
            check_http: true,
            cors_probe: true,
            insecure: false,
            timeout_secs: 15,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            extra_headers: String::new(),
            auth_user: String::new(),
            auth_password: String::new(),
        }
    }
}

impl Settings {
    fn to_options(&self) -> Result<ScanOptions, String> {
        let mut extra = Vec::new();
        for line in self
            .extra_headers
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            match line.split_once(':') {
                Some((n, v)) if !n.trim().is_empty() => {
                    extra.push((n.trim().to_string(), v.trim().to_string()))
                }
                _ => {
                    return Err(format!(
                        "Invalid extra header '{line}', expected 'Name: value'"
                    ));
                }
            }
        }
        if self.auth_user.contains(':') {
            return Err("The Basic auth username cannot contain ':'".into());
        }
        Ok(ScanOptions {
            timeout: std::time::Duration::from_secs(self.timeout_secs.max(1)),
            user_agent: self.user_agent.clone(),
            follow_redirects: self.follow_redirects,
            insecure: self.insecure,
            extra_headers: extra,
            basic_auth: (!self.auth_user.is_empty() || !self.auth_password.is_empty())
                .then(|| BasicAuth::new(self.auth_user.trim(), self.auth_password.clone())),
            check_http_redirect: self.check_http,
            cors_probe: self.cors_probe,
            allow_private: true,
            ..ScanOptions::default()
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Findings,
    Headers,
    Json,
}

struct Pending {
    url: String,
    rx: Receiver<Result<Report, String>>,
}

/// Things the UI wants to do after drawing (avoids borrowing `self` twice).
enum Action {
    Select(usize),
    Remove(usize),
    Rescan(String),
    ClearHistory,
    Copy(String, &'static str),
    /// Ask where to save the PDF report of this history entry.
    SavePdf(usize),
}

pub struct GuiApp {
    runtime: tokio::runtime::Runtime,
    url: String,
    settings: Settings,
    show_settings: bool,
    pending: Vec<Pending>,
    history: Vec<Report>,
    selected: Option<usize>,
    errors: Vec<String>,
    tab: Tab,
    show: [bool; 4],
    search: String,
    /// (history index, pretty JSON)
    json_cache: Option<(usize, String)>,
    notice: Option<(String, f64)>,
}

impl GuiApp {
    fn new(cc: &eframe::CreationContext<'_>, initial_url: Option<String>) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("failed to start tokio runtime");

        cc.egui_ctx
            .all_styles_mut(|style| style.spacing.item_spacing = Vec2::new(8.0, 6.0));

        let mut app = GuiApp {
            runtime,
            url: String::new(),
            settings: Settings::default(),
            show_settings: false,
            pending: Vec::new(),
            history: Vec::new(),
            selected: None,
            errors: Vec::new(),
            tab: Tab::Findings,
            show: [true; 4],
            search: String::new(),
            json_cache: None,
            notice: None,
        };
        if let Some(url) = initial_url {
            app.url = url;
            app.start_scans(&cc.egui_ctx);
        }
        app
    }

    /// Scan every URL in the input (separated by spaces, commas or newlines).
    fn start_scans(&mut self, ctx: &egui::Context) {
        let urls: Vec<String> = self
            .url
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        for url in urls {
            self.start_scan(ctx, url);
        }
    }

    fn start_scan(&mut self, ctx: &egui::Context, target: String) {
        // Shown in the UI: without credentials from the URL.
        let url = redact_credentials(&target);
        if self.pending.iter().any(|p| p.url == url) {
            return;
        }
        let opts = match self.settings.to_options() {
            Ok(o) => o,
            Err(e) => {
                self.errors.push(e);
                return;
            }
        };
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        self.runtime.spawn(async move {
            let result = match Scanner::new(opts) {
                Ok(scanner) => scanner.scan(&target).await.map_err(|e| format!("{e:#}")),
                Err(e) => Err(format!("{e:#}")),
            };
            let _ = tx.send(result);
            ctx.request_repaint();
        });
        self.pending.push(Pending { url, rx });
    }

    fn poll(&mut self) {
        let mut still_pending = Vec::new();
        for p in self.pending.drain(..) {
            match p.rx.try_recv() {
                Ok(Ok(report)) => {
                    self.history.push(report);
                    self.selected = Some(self.history.len() - 1);
                    self.tab = Tab::Findings;
                }
                Ok(Err(e)) => self.errors.push(format!("{}: {e}", p.url)),
                Err(mpsc::TryRecvError::Empty) => still_pending.push(p),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.errors.push(format!("{}: scan was aborted", p.url))
                }
            }
        }
        self.pending = still_pending;
    }

    fn apply(&mut self, ctx: &egui::Context, action: Action) {
        match action {
            Action::Select(i) => {
                self.selected = Some(i);
            }
            Action::Remove(i) => {
                self.history.remove(i);
                self.json_cache = None;
                self.selected = match self.selected {
                    Some(s) if s == i => self.history.len().checked_sub(1),
                    Some(s) if s > i => Some(s - 1),
                    other => other,
                };
            }
            Action::Rescan(url) => self.start_scan(ctx, url),
            Action::ClearHistory => {
                self.history.clear();
                self.selected = None;
                self.json_cache = None;
            }
            Action::Copy(text, what) => {
                ctx.copy_text(text);
                let now = ctx.input(|i| i.time);
                self.notice = Some((format!("{what} copied to the clipboard"), now));
            }
            Action::SavePdf(i) => self.save_pdf(ctx, i),
        }
    }
}

impl GuiApp {
    /// Native "Save as" dialog, then write the PDF report of `history[i]`.
    fn save_pdf(&mut self, ctx: &egui::Context, i: usize) {
        let Some(report) = self.history.get(i) else {
            return;
        };
        let Some(path) = rfd::FileDialog::new()
            .set_title("Save PDF report")
            .add_filter("PDF document", &["pdf"])
            .set_file_name(pdf::file_name(report))
            .save_file()
        else {
            return; // cancelled
        };
        match std::fs::write(&path, pdf::render_report(report)) {
            Ok(()) => {
                let now = ctx.input(|i| i.time);
                self.notice = Some((format!("PDF report saved to {}", path.display()), now));
            }
            Err(e) => self
                .errors
                .push(format!("Could not save {}: {e}", path.display())),
        }
    }
}

// ---------------------------------------------------------------------------
// Colours and small widgets
// ---------------------------------------------------------------------------

fn status_color(status: Status, dark: bool) -> Color32 {
    match (status, dark) {
        (Status::Fail, false) => Color32::from_rgb(198, 40, 40),
        (Status::Fail, true) => Color32::from_rgb(255, 107, 107),
        (Status::Warning, false) => Color32::from_rgb(178, 106, 0),
        (Status::Warning, true) => Color32::from_rgb(255, 181, 71),
        (Status::Pass, false) => Color32::from_rgb(46, 125, 50),
        (Status::Pass, true) => Color32::from_rgb(107, 209, 122),
        (Status::Info, false) => Color32::from_rgb(30, 99, 181),
        (Status::Info, true) => Color32::from_rgb(106, 168, 255),
    }
}

/// Glyphs that the default egui fonts render monochrome, so they take the
/// status colour (⚠, ℹ, ✔ and ✖ come from a colour emoji font).
fn status_icon(status: Status) -> &'static str {
    match status {
        Status::Fail => "✗",
        Status::Warning => "▲",
        Status::Pass => "✓",
        Status::Info => "●",
    }
}

fn grade_colors(grade: Grade) -> (Color32, Color32) {
    match grade {
        Grade::APlus | Grade::A => (Color32::from_rgb(46, 125, 50), Color32::WHITE),
        Grade::B => (Color32::from_rgb(104, 159, 56), Color32::WHITE),
        Grade::C => (
            Color32::from_rgb(249, 168, 37),
            Color32::from_rgb(29, 35, 48),
        ),
        Grade::D => (Color32::from_rgb(239, 108, 0), Color32::WHITE),
        Grade::E => (Color32::from_rgb(216, 67, 21), Color32::WHITE),
        Grade::F => (Color32::from_rgb(198, 40, 40), Color32::WHITE),
    }
}

fn grade_badge(ui: &mut egui::Ui, grade: Grade, size: f32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let (bg, fg) = grade_colors(grade);
    ui.painter().rect_filled(rect, size * 0.16, bg);
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        grade.as_str(),
        FontId::proportional(size * if grade == Grade::APlus { 0.4 } else { 0.48 }),
        fg,
    );
    response
}

fn describe_probe(p: &HttpProbe) -> String {
    match p {
        HttpProbe::RedirectsToHttps {
            url,
            status,
            location,
            ..
        } => format!("{url} → {location} ({status})"),
        HttpProbe::ServesHttp {
            final_url, status, ..
        } => format!("served over plain HTTP: {final_url} ({status})"),
        HttpProbe::Unreachable { error, .. } => format!("not reachable ({error})"),
    }
}

fn shorten(s: &str, max: usize) -> String {
    let s = s.trim_start_matches("https://").trim_end_matches('/');
    if s.chars().count() > max {
        format!("{}…", s.chars().take(max - 1).collect::<String>())
    } else {
        s.to_string()
    }
}

// ---------------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------------

impl eframe::App for GuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll();
        let ctx = ui.ctx().clone();
        let mut actions = Vec::new();

        egui::Panel::top("top").show(ui, |ui| self.top_bar(ui, &ctx));
        egui::Panel::left("history")
            .resizable(true)
            .default_size(250.0)
            .size_range(180.0..=420.0)
            .show(ui, |ui| self.history_panel(ui, &mut actions));
        egui::CentralPanel::default().show(ui, |ui| self.central(ui, &mut actions));

        for action in actions {
            self.apply(&ctx, action);
        }
    }
}

impl GuiApp {
    fn top_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.heading(RichText::new("Security Headers Check").strong());
            ui.label(
                RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                    .weak()
                    .small(),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                egui::widgets::global_theme_preference_buttons(ui);
            });
        });
        ui.add_space(4.0);

        ui.horizontal(|ui| {
            let input_width = (ui.available_width() - 200.0).max(200.0);
            let edit = ui.add(
                TextEdit::singleline(&mut self.url)
                    .hint_text("example.com — separate several URLs with spaces")
                    .font(FontId::proportional(16.0))
                    .desired_width(input_width),
            );
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            let scan = ui.add_sized(
                [86.0, 28.0],
                egui::Button::new(RichText::new("Scan").strong()),
            );
            if (scan.clicked() || enter) && !self.url.trim().is_empty() {
                self.start_scans(ctx);
            }
            ui.toggle_value(&mut self.show_settings, "Options");
            if !self.pending.is_empty() {
                ui.spinner();
            }
        });

        if self.show_settings {
            ui.add_space(4.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.settings.follow_redirects, "Follow redirects");
                    ui.checkbox(&mut self.settings.check_http, "Check HTTP → HTTPS redirect");
                    ui.checkbox(&mut self.settings.cors_probe, "CORS probe (test Origin)");
                    ui.checkbox(
                        &mut self.settings.insecure,
                        "Accept invalid TLS certificates",
                    );
                    ui.label("Timeout");
                    ui.add(
                        egui::DragValue::new(&mut self.settings.timeout_secs)
                            .range(1..=120)
                            .suffix(" s"),
                    );
                });
                egui::Grid::new("settings")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("User-Agent");
                        ui.add(
                            TextEdit::singleline(&mut self.settings.user_agent)
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();
                        ui.label("Extra headers");
                        ui.add(
                            TextEdit::multiline(&mut self.settings.extra_headers)
                                .hint_text("Cookie: session=abc\nAuthorization: Bearer …")
                                .desired_rows(2)
                                .code_editor()
                                .desired_width(f32::INFINITY),
                        );
                        ui.end_row();
                        ui.label("Basic auth").on_hover_text(
                            "HTTP Basic authentication. Only sent to the host of the scanned URL \
                             (not after a redirect to another host, never over plain HTTP for an \
                             https:// URL). Credentials in the URL (https://user:pass@host/) \
                             take precedence.",
                        );
                        ui.horizontal(|ui| {
                            ui.add(
                                TextEdit::singleline(&mut self.settings.auth_user)
                                    .hint_text("username")
                                    .desired_width(180.0),
                            );
                            ui.add(
                                TextEdit::singleline(&mut self.settings.auth_password)
                                    .hint_text("password")
                                    .password(true)
                                    .desired_width(180.0),
                            );
                            if (!self.settings.auth_user.is_empty()
                                || !self.settings.auth_password.is_empty())
                                && ui.small_button("Clear").clicked()
                            {
                                self.settings.auth_user.clear();
                                self.settings.auth_password.clear();
                            }
                        });
                        ui.end_row();
                    });
            });
        }

        // Errors and notices
        let mut dismiss = None;
        for (i, err) in self.errors.iter().enumerate() {
            let red = status_color(Status::Fail, ui.visuals().dark_mode);
            egui::Frame::new()
                .stroke((1.0, red))
                .corner_radius(6.0)
                .inner_margin(8.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("✗").color(red));
                        ui.add(egui::Label::new(RichText::new(err).color(red)).wrap());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Dismiss").clicked() {
                                dismiss = Some(i);
                            }
                        });
                    });
                });
        }
        if let Some(i) = dismiss {
            self.errors.remove(i);
        }
        if let Some((text, at)) = &self.notice {
            let now = ui.input(|i| i.time);
            if now - at < 2.5 {
                ui.label(
                    RichText::new(text).color(status_color(Status::Pass, ui.visuals().dark_mode)),
                );
                ctx.request_repaint_after(std::time::Duration::from_millis(500));
            } else {
                self.notice = None;
            }
        }
        ui.add_space(6.0);
    }

    fn history_panel(&self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.strong("Scans");
            if !self.history.is_empty() {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button("Clear").clicked() {
                        actions.push(Action::ClearHistory);
                    }
                });
            }
        });
        ui.separator();

        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            for p in &self.pending {
                ui.horizontal(|ui| {
                    ui.add_sized([26.0, 26.0], egui::Spinner::new());
                    ui.label(RichText::new(shorten(&p.url, 30)).weak());
                });
            }
            for (i, r) in self.history.iter().enumerate().rev() {
                ui.horizontal(|ui| {
                    grade_badge(ui, r.grade, 26.0);
                    let selected = self.selected == Some(i);
                    let resp = ui
                        .selectable_label(selected, shorten(&r.url, 30))
                        .on_hover_text(format!("{} — {}/100\n{}", r.url, r.score, r.scanned_at));
                    if resp.clicked() {
                        actions.push(Action::Select(i));
                    }
                    resp.context_menu(|ui| {
                        if ui.button("Scan again").clicked() {
                            actions.push(Action::Rescan(r.input.clone()));
                            ui.close();
                        }
                        if ui.button("Remove").clicked() {
                            actions.push(Action::Remove(i));
                            ui.close();
                        }
                    });
                });
            }
            if self.history.is_empty() && self.pending.is_empty() {
                ui.label(RichText::new("No scans yet.").weak());
            }
        });
    }

    fn central(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let Some(idx) = self.selected.filter(|&i| i < self.history.len()) else {
            self.empty_state(ui);
            return;
        };

        if self.json_cache.as_ref().is_none_or(|(i, _)| *i != idx) {
            let json = serde_json::to_string_pretty(&self.history[idx]).unwrap_or_default();
            self.json_cache = Some((idx, json));
        }
        let report = &self.history[idx];
        let dark = ui.visuals().dark_mode;

        summary_card(ui, report, idx, actions);
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Findings, "Findings");
            ui.selectable_value(
                &mut self.tab,
                Tab::Headers,
                format!("Raw headers ({})", report.headers.len()),
            );
            ui.selectable_value(&mut self.tab, Tab::Json, "JSON");
        });
        ui.separator();

        match self.tab {
            Tab::Findings => {
                ui.horizontal_wrapped(|ui| {
                    for (i, status) in STATUSES.iter().enumerate() {
                        let n = report.findings_with(*status).count();
                        let text = RichText::new(format!(
                            "{} {} ({n})",
                            status_icon(*status),
                            status.label()
                        ))
                        .color(status_color(*status, dark));
                        ui.toggle_value(&mut self.show[i], text);
                    }
                    ui.add(
                        TextEdit::singleline(&mut self.search)
                            .hint_text("Filter findings…")
                            .desired_width(200.0),
                    );
                });
                ui.add_space(4.0);
                let needle = self.search.to_lowercase();
                ScrollArea::vertical()
                    .auto_shrink(false)
                    .id_salt("findings")
                    .show(ui, |ui| {
                        for (si, status) in STATUSES.iter().enumerate() {
                            if !self.show[si] {
                                continue;
                            }
                            let items: Vec<(usize, &Finding)> = report
                                .findings
                                .iter()
                                .enumerate()
                                .filter(|(_, f)| f.status == *status)
                                .filter(|(_, f)| {
                                    needle.is_empty()
                                        || f.title.to_lowercase().contains(&needle)
                                        || f.header.to_lowercase().contains(&needle)
                                        || f.detail.to_lowercase().contains(&needle)
                                })
                                .collect();
                            if items.is_empty() {
                                continue;
                            }
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(format!("{} ({})", status.label(), items.len()))
                                    .size(17.0)
                                    .strong()
                                    .color(status_color(*status, dark)),
                            );
                            for (fi, f) in items {
                                finding_row(ui, f, (idx, fi), actions);
                            }
                        }
                    });
            }
            Tab::Headers => {
                ui.horizontal(|ui| {
                    if ui.button("Copy all headers").clicked() {
                        let text = report
                            .headers
                            .iter()
                            .map(|h| format!("{}: {}", h.name, h.value))
                            .collect::<Vec<_>>()
                            .join("\n");
                        actions.push(Action::Copy(text, "Headers"));
                    }
                });
                ScrollArea::vertical()
                    .auto_shrink(false)
                    .id_salt("headers")
                    .show(ui, |ui| {
                        let accent = ui.visuals().hyperlink_color;
                        egui::Grid::new(("raw", idx))
                            .striped(true)
                            .num_columns(2)
                            .spacing([16.0, 6.0])
                            .show(ui, |ui| {
                                for h in &report.headers {
                                    ui.label(RichText::new(&h.name).monospace().color(accent));
                                    ui.add(
                                        egui::Label::new(RichText::new(&h.value).monospace())
                                            .wrap(),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
            }
            Tab::Json => {
                let json = self
                    .json_cache
                    .as_ref()
                    .map(|(_, j)| j.as_str())
                    .unwrap_or("");
                ui.horizontal(|ui| {
                    if ui.button("Copy JSON").clicked() {
                        actions.push(Action::Copy(json.to_string(), "JSON"));
                    }
                });
                ScrollArea::both()
                    .auto_shrink(false)
                    .id_salt("json")
                    .show(ui, |ui| {
                        let mut text: &str = json;
                        ui.add(
                            TextEdit::multiline(&mut text)
                                .code_editor()
                                .desired_width(f32::INFINITY),
                        );
                    });
            }
        }
    }

    fn empty_state(&self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.18);
            ui.label(RichText::new("Scan a website").size(24.0).strong());
            ui.add_space(4.0);
            ui.label(RichText::new("Enter a URL above and press Enter. The scheme is optional.").weak());
            ui.add_space(16.0);
            let checks = [
                "HTTPS, HTTP → HTTPS redirect and HSTS (incl. preload readiness)",
                "Content-Security-Policy: unsafe-inline, unsafe-eval, wildcards, base-uri, object-src, <meta> CSP",
                "X-Frame-Options / frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy",
                "COOP, CORP and COEP",
                "Cookie flags: Secure, HttpOnly, SameSite, __Host-/__Secure- prefixes",
                "CORS: does the server trust any Origin?",
                "Information leaks (Server versions, X-Powered-By, debug headers) and deprecated headers",
            ];
            for c in checks {
                ui.label(format!("•  {c}"));
            }
        });
    }
}

fn summary_card(ui: &mut egui::Ui, r: &Report, idx: usize, actions: &mut Vec<Action>) {
    let dark = ui.visuals().dark_mode;
    egui::Frame::group(ui.style())
        .inner_margin(14.0)
        .corner_radius(10.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                grade_badge(ui, r.grade, 92.0);
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    ui.add(egui::Label::new(RichText::new(&r.url).size(19.0).strong()).wrap());
                    ui.label(RichText::new(format!("Score {}/100", r.score)).size(15.0));
                    ui.horizontal(|ui| {
                        let s = &r.summary;
                        for (status, n) in [
                            (Status::Pass, s.passed),
                            (Status::Warning, s.warnings),
                            (Status::Fail, s.failed),
                            (Status::Info, s.info),
                        ] {
                            ui.label(
                                RichText::new(format!(
                                    "{} {n} {}",
                                    status_icon(status),
                                    status.label().to_lowercase()
                                ))
                                .color(status_color(status, dark))
                                .strong(),
                            );
                        }
                    });
                    ui.horizontal(|ui| {
                        if ui.small_button("Scan again").clicked() {
                            actions.push(Action::Rescan(r.input.clone()));
                        }
                        if ui.small_button("Copy as Markdown").clicked() {
                            let md = output::render_markdown(
                                &[(r.input.clone(), Ok(r.clone()))],
                                &TextOptions {
                                    raw: true,
                                    ..Default::default()
                                },
                            );
                            actions.push(Action::Copy(md, "Markdown report"));
                        }
                        if ui
                            .small_button("Save as PDF…")
                            .on_hover_text("PDF report with all findings and the raw headers")
                            .clicked()
                        {
                            actions.push(Action::SavePdf(idx));
                        }
                        if ui.small_button("Remove").clicked() {
                            actions.push(Action::Remove(idx));
                        }
                    });
                });
            });
            ui.add_space(8.0);
            egui::Grid::new("meta")
                .num_columns(2)
                .spacing([16.0, 4.0])
                .show(ui, |ui| {
                    let mut row = |k: &str, v: String| {
                        ui.label(RichText::new(k).weak());
                        ui.add(egui::Label::new(v).wrap());
                        ui.end_row();
                    };
                    if r.final_url != r.url {
                        row("Final URL", r.final_url.clone());
                    }
                    if let Some(ip) = &r.ip {
                        row("IP address", ip.clone());
                    }
                    let reason = reqwest::StatusCode::from_u16(r.status)
                        .ok()
                        .and_then(|c| c.canonical_reason())
                        .unwrap_or("");
                    row("Status", format!("{} {reason}", r.status));
                    if let Some(user) = &r.basic_auth_user {
                        row("Authentication", format!("Basic, user '{user}'"));
                    }
                    for hop in &r.redirects {
                        row(
                            "Redirect",
                            format!(
                                "{} ─{}→ {}",
                                hop.url,
                                hop.status,
                                hop.location.as_deref().unwrap_or("?")
                            ),
                        );
                    }
                    if let Some(p) = &r.http_probe {
                        row("HTTP → HTTPS", describe_probe(p));
                    }
                    row(
                        "Scanned",
                        format!("{} ({} ms)", r.scanned_at, r.duration_ms),
                    );
                });
        });
}

fn finding_row(ui: &mut egui::Ui, f: &Finding, id: (usize, usize), actions: &mut Vec<Action>) {
    let dark = ui.visuals().dark_mode;
    let color = status_color(f.status, dark);
    let mut job = LayoutJob::default();
    job.append(
        status_icon(f.status),
        0.0,
        TextFormat::simple(FontId::proportional(14.0), color),
    );
    job.append(
        &f.title,
        8.0,
        TextFormat::simple(FontId::proportional(14.0), ui.visuals().strong_text_color()),
    );
    job.append(
        &format!("· {}", f.header),
        8.0,
        TextFormat::simple(FontId::monospace(12.0), ui.visuals().weak_text_color()),
    );
    if f.penalty > 0 {
        job.append(
            &format!("−{}", f.penalty),
            10.0,
            TextFormat::simple(FontId::proportional(12.0), color),
        );
    }

    if f.detail.is_empty() && f.recommendation.is_none() {
        ui.horizontal(|ui| {
            ui.add_space(18.0);
            ui.label(job);
        });
        return;
    }

    egui::CollapsingHeader::new(job)
        .id_salt(("finding", id))
        .default_open(matches!(f.status, Status::Fail | Status::Warning))
        .show(ui, |ui| {
            if !f.detail.is_empty() {
                ui.add(
                    egui::Label::new(RichText::new(&f.detail).color(ui.visuals().text_color()))
                        .wrap(),
                );
            }
            if let Some(fix) = f
                .recommendation
                .as_ref()
                .filter(|_| f.status != Status::Pass)
            {
                egui::Frame::new()
                    .fill(ui.visuals().code_bg_color)
                    .corner_radius(6.0)
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new("Fix:")
                                    .strong()
                                    .color(status_color(Status::Pass, dark)),
                            );
                            ui.add(egui::Label::new(fix.as_str()).wrap());
                            if ui.small_button("Copy").clicked() {
                                actions.push(Action::Copy(fix.clone(), "Recommendation"));
                            }
                        });
                    });
            }
            ui.label(
                RichText::new(format!("Category: {}", f.category.label()))
                    .small()
                    .weak(),
            );
        });
}
