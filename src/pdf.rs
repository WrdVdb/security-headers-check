//! PDF report with everything in a [`Report`]: summary, scan details, score
//! breakdown, all findings and the raw response headers.
//!
//! The file is written directly, without a PDF library. It only uses the
//! standard fonts Helvetica and Courier, which every PDF reader has built in,
//! so no fonts need to be embedded. Those fonts are limited to the WinAnsi
//! (Latin-1) character set: other characters become an ASCII look-alike
//! (`→` becomes `->`) or `?`.

use std::fmt::Write;

use crate::analysis::{Category, Finding, Status};
use crate::grade::{self, Grade};
use crate::output::{ScanOutcome, describe_probe};
use crate::report::Report;
use crate::scanner::HttpProbe;

// Geometry in points (1/72 inch): A4 portrait. `y` values in this module are
// distances from the top of the page; they are flipped when written out.
const PAGE_W: f32 = 595.28;
const PAGE_H: f32 = 841.89;
const MARGIN: f32 = 50.0;
const TOP: f32 = 50.0;
/// Space kept free at the bottom of every page for the footer.
const BOTTOM: f32 = 64.0;
const CONTENT_W: f32 = PAGE_W - 2.0 * MARGIN;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The PDF for one or more scans. With a single successful scan this is just
/// its report; otherwise an overview page comes first.
pub fn render(outcomes: &[ScanOutcome]) -> Vec<u8> {
    let reports: Vec<&Report> = outcomes
        .iter()
        .filter_map(|(_, o)| o.as_ref().ok())
        .collect();
    let single = outcomes.len() == 1 && reports.len() == 1;

    let mut doc = Doc::default();
    if !single {
        overview(&mut doc, outcomes);
    }
    for r in &reports {
        report(&mut doc, r);
    }
    let title = match reports.first() {
        Some(r) if single => format!("Security headers report: {}", r.url),
        _ => "Security headers report".to_string(),
    };
    doc.finish(&title)
}

/// The PDF report of one scan.
pub fn render_report(report: &Report) -> Vec<u8> {
    render(&[(report.input.clone(), Ok(report.clone()))])
}

/// Suggested file name, e.g. `security-headers-example.com.pdf`.
pub fn file_name(report: &Report) -> String {
    let host = url::Url::parse(&report.final_url)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_else(|| "report".into());
    let safe: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("security-headers-{safe}.pdf")
}

// ---------------------------------------------------------------------------
// Colours
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
struct Rgb(u8, u8, u8);

const TEXT: Rgb = Rgb(29, 35, 48);
const MUTED: Rgb = Rgb(98, 106, 122);
const RULE: Rgb = Rgb(218, 222, 229);
const STRIPE: Rgb = Rgb(244, 246, 249);
const ACCENT: Rgb = Rgb(30, 99, 181);

impl Rgb {
    /// Mixed with white; `amount` is the share of this colour.
    fn tint(self, amount: f32) -> Rgb {
        let mix = |c: u8| (255.0 - (255.0 - f32::from(c)) * amount).round() as u8;
        Rgb(mix(self.0), mix(self.1), mix(self.2))
    }

    fn components(self) -> String {
        let c = |v: u8| f32::from(v) / 255.0;
        format!("{:.3} {:.3} {:.3}", c(self.0), c(self.1), c(self.2))
    }
}

fn status_color(status: Status) -> Rgb {
    match status {
        Status::Fail => Rgb(198, 40, 40),
        Status::Warning => Rgb(178, 106, 0),
        Status::Pass => Rgb(46, 125, 50),
        Status::Info => Rgb(30, 99, 181),
    }
}

/// (background, text), the same as in the desktop app.
fn grade_colors(grade: Grade) -> (Rgb, Rgb) {
    let white = Rgb(255, 255, 255);
    match grade {
        Grade::APlus | Grade::A => (Rgb(46, 125, 50), white),
        Grade::B => (Rgb(104, 159, 56), white),
        Grade::C => (Rgb(249, 168, 37), TEXT),
        Grade::D => (Rgb(239, 108, 0), white),
        Grade::E => (Rgb(216, 67, 21), white),
        Grade::F => (Rgb(198, 40, 40), white),
    }
}

// ---------------------------------------------------------------------------
// Fonts and text
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Font {
    Regular,
    Bold,
    Mono,
    MonoBold,
}

/// (resource name, base font), in the order of [`Font`].
const FONTS: [(&str, &str); 4] = [
    ("F1", "Helvetica"),
    ("F2", "Helvetica-Bold"),
    ("F3", "Courier"),
    ("F4", "Courier-Bold"),
];

/// Advance widths (1/1000 em) of the ASCII characters 32..=126, from the
/// Adobe font metrics of the standard fonts.
#[rustfmt::skip]
const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
    278, 278, 584, 584, 584, 556, 1015,
    667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
    278, 278, 278, 469, 556, 333,
    556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556,
    556, 333, 500, 278, 556, 500, 722, 500, 500, 500,
    334, 260, 334, 584,
];

#[rustfmt::skip]
const HELVETICA_BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
    333, 333, 584, 584, 584, 611, 975,
    722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
    333, 278, 333, 584, 556, 333,
    556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611,
    611, 389, 556, 333, 611, 556, 778, 556, 556, 500,
    389, 280, 389, 584,
];

impl Font {
    fn id(self) -> &'static str {
        FONTS[self as usize].0
    }

    /// Advance width of a WinAnsi byte in 1/1000 of the font size. Outside
    /// ASCII the widths are rounded up a little, which only makes lines wrap
    /// slightly earlier.
    fn glyph_width(self, b: u8) -> u16 {
        let table = match self {
            Font::Mono | Font::MonoBold => return 600,
            Font::Regular => &HELVETICA,
            Font::Bold => &HELVETICA_BOLD,
        };
        match b {
            32..=126 => table[usize::from(b - 32)],
            0x85 | 0x89 | 0x97 | 0x99 | 0xC6 => 1000,
            0x95 => 350,
            0x82 | 0x91 | 0x92 | 0xA0 | 0xB7 => 278,
            0x84 | 0x93 | 0x94 => 500,
            0xC0..=0xDE => 778,
            _ => 611,
        }
    }

    fn width(self, text: &[u8], size: f32) -> f32 {
        let units: u32 = text.iter().map(|&b| u32::from(self.glyph_width(b))).sum();
        units as f32 * size / 1000.0
    }
}

fn line_height(size: f32) -> f32 {
    size * 1.35
}

/// UTF-8 → WinAnsi bytes. Newlines are kept (for [`wrap`]); other control
/// characters are dropped.
fn encode(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        let mapped: &[u8] = match c {
            ' '..='~' | '\n' => {
                out.push(c as u8);
                continue;
            }
            '\u{a0}'..='\u{ff}' => {
                out.push(c as u32 as u8);
                continue;
            }
            '\t' => b" ",
            '€' => b"\x80",
            '‚' => b"\x82",
            'ƒ' => b"\x83",
            '„' => b"\x84",
            '…' => b"\x85",
            '†' => b"\x86",
            '‡' => b"\x87",
            'ˆ' => b"\x88",
            '‰' => b"\x89",
            'Š' => b"\x8A",
            '‹' => b"\x8B",
            'Œ' => b"\x8C",
            'Ž' => b"\x8E",
            '\u{2018}' => b"\x91",
            '\u{2019}' => b"\x92",
            '\u{201C}' => b"\x93",
            '\u{201D}' => b"\x94",
            '•' => b"\x95",
            '–' => b"\x96",
            '—' => b"\x97",
            '˜' => b"\x98",
            '™' => b"\x99",
            'š' => b"\x9A",
            '›' => b"\x9B",
            'œ' => b"\x9C",
            'ž' => b"\x9E",
            'Ÿ' => b"\x9F",
            '→' | '⟶' | '⇒' => b"->",
            '←' => b"<-",
            '↔' => b"<->",
            '≥' => b">=",
            '≤' => b"<=",
            '≠' => b"!=",
            '─' | '−' | '‐' | '‑' | '‒' => b"-",
            '✓' | '✔' => b"OK",
            '✗' | '✖' => b"x",
            '\u{2009}' | '\u{200A}' | '\u{202F}' | '\u{2002}' | '\u{2003}' => b" ",
            c if c.is_control() || c == '\u{200B}' || c == '\u{FEFF}' => b"",
            _ => b"?",
        };
        out.extend_from_slice(mapped);
    }
    out
}

/// Word-wrap `text` to `width`. Newlines start a new line; words longer than
/// a line (hashes, long tokens) are broken. Always returns at least one line.
fn wrap(text: &str, font: Font, size: f32, width: f32) -> Vec<Vec<u8>> {
    let bytes = encode(text);
    let space = font.width(b" ", size);
    let mut lines = Vec::new();
    for para in bytes.split(|&b| b == b'\n') {
        let mut line: Vec<u8> = Vec::new();
        let mut line_w = 0.0;
        for word in para.split(|&b| b == b' ').filter(|w| !w.is_empty()) {
            let word_w = font.width(word, size);
            if !line.is_empty() && line_w + space + word_w > width {
                lines.push(std::mem::take(&mut line));
                line_w = 0.0;
            }
            if word_w > width {
                for &b in word {
                    let w = font.width(&[b], size);
                    if !line.is_empty() && line_w + w > width {
                        lines.push(std::mem::take(&mut line));
                        line_w = 0.0;
                    }
                    line.push(b);
                    line_w += w;
                }
                continue;
            }
            if !line.is_empty() {
                line.push(b' ');
                line_w += space;
            }
            line.extend_from_slice(word);
            line_w += word_w;
        }
        lines.push(line);
    }
    lines
}

/// Cut `text` off with an ellipsis so that it fits in `width`.
fn truncate(text: &[u8], font: Font, size: f32, width: f32) -> Vec<u8> {
    if font.width(text, size) <= width {
        return text.to_vec();
    }
    let room = width - font.width(b"\x85", size);
    let mut out = Vec::new();
    let mut w = 0.0;
    for &b in text {
        w += font.width(&[b], size);
        if w > room {
            break;
        }
        out.push(b);
    }
    out.push(0x85);
    out
}

/// A PDF literal string: `(...)` with `\`, `(` and `)` escaped and non-ASCII
/// bytes written as octal escapes, so content streams stay plain ASCII.
fn pdf_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() + 2);
    s.push('(');
    for &b in bytes {
        match b {
            b'(' | b')' | b'\\' => {
                s.push('\\');
                s.push(char::from(b));
            }
            0x20..=0x7E => s.push(char::from(b)),
            _ => {
                let _ = write!(s, "\\{b:03o}");
            }
        }
    }
    s.push(')');
    s
}

// ---------------------------------------------------------------------------
// Page layout
// ---------------------------------------------------------------------------

struct Page {
    ops: String,
    /// Shown in the footer, e.g. the URL of the report on this page.
    footer: String,
}

#[derive(Default)]
struct Doc {
    pages: Vec<Page>,
    /// Cursor: distance from the top of the current page.
    y: f32,
    /// Footer label for pages started from now on.
    footer: String,
}

/// A piece of text on a [`Row`]. `x` is the left edge, or the right edge
/// when `right` is set.
struct Span {
    x: f32,
    font: Font,
    size: f32,
    color: Rgb,
    text: Vec<u8>,
    right: bool,
}

fn span(x: f32, font: Font, size: f32, color: Rgb, text: Vec<u8>) -> Span {
    Span {
        x,
        font,
        size,
        color,
        text,
        right: false,
    }
}

fn span_right(x: f32, font: Font, size: f32, color: Rgb, text: Vec<u8>) -> Span {
    Span {
        right: true,
        ..span(x, font, size, color, text)
    }
}

/// One horizontal strip of a block; text is vertically centred in it.
struct Row {
    h: f32,
    spans: Vec<Span>,
}

impl Row {
    fn gap(h: f32) -> Row {
        Row {
            h,
            spans: Vec::new(),
        }
    }

    fn text(size: f32, spans: Vec<Span>) -> Row {
        Row {
            h: line_height(size),
            spans,
        }
    }
}

impl Doc {
    fn new_page(&mut self) {
        self.pages.push(Page {
            ops: String::new(),
            footer: self.footer.clone(),
        });
        self.y = TOP;
    }

    /// Start a new page unless `h` more points fit on the current one.
    fn ensure(&mut self, h: f32) {
        if self.pages.is_empty() || self.y + h > PAGE_H - BOTTOM {
            self.new_page();
        }
    }

    fn at_page_top(&self) -> bool {
        self.y <= TOP + 0.5
    }

    fn ops(&mut self) -> &mut String {
        if self.pages.is_empty() {
            self.new_page();
        }
        &mut self.pages.last_mut().expect("a page exists").ops
    }

    fn rect(&mut self, x: f32, top: f32, w: f32, h: f32, color: Rgb) {
        let y = PAGE_H - top - h;
        let _ = writeln!(
            self.ops(),
            "{} rg {x:.2} {y:.2} {w:.2} {h:.2} re f",
            color.components()
        );
    }

    fn rounded_rect(&mut self, x: f32, top: f32, w: f32, h: f32, r: f32, color: Rgb) {
        let r = r.min(w / 2.0).min(h / 2.0);
        let k = r * 0.5523; // control point distance for a quarter circle
        let (x0, y0, x1, y1) = (x, PAGE_H - top - h, x + w, PAGE_H - top);
        let _ = writeln!(
            self.ops(),
            "{c} rg {a:.2} {y0:.2} m {b:.2} {y0:.2} l \
             {c1:.2} {y0:.2} {x1:.2} {d1:.2} {x1:.2} {d:.2} c {x1:.2} {e:.2} l \
             {x1:.2} {e1:.2} {c1:.2} {y1:.2} {b:.2} {y1:.2} c {a:.2} {y1:.2} l \
             {a1:.2} {y1:.2} {x0:.2} {e1:.2} {x0:.2} {e:.2} c {x0:.2} {d:.2} l \
             {x0:.2} {d1:.2} {a1:.2} {y0:.2} {a:.2} {y0:.2} c h f",
            c = color.components(),
            a = x0 + r,
            b = x1 - r,
            c1 = x1 - r + k,
            a1 = x0 + r - k,
            d = y0 + r,
            d1 = y0 + r - k,
            e = y1 - r,
            e1 = y1 - r + k,
        );
    }

    fn hline(&mut self, x: f32, top: f32, w: f32, color: Rgb) {
        let y = PAGE_H - top;
        let _ = writeln!(
            self.ops(),
            "{} RG 0.6 w {x:.2} {y:.2} m {:.2} {y:.2} l S",
            color.components(),
            x + w
        );
    }

    fn text(&mut self, x: f32, baseline: f32, font: Font, size: f32, color: Rgb, text: &[u8]) {
        if text.is_empty() {
            return;
        }
        let y = PAGE_H - baseline;
        let _ = writeln!(
            self.ops(),
            "BT {} rg /{} {size:.1} Tf {x:.2} {y:.2} Td {} Tj ET",
            color.components(),
            font.id(),
            pdf_string(text)
        );
    }

    fn text_right(
        &mut self,
        right: f32,
        baseline: f32,
        font: Font,
        size: f32,
        color: Rgb,
        text: &[u8],
    ) {
        let x = right - font.width(text, size);
        self.text(x, baseline, font, size, color, text);
    }

    /// Draw rows top to bottom, with an optional background and a coloured
    /// bar on the left. A short block moves to the next page as a whole; a
    /// long one is split over pages, but not right after its first lines.
    fn block(&mut self, rows: Vec<Row>, background: Option<Rgb>, bar: Option<Rgb>) {
        const KEEP_TOGETHER: f32 = 200.0;
        const MIN_START: f32 = 80.0;
        let total: f32 = rows.iter().map(|r| r.h).sum();
        let keep = if total <= KEEP_TOGETHER {
            total
        } else {
            let mut start = 0.0;
            for row in &rows {
                start += row.h;
                if start >= MIN_START {
                    break;
                }
            }
            start
        };
        self.ensure(keep);
        for row in rows {
            self.ensure(row.h);
            if let Some(bg) = background {
                self.rect(MARGIN, self.y, CONTENT_W, row.h, bg);
            }
            if let Some(bar) = bar {
                self.rect(MARGIN, self.y, 3.0, row.h, bar);
            }
            for s in row.spans {
                let baseline = self.y + row.h / 2.0 + s.size * 0.3;
                if s.right {
                    self.text_right(s.x, baseline, s.font, s.size, s.color, &s.text);
                } else {
                    self.text(s.x, baseline, s.font, s.size, s.color, &s.text);
                }
            }
            self.y += row.h;
        }
    }

    /// Wrapped text across the full content width.
    fn paragraph(&mut self, text: &str, font: Font, size: f32, color: Rgb) {
        for line in wrap(text, font, size, CONTENT_W) {
            self.block(
                vec![Row::text(size, vec![span(MARGIN, font, size, color, line)])],
                None,
                None,
            );
        }
    }

    fn section_title(&mut self, title: &str) {
        // Keep the heading together with the start of the section.
        self.ensure(90.0);
        if !self.at_page_top() {
            self.y += 16.0;
        }
        self.text(
            MARGIN,
            self.y + 13.0,
            Font::Bold,
            13.5,
            TEXT,
            &encode(title),
        );
        self.y += 20.0;
        self.hline(MARGIN, self.y, CONTENT_W, RULE);
        self.y += 8.0;
    }

    /// Serialise to a PDF file.
    fn finish(mut self, title: &str) -> Vec<u8> {
        if self.pages.is_empty() {
            self.new_page();
        }
        let n = self.pages.len();
        for (i, page) in self.pages.iter_mut().enumerate() {
            let mut footer = Doc::default();
            footer.pages.push(Page {
                ops: String::new(),
                footer: String::new(),
            });
            let line_top = PAGE_H - 44.0;
            let baseline = PAGE_H - 30.0;
            footer.hline(MARGIN, line_top, CONTENT_W, RULE);
            let pages = encode(&format!("Page {} of {n}", i + 1));
            let pages_w = Font::Regular.width(&pages, 8.0);
            let mut label = format!("security-headers-check v{VERSION}");
            if !page.footer.is_empty() {
                label.push_str("  \u{b7}  ");
                label.push_str(&page.footer);
            }
            let label = truncate(
                &encode(&label),
                Font::Regular,
                8.0,
                CONTENT_W - pages_w - 24.0,
            );
            footer.text(MARGIN, baseline, Font::Regular, 8.0, MUTED, &label);
            footer.text_right(PAGE_W - MARGIN, baseline, Font::Regular, 8.0, MUTED, &pages);
            page.ops.push_str(&footer.pages[0].ops);
        }

        // Objects: 1 catalog, 2 page tree, 3..=6 fonts, 7 info, then a page
        // and its content stream for every page.
        let page_id = |i: usize| 8 + 2 * i;
        let mut objects: Vec<String> = Vec::with_capacity(7 + 2 * n);
        objects.push("<< /Type /Catalog /Pages 2 0 R >>".into());
        let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", page_id(i))).collect();
        objects.push(format!(
            "<< /Type /Pages /Kids [{}] /Count {n} >>",
            kids.join(" ")
        ));
        for (_, base) in FONTS {
            objects.push(format!(
                "<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding /WinAnsiEncoding >>"
            ));
        }
        let producer = pdf_string(&encode(&format!("security-headers-check {VERSION}")));
        objects.push(format!(
            "<< /Title {} /Producer {producer} /Creator {producer} >>",
            pdf_string(&encode(title))
        ));
        let fonts: String = FONTS
            .iter()
            .enumerate()
            .map(|(i, (id, _))| format!("/{id} {} 0 R ", 3 + i))
            .collect();
        for (i, page) in self.pages.iter().enumerate() {
            objects.push(format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] \
                 /Resources << /Font << {fonts}>> >> /Contents {} 0 R >>",
                page_id(i) + 1
            ));
            objects.push(format!(
                "<< /Length {} >>\nstream\n{}endstream",
                page.ops.len(),
                page.ops
            ));
        }

        let mut out: Vec<u8> = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = Vec::with_capacity(objects.len());
        for (i, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
        }
        let xref = out.len();
        let mut tail = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
        for off in offsets {
            // Every xref entry is exactly 20 bytes, including the space before the newline.
            let _ = writeln!(tail, "{off:010} 00000 n ");
        }
        let _ = write!(
            tail,
            "trailer\n<< /Size {} /Root 1 0 R /Info 7 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        );
        out.extend_from_slice(tail.as_bytes());
        out
    }
}

// ---------------------------------------------------------------------------
// Report content
// ---------------------------------------------------------------------------

fn report(doc: &mut Doc, r: &Report) {
    doc.footer = r.url.clone();
    doc.new_page();
    summary(doc, r);
    details(doc, r);
    score_breakdown(doc, r);
    findings(doc, r);
    raw_headers(doc, r);
}

fn summary(doc: &mut Doc, r: &Report) {
    let top = doc.y;
    doc.text(
        MARGIN,
        top + 9.0,
        Font::Bold,
        8.5,
        MUTED,
        b"SECURITY HEADERS REPORT",
    );
    doc.text_right(
        PAGE_W - MARGIN,
        top + 9.0,
        Font::Regular,
        8.5,
        MUTED,
        &encode(&r.scanned_at),
    );
    doc.y += 26.0;

    // Grade badge
    let top = doc.y;
    let badge = 84.0;
    let (bg, fg) = grade_colors(r.grade);
    doc.rounded_rect(MARGIN, top, badge, badge, 13.0, bg);
    let size = if r.grade == Grade::APlus { 36.0 } else { 44.0 };
    let label = r.grade.as_str().as_bytes();
    let x = MARGIN + (badge - Font::Bold.width(label, size)) / 2.0;
    doc.text(
        x,
        top + badge / 2.0 + size * 0.36,
        Font::Bold,
        size,
        fg,
        label,
    );

    // URL, score and counts next to it
    let x = MARGIN + badge + 18.0;
    let w = CONTENT_W - badge - 18.0;
    let mut y = top - 2.0;
    for line in wrap(&r.url, Font::Bold, 16.0, w) {
        doc.text(x, y + 16.0, Font::Bold, 16.0, TEXT, &line);
        y += 20.0;
    }
    y += 3.0;
    let score = format!("Score {}/100  \u{b7}  Grade {}", r.score, r.grade);
    doc.text(x, y + 11.5, Font::Regular, 12.0, TEXT, &encode(&score));
    y += 21.0;

    let s = &r.summary;
    let mut cx = x;
    for (status, n, label) in [
        (Status::Fail, s.failed, "failed"),
        (Status::Warning, s.warnings, "warnings"),
        (Status::Pass, s.passed, "passed"),
        (Status::Info, s.info, "info"),
    ] {
        let color = status_color(status);
        let text = encode(&format!("{n} {label}"));
        doc.rounded_rect(cx, y + 2.0, 8.0, 8.0, 4.0, color);
        cx += 12.0;
        doc.text(cx, y + 9.5, Font::Bold, 9.5, color, &text);
        cx += Font::Bold.width(&text, 9.5) + 16.0;
    }
    y += 20.0;

    // Score bar
    doc.rounded_rect(x, y, w, 6.0, 3.0, RULE);
    let filled = w * r.score.min(100) as f32 / 100.0;
    if filled > 0.0 {
        doc.rounded_rect(x, y, filled.max(6.0), 6.0, 3.0, bg);
    }
    y += 6.0;

    doc.y = (top + badge).max(y) + 4.0;
}

fn status_text(code: u16) -> String {
    let reason = reqwest::StatusCode::from_u16(code)
        .ok()
        .and_then(|c| c.canonical_reason())
        .unwrap_or("");
    format!("{code} {reason}").trim_end().to_string()
}

fn details(doc: &mut Doc, r: &Report) {
    doc.section_title("Scan details");

    let mut rows: Vec<(String, String)> = vec![("Scanned URL".into(), r.url.clone())];
    if r.input != r.url {
        rows.push(("Input".into(), r.input.clone()));
    }
    if r.final_url != r.url {
        rows.push(("Final URL".into(), r.final_url.clone()));
    }
    rows.push((
        "IP address".into(),
        r.ip.clone().unwrap_or_else(|| "unknown".into()),
    ));
    rows.push(("HTTP status".into(), status_text(r.status)));
    if let Some(user) = &r.basic_auth_user {
        rows.push((
            "Authentication".into(),
            format!("HTTP Basic, user '{user}'"),
        ));
    }
    if r.redirects.is_empty() {
        rows.push(("Redirects".into(), "none".into()));
    }
    for (i, hop) in r.redirects.iter().enumerate() {
        rows.push((
            format!("Redirect {}", i + 1),
            format!(
                "{} -> {} ({})",
                hop.url,
                hop.location.as_deref().unwrap_or("?"),
                status_text(hop.status)
            ),
        ));
    }
    match &r.http_probe {
        Some(p) => {
            let mut text = describe_probe(p);
            if let HttpProbe::RedirectsToHttps { direct, .. } = p {
                text.push_str(if *direct {
                    "; redirects straight to HTTPS on the same host"
                } else {
                    "; does not redirect straight to HTTPS on the same host"
                });
            }
            rows.push(("HTTP -> HTTPS".into(), text));
        }
        None => rows.push(("HTTP -> HTTPS".into(), "not checked".into())),
    }
    rows.push(("Scanned at".into(), r.scanned_at.clone()));
    rows.push(("Duration".into(), format!("{} ms", r.duration_ms)));
    rows.push((
        "Results".into(),
        format!(
            "{} findings, {} response headers",
            r.findings.len(),
            r.headers.len()
        ),
    ));
    rows.push((
        "Generated by".into(),
        format!("security-headers-check v{VERSION}"),
    ));

    const KEY_W: f32 = 118.0;
    const SIZE: f32 = 9.5;
    for (key, value) in rows {
        let lines = wrap(&value, Font::Regular, SIZE, CONTENT_W - KEY_W);
        let mut block = Vec::with_capacity(lines.len() + 1);
        for (i, line) in lines.into_iter().enumerate() {
            let mut spans = vec![span(MARGIN + KEY_W, Font::Regular, SIZE, TEXT, line)];
            if i == 0 {
                spans.push(span(MARGIN, Font::Regular, SIZE, MUTED, encode(&key)));
            }
            block.push(Row::text(SIZE, spans));
        }
        block.push(Row::gap(2.5));
        doc.block(block, None, None);
    }
}

fn score_breakdown(doc: &mut Doc, r: &Report) {
    doc.section_title("Score breakdown");
    doc.paragraph(
        "Every finding subtracts penalty points from 100. Some categories are capped so that \
         they cannot dominate the score: cookies at 15, information disclosure at 6 and \
         deprecated headers at 3 points.",
        Font::Regular,
        9.0,
        MUTED,
    );
    doc.y += 6.0;

    const SIZE: f32 = 9.0;
    // Right edges of the number columns.
    let cols: [f32; 6] = [250.0, 300.0, 350.0, 390.0, 440.0, CONTENT_W - 8.0].map(|c| MARGIN + c);
    let headings = ["Failed", "Warnings", "Passed", "Info", "Penalty", "Counted"];
    let mut header = vec![span(
        MARGIN + 8.0,
        Font::Bold,
        8.5,
        MUTED,
        b"Category".to_vec(),
    )];
    for (x, h) in cols.iter().zip(headings) {
        header.push(span_right(
            *x,
            Font::Bold,
            8.5,
            MUTED,
            h.as_bytes().to_vec(),
        ));
    }
    doc.block(
        vec![Row::gap(3.0), Row::text(8.5, header), Row::gap(3.0)],
        Some(STRIPE),
        None,
    );

    let mut total_penalty = 0;
    let mut total_counted = 0;
    for category in Category::ALL {
        let items: Vec<&Finding> = r
            .findings
            .iter()
            .filter(|f| f.category == category)
            .collect();
        if items.is_empty() {
            continue;
        }
        let count = |s: Status| items.iter().filter(|f| f.status == s).count();
        let penalty: u32 = items.iter().map(|f| f.penalty).sum();
        let cap = grade::category_cap(category);
        let counted = penalty.min(cap);
        total_penalty += penalty;
        total_counted += counted;

        let num = |n: usize| {
            if n == 0 {
                b"-".to_vec()
            } else {
                n.to_string().into_bytes()
            }
        };
        let points = |n: u32| {
            if n == 0 {
                b"-".to_vec()
            } else {
                format!("-{n}").into_bytes()
            }
        };
        let counted_text = if penalty > cap {
            format!("-{counted} (max)").into_bytes()
        } else {
            points(counted)
        };
        let values = [
            num(count(Status::Fail)),
            num(count(Status::Warning)),
            num(count(Status::Pass)),
            num(count(Status::Info)),
            points(penalty),
            counted_text,
        ];
        let mut spans = vec![span(
            MARGIN + 8.0,
            Font::Regular,
            SIZE,
            TEXT,
            encode(category.label()),
        )];
        for (x, v) in cols.iter().zip(values) {
            spans.push(span_right(*x, Font::Regular, SIZE, TEXT, v));
        }
        doc.block(
            vec![Row::gap(2.0), Row::text(SIZE, spans), Row::gap(2.0)],
            None,
            None,
        );
        doc.hline(MARGIN, doc.y, CONTENT_W, RULE);
    }

    let score = 100u32.saturating_sub(total_counted);
    let total = vec![
        span(MARGIN + 8.0, Font::Bold, SIZE, TEXT, b"Total".to_vec()),
        span_right(
            cols[4],
            Font::Bold,
            SIZE,
            TEXT,
            format!("-{total_penalty}").into_bytes(),
        ),
        span_right(
            cols[5],
            Font::Bold,
            SIZE,
            TEXT,
            format!("-{total_counted}").into_bytes(),
        ),
    ];
    doc.block(
        vec![Row::gap(2.0), Row::text(SIZE, total), Row::gap(2.0)],
        None,
        None,
    );
    doc.y += 6.0;

    let floor = if total_counted > 100 {
        " (the score cannot go below 0)"
    } else {
        ""
    };
    let mut text = format!(
        "Score: 100 - {total_counted} = {score}{floor}, grade {}.",
        r.grade
    );
    if score >= 95 && r.summary.failed > 0 {
        text.push_str(" A+ requires that no check failed.");
    }
    doc.paragraph(&text, Font::Bold, 9.5, TEXT);
}

fn findings(doc: &mut Doc, r: &Report) {
    doc.section_title(&format!("Findings ({})", r.findings.len()));
    if r.findings.is_empty() {
        doc.paragraph("No findings.", Font::Regular, 9.5, MUTED);
    }
    for status in [Status::Fail, Status::Warning, Status::Pass, Status::Info] {
        let items: Vec<&Finding> = r.findings_with(status).collect();
        if items.is_empty() {
            continue;
        }
        // The heading stays with at least the start of the first finding.
        doc.ensure(70.0);
        if !doc.at_page_top() {
            doc.y += 6.0;
        }
        let color = status_color(status);
        doc.rounded_rect(MARGIN, doc.y + 3.0, 9.0, 9.0, 2.0, color);
        let heading = encode(&format!("{} ({})", status.label(), items.len()));
        doc.text(
            MARGIN + 15.0,
            doc.y + 11.5,
            Font::Bold,
            11.5,
            color,
            &heading,
        );
        doc.y += 22.0;
        for f in items {
            finding(doc, f);
        }
    }
}

fn finding(doc: &mut Doc, f: &Finding) {
    const PAD: f32 = 7.0;
    const FIX_W: f32 = 26.0;
    let color = status_color(f.status);
    let x = MARGIN + 14.0;
    let right = MARGIN + CONTENT_W - 10.0;
    let w = right - x;

    let penalty = (f.penalty > 0).then(|| encode(&format!("-{}", f.penalty)));
    let penalty_w = penalty
        .as_ref()
        .map_or(0.0, |p| Font::Bold.width(p, 10.0) + 12.0);

    let mut rows = vec![Row::gap(PAD)];
    for (i, line) in wrap(&f.title, Font::Bold, 10.5, w - penalty_w)
        .into_iter()
        .enumerate()
    {
        let mut spans = vec![span(x, Font::Bold, 10.5, TEXT, line)];
        if let (0, Some(p)) = (i, &penalty) {
            spans.push(span_right(right, Font::Bold, 10.0, color, p.clone()));
        }
        rows.push(Row::text(10.5, spans));
    }

    // Header in monospace, followed by the category.
    let category = encode(&format!("  \u{b7}  {}", f.category.label()));
    let mut meta = wrap(&f.header, Font::Mono, 8.5, w);
    let last = meta.pop().unwrap_or_default();
    for line in meta {
        rows.push(Row::text(8.5, vec![span(x, Font::Mono, 8.5, MUTED, line)]));
    }
    let last_w = Font::Mono.width(&last, 8.5);
    if last_w + Font::Regular.width(&category, 8.5) <= w {
        rows.push(Row::text(
            8.5,
            vec![
                span(x, Font::Mono, 8.5, MUTED, last),
                span(x + last_w, Font::Regular, 8.5, MUTED, category),
            ],
        ));
    } else {
        rows.push(Row::text(8.5, vec![span(x, Font::Mono, 8.5, MUTED, last)]));
        let category = encode(f.category.label());
        rows.push(Row::text(
            8.5,
            vec![span(x, Font::Regular, 8.5, MUTED, category)],
        ));
    }

    if !f.detail.is_empty() {
        rows.push(Row::gap(4.0));
        for line in wrap(&f.detail, Font::Regular, 9.5, w) {
            rows.push(Row::text(
                9.5,
                vec![span(x, Font::Regular, 9.5, TEXT, line)],
            ));
        }
    }

    if let Some(fix) = &f.recommendation {
        let label: &[u8] = if f.status == Status::Pass {
            b"Tip"
        } else {
            b"Fix"
        };
        rows.push(Row::gap(4.0));
        for (i, line) in wrap(fix, Font::Regular, 9.5, w - FIX_W)
            .into_iter()
            .enumerate()
        {
            let mut spans = vec![span(x + FIX_W, Font::Regular, 9.5, TEXT, line)];
            if i == 0 {
                let green = status_color(Status::Pass);
                spans.push(span(x, Font::Bold, 9.5, green, label.to_vec()));
            }
            rows.push(Row::text(9.5, spans));
        }
    }
    rows.push(Row::gap(PAD));

    doc.block(rows, Some(color.tint(0.07)), Some(color));
    doc.y += 6.0;
}

fn raw_headers(doc: &mut Doc, r: &Report) {
    doc.section_title(&format!("Raw response headers ({})", r.headers.len()));
    if r.headers.is_empty() {
        doc.paragraph(
            "The response contained no headers.",
            Font::Regular,
            9.5,
            MUTED,
        );
        return;
    }

    const SIZE: f32 = 8.0;
    const NAME_W: f32 = 168.0;
    for (i, h) in r.headers.iter().enumerate() {
        let names = wrap(&h.name, Font::MonoBold, SIZE, NAME_W - 16.0);
        let values = wrap(&h.value, Font::Mono, SIZE, CONTENT_W - NAME_W - 8.0);
        let n = names.len().max(values.len());
        let mut names = names.into_iter();
        let mut values = values.into_iter();
        let mut rows = vec![Row::gap(3.0)];
        for _ in 0..n {
            let mut spans = Vec::new();
            if let Some(name) = names.next() {
                spans.push(span(MARGIN + 8.0, Font::MonoBold, SIZE, ACCENT, name));
            }
            if let Some(value) = values.next() {
                spans.push(span(MARGIN + NAME_W, Font::Mono, SIZE, TEXT, value));
            }
            rows.push(Row::text(SIZE, spans));
        }
        rows.push(Row::gap(3.0));
        doc.block(rows, (i % 2 == 0).then_some(STRIPE), None);
    }
}

/// First page when several URLs were scanned (or a scan failed).
fn overview(doc: &mut Doc, outcomes: &[ScanOutcome]) {
    doc.footer = "Overview".into();
    doc.new_page();
    doc.text(
        MARGIN,
        doc.y + 20.0,
        Font::Bold,
        22.0,
        TEXT,
        b"Security headers report",
    );
    doc.y += 34.0;

    let failed = outcomes.iter().filter(|(_, o)| o.is_err()).count();
    let mut intro = format!(
        "{} URL{} scanned",
        outcomes.len(),
        if outcomes.len() == 1 { "" } else { "s" }
    );
    if failed > 0 {
        let _ = write!(intro, ", {failed} could not be scanned");
    }
    intro.push_str(". The full report of every successful scan follows on the next pages.");
    doc.paragraph(&intro, Font::Regular, 10.0, MUTED);
    doc.y += 12.0;

    const SIZE: f32 = 9.5;
    let url_x = MARGIN + 48.0;
    let cols: [f32; 4] = [330.0, 380.0, 438.0, CONTENT_W - 8.0].map(|c| MARGIN + c);
    let url_w = cols[0] - 40.0 - url_x;
    let mut header = vec![
        span(MARGIN + 8.0, Font::Bold, 8.5, MUTED, b"Grade".to_vec()),
        span(url_x, Font::Bold, 8.5, MUTED, b"URL".to_vec()),
    ];
    for (x, h) in cols.iter().zip(["Score", "Failed", "Warnings", "Passed"]) {
        header.push(span_right(
            *x,
            Font::Bold,
            8.5,
            MUTED,
            h.as_bytes().to_vec(),
        ));
    }
    doc.block(
        vec![Row::gap(3.0), Row::text(8.5, header), Row::gap(3.0)],
        Some(STRIPE),
        None,
    );

    for (input, outcome) in outcomes {
        let mut rows = vec![Row::gap(3.0)];
        match outcome {
            Ok(r) => {
                for (i, line) in wrap(&r.url, Font::Regular, SIZE, url_w)
                    .into_iter()
                    .enumerate()
                {
                    let mut spans = vec![span(url_x, Font::Regular, SIZE, TEXT, line)];
                    if i == 0 {
                        let grade_color = match r.grade {
                            Grade::C => Rgb(196, 128, 0),
                            g => grade_colors(g).0,
                        };
                        let s = &r.summary;
                        spans.push(span(
                            MARGIN + 8.0,
                            Font::Bold,
                            11.0,
                            grade_color,
                            r.grade.as_str().as_bytes().to_vec(),
                        ));
                        for (x, v) in
                            cols.iter()
                                .zip([r.score as usize, s.failed, s.warnings, s.passed])
                        {
                            spans.push(span_right(
                                *x,
                                Font::Regular,
                                SIZE,
                                TEXT,
                                v.to_string().into_bytes(),
                            ));
                        }
                    }
                    rows.push(Row::text(SIZE, spans));
                }
            }
            Err(e) => {
                let red = status_color(Status::Fail);
                let text = format!("{input}: {e}");
                for (i, line) in wrap(&text, Font::Regular, SIZE, cols[3] - url_x)
                    .into_iter()
                    .enumerate()
                {
                    let mut spans = vec![span(url_x, Font::Regular, SIZE, red, line)];
                    if i == 0 {
                        spans.push(span(MARGIN + 8.0, Font::Bold, 8.5, red, b"ERROR".to_vec()));
                    }
                    rows.push(Row::text(SIZE, spans));
                }
            }
        }
        rows.push(Row::gap(3.0));
        doc.block(rows, None, None);
        doc.hline(MARGIN, doc.y, CONTENT_W, RULE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Finding;
    use crate::report::RawHeader;

    fn sample() -> Report {
        let findings = vec![
            Finding::fail(Category::Csp, "Content-Security-Policy", "No CSP (policy) found")
                .detail("Line one\nLine two with → arrow and a very long token aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .fix("Add a Content-Security-Policy header.")
                .penalty(25),
            Finding::pass(Category::Headers, "X-Content-Type-Options", "nosniff is set"),
        ];
        let (score, grade) = Report::compute_grade(&findings);
        Report {
            input: "example.com".into(),
            url: "https://example.com/".into(),
            final_url: "https://www.example.com/".into(),
            basic_auth_user: None,
            ip: Some("192.0.2.1".into()),
            status: 200,
            scanned_at: "Wed, 25 Nov 2026 10:00:00 GMT".into(),
            duration_ms: 123,
            redirects: Vec::new(),
            http_probe: None,
            score,
            grade,
            summary: Report::summarize(&findings),
            findings,
            headers: (0..80)
                .map(|i| RawHeader {
                    name: format!("x-header-{i}"),
                    value: "value (with parentheses) and \\ backslash ".repeat(4),
                })
                .collect(),
        }
    }

    /// Every xref offset must point at the start of its object.
    fn check_structure(pdf: &[u8]) -> usize {
        // Same byte offsets as `pdf` (the header contains binary bytes).
        let text: String = pdf
            .iter()
            .map(|&b| if b < 0x80 { char::from(b) } else { '?' })
            .collect();
        assert!(pdf.starts_with(b"%PDF-1.4\n"));
        assert!(text.ends_with("%%EOF\n"));
        let startxref: usize = text
            .rsplit("startxref\n")
            .next()
            .and_then(|s| s.lines().next())
            .and_then(|s| s.parse().ok())
            .expect("startxref");
        assert!(pdf[startxref..].starts_with(b"xref\n"));
        let xref = String::from_utf8_lossy(&pdf[startxref..]);
        let entries: Vec<usize> = xref
            .lines()
            .skip(3)
            .take_while(|l| l.ends_with(" n "))
            .map(|l| l[..10].parse().unwrap())
            .collect();
        for (i, off) in entries.iter().enumerate() {
            let expected = format!("{} 0 obj\n", i + 1);
            assert!(
                pdf[*off..].starts_with(expected.as_bytes()),
                "object {}",
                i + 1
            );
        }
        // Stream lengths match their content.
        for (i, _) in text.match_indices("<< /Length ") {
            let rest = &text[i + 11..];
            let len: usize = rest[..rest.find(' ').unwrap()].parse().unwrap();
            let start = i + 11 + rest.find("stream\n").unwrap() + 7;
            assert!(pdf[start + len..].starts_with(b"endstream"));
        }
        text.matches("/Type /Page ").count()
    }

    #[test]
    fn renders_a_valid_multi_page_pdf() {
        let pdf = render_report(&sample());
        let pages = check_structure(&pdf);
        assert!(pages >= 2, "80 headers do not fit on one page");
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.contains("(Page 1 of "));
        assert!(text.contains("No CSP \\(policy\\) found"));
        assert!(text.contains("Line two with -> arrow"));
    }

    #[test]
    fn overview_for_several_outcomes_and_errors() {
        let outcomes: Vec<ScanOutcome> = vec![
            ("example.com".into(), Ok(sample())),
            ("bad.invalid".into(), Err("dns error".into())),
        ];
        let pdf = render(&outcomes);
        check_structure(&pdf);
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.contains("(Security headers report)"));
        assert!(text.contains("bad.invalid: dns error"));
        check_structure(&render(&[]));
    }

    #[test]
    fn encoding_and_escaping() {
        assert_eq!(encode("é → x…"), b"\xE9 -> x\x85");
        assert_eq!(encode("a\u{1F600}b\u{7}"), b"a?b");
        assert_eq!(pdf_string(b"a(b)\\\xE9"), "(a\\(b\\)\\\\\\351)");
    }

    #[test]
    fn wrapping() {
        let lines = wrap("aaa bbb ccc\n\nddd", Font::Mono, 10.0, 40.0);
        assert_eq!(
            lines,
            vec![
                b"aaa".to_vec(),
                b"bbb".to_vec(),
                b"ccc".to_vec(),
                vec![],
                b"ddd".to_vec()
            ]
        );
        // A word longer than the line is broken.
        let lines = wrap("abcdefghij", Font::Mono, 10.0, 30.0);
        assert_eq!(lines, vec![b"abcde".to_vec(), b"fghij".to_vec()]);
        assert_eq!(wrap("", Font::Regular, 10.0, 100.0), vec![Vec::<u8>::new()]);
    }

    #[test]
    fn truncates_with_ellipsis() {
        let t = truncate(b"abcdefghij", Font::Mono, 10.0, 36.0);
        assert_eq!(t, b"abcde\x85");
        assert_eq!(truncate(b"abc", Font::Mono, 10.0, 36.0), b"abc");
    }

    #[test]
    fn file_names_are_safe() {
        let mut r = sample();
        assert_eq!(file_name(&r), "security-headers-www.example.com.pdf");
        r.final_url = "https://[::1]:8080/".into();
        assert_eq!(file_name(&r), "security-headers-___1_.pdf");
    }
}
