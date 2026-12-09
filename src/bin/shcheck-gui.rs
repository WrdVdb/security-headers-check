// Desktop app without a console window on Windows (release builds).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> anyhow::Result<()> {
    // Any arguments are URLs to scan straight away.
    let urls: Vec<String> = std::env::args().skip(1).collect();
    security_headers_check::gui::run(urls)
}
