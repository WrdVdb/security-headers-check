//! Security headers checker.
//!
//! Fetches a URL, analyses the HTTP response headers (and a few related
//! things such as cookies, CORS and the HTTP→HTTPS redirect) and produces a
//! [`report::Report`] with findings, a score and a grade from A+ to F.

pub mod analysis;
pub mod grade;
#[cfg(feature = "gui")]
pub mod gui;
pub mod output;
pub mod pdf;
pub mod report;
pub mod scanner;
pub mod web;

pub use grade::Grade;
pub use report::Report;
pub use scanner::{BasicAuth, ScanOptions, Scanner};
