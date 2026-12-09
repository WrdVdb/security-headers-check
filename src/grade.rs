//! Turning findings into a score (0-100) and a grade (A+ … F).

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::analysis::{Category, Finding, Status};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Grade {
    F,
    E,
    D,
    C,
    B,
    A,
    #[serde(rename = "A+")]
    APlus,
}

impl Grade {
    /// A+ additionally requires that nothing failed outright.
    pub fn from_score(score: u32, has_failures: bool) -> Grade {
        match score {
            95.. if !has_failures => Grade::APlus,
            85.. => Grade::A,
            70.. => Grade::B,
            55.. => Grade::C,
            40.. => Grade::D,
            25.. => Grade::E,
            _ => Grade::F,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Grade::APlus => "A+",
            Grade::A => "A",
            Grade::B => "B",
            Grade::C => "C",
            Grade::D => "D",
            Grade::E => "E",
            Grade::F => "F",
        }
    }
}

impl fmt::Display for Grade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for Grade {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.trim().to_ascii_uppercase().as_str() {
            "A+" | "APLUS" => Grade::APlus,
            "A" => Grade::A,
            "B" => Grade::B,
            "C" => Grade::C,
            "D" => Grade::D,
            "E" => Grade::E,
            "F" => Grade::F,
            other => {
                return Err(format!(
                    "invalid grade '{other}' (expected A+, A, B, C, D, E or F)"
                ));
            }
        })
    }
}

/// Maximum penalty a category can contribute, so that e.g. twenty sloppy
/// tracking cookies can't drown out the real headers.
pub fn category_cap(c: Category) -> u32 {
    match c {
        Category::Cookies => 15,
        Category::Disclosure => 6,
        Category::Deprecated => 3,
        _ => u32::MAX,
    }
}

pub fn score(findings: &[Finding]) -> u32 {
    let mut per_category: HashMap<Category, u32> = HashMap::new();
    for f in findings {
        *per_category.entry(f.category).or_default() += f.penalty;
    }
    let total: u32 = per_category
        .into_iter()
        .map(|(c, p)| p.min(category_cap(c)))
        .sum();
    100u32.saturating_sub(total)
}

pub fn grade(findings: &[Finding]) -> (u32, Grade) {
    let s = score(findings);
    let has_failures = findings.iter().any(|f| f.status == Status::Fail);
    (s, Grade::from_score(s, has_failures))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_and_parsing() {
        assert!(Grade::APlus > Grade::A && Grade::A > Grade::F);
        assert_eq!("a+".parse::<Grade>().unwrap(), Grade::APlus);
        assert!("Z".parse::<Grade>().is_err());
        assert_eq!(serde_json::to_string(&Grade::APlus).unwrap(), "\"A+\"");
    }

    #[test]
    fn caps() {
        let cookies: Vec<Finding> = (0..10)
            .map(|_| Finding::warn(Category::Cookies, "Set-Cookie", "x").penalty(5))
            .collect();
        assert_eq!(score(&cookies), 85);
    }

    #[test]
    fn a_plus_needs_no_failures() {
        assert_eq!(Grade::from_score(98, false), Grade::APlus);
        assert_eq!(Grade::from_score(98, true), Grade::A);
        assert_eq!(Grade::from_score(10, false), Grade::F);
    }
}
