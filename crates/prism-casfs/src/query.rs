//! Tag queries: a conjunction of terms separated by spaces.
//!
//! - `model` — the node has the tag `model`
//! - `program:*` — the node has some tag starting `program:`
//! - `-tmp`, `-program:*` — the node has no such tag

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::{Error, Result};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    pub all: Vec<String>,
    pub prefixes: Vec<String>,
    pub none: Vec<String>,
    pub none_prefixes: Vec<String>,
}

impl Query {
    pub fn parse(q: &str) -> Result<Query> {
        let mut out = Query::default();
        for term in q.split_whitespace() {
            let (neg, t) = match term.strip_prefix('-') {
                Some(t) => (true, t),
                None => (false, term),
            };
            if t.is_empty() {
                return Err(Error::Invalid("query term"));
            }
            match (neg, t.strip_suffix('*')) {
                (false, Some(p)) => out.prefixes.push(p.to_string()),
                (true, Some(p)) => out.none_prefixes.push(p.to_string()),
                (false, None) => out.all.push(t.to_string()),
                (true, None) => out.none.push(t.to_string()),
            }
        }
        Ok(out)
    }

    /// Whether a node with exactly these tags matches.
    pub fn matches(&self, tags: &[&str]) -> bool {
        self.all.iter().all(|t| tags.contains(&t.as_str()))
            && self.prefixes.iter().all(|p| tags.iter().any(|t| t.starts_with(p.as_str())))
            && !self.none.iter().any(|t| tags.contains(&t.as_str()))
            && !self.none_prefixes.iter().any(|p| tags.iter().any(|t| t.starts_with(p.as_str())))
    }
}

/// Whether a string may be a tag: 1 to 128 bytes, printable, no spaces, and not starting
/// with `-` or ending with `*` (those are query syntax).
pub fn valid_tag(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 128
        && !t.starts_with('-')
        && !t.ends_with('*')
        && t.bytes().all(|b| b > b' ' && b != 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_match() {
        let q = Query::parse("program:* installed -tmp").unwrap();
        assert!(q.matches(&["program:gpu", "installed"]));
        assert!(!q.matches(&["program:gpu", "installed", "tmp"]));
        assert!(!q.matches(&["installed"]));
        assert!(Query::parse("- x").is_err());
        assert!(valid_tag("version:0.1.0-abc"));
        assert!(!valid_tag("a b") && !valid_tag("-x") && !valid_tag("x*") && !valid_tag(""));
    }
}
