//! URL rewrite evaluator (`302` / `307` / `header` / `reject-*` including standard 1x1 GIF).

use regex_lite::Regex;

use crate::store::{XoStoredUrlAction, XoStoredUrlRule};

/// Standard 43-byte 1x1 transparent GIF payload returned by `reject-img`.
pub const TRANSPARENT_1X1_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

/// Concrete synthetic HTTP response produced by a URL rewrite match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XoUrlRewriteOutcome {
    Redirect {
        status: u16,
        location: String,
    },
    RewriteTarget {
        new_url: String,
    },
    Drop,
    RejectStatus {
        status: u16,
    },
    SyntheticResponse {
        status: u16,
        content_type: &'static str,
        body: Vec<u8>,
    },
}

/// Evaluate URL rewrite rules in order; returns the first matching outcome.
#[must_use]
pub fn apply_url_rewrites(url: &str, rules: &[XoStoredUrlRule]) -> Option<XoUrlRewriteOutcome> {
    for rule in rules {
        let Ok(re) = Regex::new(&rule.pattern) else {
            continue;
        };
        if !re.is_match(url) {
            continue;
        }
        let outcome = match &rule.action {
            XoStoredUrlAction::Redirect302 { target } => XoUrlRewriteOutcome::Redirect {
                status: 302,
                location: re.replace(url, target.as_str()).into_owned(),
            },
            XoStoredUrlAction::Redirect307 { target } => XoUrlRewriteOutcome::Redirect {
                status: 307,
                location: re.replace(url, target.as_str()).into_owned(),
            },
            XoStoredUrlAction::Header { target } => XoUrlRewriteOutcome::RewriteTarget {
                new_url: re.replace(url, target.as_str()).into_owned(),
            },
            XoStoredUrlAction::Reject => XoUrlRewriteOutcome::RejectStatus { status: 403 },
            XoStoredUrlAction::RejectDrop => XoUrlRewriteOutcome::Drop,
            XoStoredUrlAction::Reject200 => XoUrlRewriteOutcome::SyntheticResponse {
                status: 200,
                content_type: "text/plain",
                body: Vec::new(),
            },
            XoStoredUrlAction::RejectImg => XoUrlRewriteOutcome::SyntheticResponse {
                status: 200,
                content_type: "image/gif",
                body: TRANSPARENT_1X1_GIF.to_vec(),
            },
            XoStoredUrlAction::RejectDict => XoUrlRewriteOutcome::SyntheticResponse {
                status: 200,
                content_type: "application/json",
                body: b"{}".to_vec(),
            },
            XoStoredUrlAction::RejectArray => XoUrlRewriteOutcome::SyntheticResponse {
                status: 200,
                content_type: "application/json",
                body: b"[]".to_vec(),
            },
        };
        return Some(outcome);
    }
    None
}
