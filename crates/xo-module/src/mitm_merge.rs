//! Deterministic merging of `[MITM] hostname` lists across multiple modules
//! supporting `%APPEND%`, `%INSERT%`, replacement, and `-exclude` entries.

use std::collections::BTreeSet;

use crate::ir::{XoMitmHostnameMode, XoMitmSectionIR, XoModuleIR};

/// Merged host matcher sets compiled into `XOMOD1`.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct XoMergedMitmHosts {
    /// Positive include patterns (lowercased, deduplicated).
    pub includes: Vec<String>,
    /// Negative exclude patterns (without leading `-`, lowercased, deduplicated).
    pub excludes: Vec<String>,
}

/// Parse a raw `[MITM] hostname = ...` value into mode, includes, and excludes.
#[must_use]
pub fn parse_mitm_hostname_value(raw: &str) -> XoMitmSectionIR {
    let mut trimmed = raw.trim();
    let mode = if let Some(rest) = trimmed.strip_prefix("%APPEND%") {
        trimmed = rest.trim();
        XoMitmHostnameMode::Append
    } else if let Some(rest) = trimmed.strip_prefix("%INSERT%") {
        trimmed = rest.trim();
        XoMitmHostnameMode::Insert
    } else {
        XoMitmHostnameMode::Replace
    };

    let mut hostnames = Vec::new();
    let mut excludes = Vec::new();
    for token in trimmed.split(',') {
        let item = token.trim().to_ascii_lowercase();
        if item.is_empty() {
            continue;
        }
        if let Some(ex) = item.strip_prefix('-') {
            let clean = ex.trim();
            if !clean.is_empty() {
                excludes.push(clean.to_owned());
            }
        } else {
            hostnames.push(item);
        }
    }

    XoMitmSectionIR {
        mode,
        hostnames,
        excludes,
    }
}

/// Merge MITM host lists from ordered modules into a deduplicated matcher set.
#[must_use]
pub fn merge_mitm_hosts(modules: &[XoModuleIR]) -> XoMergedMitmHosts {
    let mut includes: Vec<String> = Vec::new();
    let mut excludes: BTreeSet<String> = BTreeSet::new();

    for module in modules {
        match module.mitm.mode {
            XoMitmHostnameMode::Replace => {
                includes.clear();
                includes.extend(module.mitm.hostnames.iter().cloned());
            }
            XoMitmHostnameMode::Append => {
                includes.extend(module.mitm.hostnames.iter().cloned());
            }
            XoMitmHostnameMode::Insert => {
                let mut combined = module.mitm.hostnames.clone();
                combined.append(&mut includes);
                includes = combined;
            }
        }
        for ex in &module.mitm.excludes {
            excludes.insert(ex.to_ascii_lowercase());
        }
    }

    let mut seen = BTreeSet::new();
    let mut dedup_includes = Vec::with_capacity(includes.len());
    for h in includes {
        let norm = h.trim().to_ascii_lowercase();
        if !norm.is_empty() && seen.insert(norm.clone()) {
            dedup_includes.push(norm);
        }
    }

    XoMergedMitmHosts {
        includes: dedup_includes,
        excludes: excludes.into_iter().collect(),
    }
}
