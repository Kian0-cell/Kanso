//! AnyTLS padding scheme parser & validator (default `stop=8`, caps max padding
//! per write to prevent malicious `cmdUpdatePaddingScheme` bandwidth/OOM amplification).

use std::collections::BTreeMap;

/// Hard upper bound on a single AnyTLS padding payload to defend against malicious server pushes.
pub const MAX_ANYTLS_PADDING_BYTES: usize = 4096;

/// Default AnyTLS padding scheme matching `anytls-go/docs/protocol.md` (`stop=8`).
pub const DEFAULT_ANYTLS_PADDING_SCHEME: &str =
    "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

/// Parsed padding scheme rule segment (`min..=max` bytes or conditional stop marker).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XoAnyTlsPadRule {
    Range { min: usize, max: usize },
    StopIfShort,
}

/// Validated AnyTLS padding scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoAnyTlsPaddingScheme {
    pub stop: usize,
    pub rules: BTreeMap<usize, Vec<XoAnyTlsPadRule>>,
}

impl Default for XoAnyTlsPaddingScheme {
    fn default() -> Self {
        Self::parse(DEFAULT_ANYTLS_PADDING_SCHEME).unwrap_or(Self {
            stop: 8,
            rules: BTreeMap::new(),
        })
    }
}

impl XoAnyTlsPaddingScheme {
    /// Parse and bound-check a padding scheme string (safe against hostile server updates).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.len() > 4096 {
            return None;
        }
        let mut stop = 8usize;
        let mut rules: BTreeMap<usize, Vec<XoAnyTlsPadRule>> = BTreeMap::new();
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let (k, v) = t.split_once('=')?;
            let key = k.trim();
            let val = v.trim();
            if key == "stop" {
                stop = val.parse::<usize>().ok()?.min(64);
                continue;
            }
            let idx = key.parse::<usize>().ok()?;
            let mut segs = Vec::new();
            for tok in val.split(',') {
                let s = tok.trim();
                if s == "c" {
                    segs.push(XoAnyTlsPadRule::StopIfShort);
                } else if let Some((lo, hi)) = s.split_once('-') {
                    let min = lo.trim().parse::<usize>().ok()?.min(MAX_ANYTLS_PADDING_BYTES);
                    let max = hi
                        .trim()
                        .parse::<usize>()
                        .ok()?
                        .min(MAX_ANYTLS_PADDING_BYTES)
                        .max(min);
                    segs.push(XoAnyTlsPadRule::Range { min, max });
                }
            }
            rules.insert(idx, segs);
        }
        Some(Self { stop, rules })
    }

    /// Generate deterministic bounded initial auth padding (`index = 0`, never split).
    #[must_use]
    pub fn padding0_bytes(&self, seed: u8) -> Vec<u8> {
        let len = match self.rules.get(&0).and_then(|v| v.first()) {
            Some(XoAnyTlsPadRule::Range { min, max }) => {
                let span = max.saturating_sub(*min).saturating_add(1);
                min.saturating_add((seed as usize) % span).min(MAX_ANYTLS_PADDING_BYTES)
            }
            _ => 30,
        };
        vec![0u8; len]
    }
}
