//! Compact runtime index buckets loaded from validated `XORULE` section payloads.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use daachorse::DoubleArrayAhoCorasick;
use fst::Map;
use ipnet::{Ipv4Net, Ipv6Net};
use prefix_trie::PrefixMap;
use regex_lite::Regex;
use xo_core::XoError;

use crate::format::{read_u16_le, read_u32_le};

/// Zero-copy exact & suffix domain lookup backed by a label-reversed `fst::Map`.
///
/// Key format produced by `xo-sub`:
/// - Exact `google.com`  → `com.google.\x01`
/// - Suffix `google.com` → `com.google.\x02`
///
/// Looking up `notgoogle.com` (`com.notgoogle.`) never shares a suffix key with
/// `com.google.\x02`, guaranteeing exact label-boundary correctness.
pub struct FstDomainBucket {
    map: Map<Vec<u8>>,
}

impl FstDomainBucket {
    /// Construct from a validated `FstBlobPool` slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, XoError> {
        let map = Map::new(bytes.to_vec())
            .map_err(|e| XoError::BinCorrupt(format!("invalid fst blob: {e}")))?;
        Ok(Self { map })
    }

    /// Look up `domain` (ASCII lowercased, no trailing dot), returning the smallest matching `rule_id`.
    #[must_use]
    pub fn lookup(&self, domain: &str) -> Option<u32> {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }
        let labels: Vec<&str> = norm.rsplit('.').collect();
        let mut best: Option<u32> = None;

        // Build progressively longer reversed-label prefixes: `com`, `com.google`, `com.google.www`
        let mut key = Vec::with_capacity(norm.len() + 2);
        for (idx, label) in labels.iter().enumerate() {
            if idx > 0 {
                key.push(b'.');
            }
            key.extend_from_slice(label.as_bytes());

            // Check suffix match at every label boundary.
            key.push(b'.');
            key.push(0x02);
            if let Some(rid) = self.map.get(&key).and_then(|v| u32::try_from(v).ok()) {
                best = Some(match best {
                    Some(cur) => cur.min(rid),
                    None => rid,
                });
            }
            key.pop();

            // Check exact match only at the final full label.
            if idx + 1 == labels.len() {
                key.push(0x01);
                if let Some(rid) = self.map.get(&key).and_then(|v| u32::try_from(v).ok()) {
                    best = Some(match best {
                        Some(cur) => cur.min(rid),
                        None => rid,
                    });
                }
                key.pop();
            }
            key.pop();
        }
        best
    }
}

/// Safe `daachorse` multi-pattern keyword matcher.
pub struct DaachorseKeywordBucket {
    pma: DoubleArrayAhoCorasick<u32>,
}

impl DaachorseKeywordBucket {
    /// Safely deserialize a validated `DaachorseBlobPool` slice (zero `unsafe`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, XoError> {
        let (pma, _) = DoubleArrayAhoCorasick::<u32>::deserialize(bytes)
            .map_err(|e| XoError::BinCorrupt(format!("invalid daachorse blob: {e}")))?;
        Ok(Self { pma })
    }

    /// Return the smallest `rule_id` among all keyword matches overlapping `domain`.
    #[must_use]
    pub fn lookup(&self, domain: &str) -> Option<u32> {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut best: Option<u32> = None;
        for mat in self.pma.find_overlapping_iter(&norm) {
            let rid = mat.value();
            best = Some(match best {
                Some(cur) => cur.min(rid),
                None => rid,
            });
        }
        best
    }
}

/// Compact `prefix-trie` IPv4/IPv6 CIDR lookup bucket (already corrected with downward min `rule_id`).
pub enum PrefixTrieCidrBucket {
    /// IPv4 trie.
    V4(PrefixMap<Ipv4Net, u32>),
    /// IPv6 trie.
    V6(PrefixMap<Ipv6Net, u32>),
}

impl PrefixTrieCidrBucket {
    /// Decode `count` 12-byte IPv4 CIDR records starting at `offset` in `CidrTablePool`.
    pub fn from_v4_records(pool: &[u8], offset: usize, count: usize) -> Result<Self, XoError> {
        let mut map = PrefixMap::new();
        for i in 0..count {
            let rec_off = i
                .checked_mul(12)
                .and_then(|d| offset.checked_add(d))
                .ok_or_else(|| XoError::BinBounds("cidr v4 record offset overflow".into()))?;
            let octets = pool
                .get(rec_off..rec_off.checked_add(4).ok_or_else(|| XoError::BinBounds("v4 overflow".into()))?)
                .ok_or_else(|| XoError::BinBounds("truncated cidr v4 addr".into()))?;
            let plen = *pool
                .get(rec_off + 4)
                .ok_or_else(|| XoError::BinBounds("truncated cidr v4 plen".into()))?;
            let rid = read_u32_le(pool, rec_off + 8)
                .ok_or_else(|| XoError::BinBounds("truncated cidr v4 rule_id".into()))?;
            let addr = Ipv4Addr::new(
                octets.first().copied().unwrap_or(0),
                octets.get(1).copied().unwrap_or(0),
                octets.get(2).copied().unwrap_or(0),
                octets.get(3).copied().unwrap_or(0),
            );
            let net = Ipv4Net::new(addr, plen)
                .map_err(|_| XoError::BinCorrupt(format!("invalid v4 prefix len {plen}")))?;
            map.insert(net, rid);
        }
        Ok(Self::V4(map))
    }

    /// Decode `count` 24-byte IPv6 CIDR records starting at `offset` in `CidrTablePool`.
    pub fn from_v6_records(pool: &[u8], offset: usize, count: usize) -> Result<Self, XoError> {
        let mut map = PrefixMap::new();
        for i in 0..count {
            let rec_off = i
                .checked_mul(24)
                .and_then(|d| offset.checked_add(d))
                .ok_or_else(|| XoError::BinBounds("cidr v6 record offset overflow".into()))?;
            let end_addr = rec_off
                .checked_add(16)
                .ok_or_else(|| XoError::BinBounds("v6 overflow".into()))?;
            let raw = pool
                .get(rec_off..end_addr)
                .ok_or_else(|| XoError::BinBounds("truncated cidr v6 addr".into()))?;
            let mut arr = [0u8; 16];
            arr.copy_from_slice(raw);
            let plen = *pool
                .get(rec_off + 16)
                .ok_or_else(|| XoError::BinBounds("truncated cidr v6 plen".into()))?;
            let rid = read_u32_le(pool, rec_off + 20)
                .ok_or_else(|| XoError::BinBounds("truncated cidr v6 rule_id".into()))?;
            let net = Ipv6Net::new(Ipv6Addr::from(arr), plen)
                .map_err(|_| XoError::BinCorrupt(format!("invalid v6 prefix len {plen}")))?;
            map.insert(net, rid);
        }
        Ok(Self::V6(map))
    }

    /// Match an IP address returning the winning `rule_id` (already downward-propagated min).
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> Option<u32> {
        match (self, ip) {
            (Self::V4(map), IpAddr::V4(v4)) => map.get_lpm(&Ipv4Net::from(v4)).map(|(_, &r)| r),
            (Self::V6(map), IpAddr::V6(v6)) => map.get_lpm(&Ipv6Net::from(v6)).map(|(_, &r)| r),
            _ => None,
        }
    }
}

/// Anchored regex bucket backed by `regex-lite`.
pub struct RegexBucket {
    regex: Regex,
}

impl RegexBucket {
    /// Compile a validated UTF-8 pattern slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, XoError> {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| XoError::BinCorrupt("regex pattern not UTF-8".into()))?;
        let regex = Regex::new(s)
            .map_err(|e| XoError::BinCorrupt(format!("invalid compiled regex: {e}")))?;
        Ok(Self { regex })
    }

    /// Returns `true` if `domain` matches.
    #[must_use]
    pub fn is_match(&self, domain: &str) -> bool {
        self.regex.is_match(domain)
    }
}

/// Optional memory-mapped MaxMind GeoIP & ASN lookup databases.
pub struct GeoBucket {
    geoip: Option<maxminddb::Reader<maxminddb::Mmap>>,
    asn: Option<maxminddb::Reader<maxminddb::Mmap>>,
}

impl GeoBucket {
    /// Empty bucket (no GeoIP/ASN DB loaded).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            geoip: None,
            asn: None,
        }
    }

    /// Attach a GeoIP `.mmdb` / `.metadb` file via `mmap`.
    pub fn load_geoip(&mut self, path: &Path) -> Result<(), XoError> {
        // SAFETY: GeoIP `.mmdb` files are immutable versioned artifacts replaced atomically
        // via new files rather than modified in place; retired files stay alive on Windows
        // until all `Arc<XoCompiledRules>` handles drop.
        #[allow(unsafe_code)]
        let reader = unsafe { maxminddb::Reader::open_mmap(path) }
            .map_err(|e| XoError::Io(format!("open geoip mmdb failed: {e}")))?;
        self.geoip = Some(reader);
        Ok(())
    }

    /// Attach an ASN `.mmdb` file via `mmap`.
    pub fn load_asn(&mut self, path: &Path) -> Result<(), XoError> {
        // SAFETY: ASN `.mmdb` files are immutable versioned artifacts replaced atomically
        // via new files rather than modified in place; retired files stay alive on Windows
        // until all `Arc<XoCompiledRules>` handles drop.
        #[allow(unsafe_code)]
        let reader = unsafe { maxminddb::Reader::open_mmap(path) }
            .map_err(|e| XoError::Io(format!("open asn mmdb failed: {e}")))?;
        self.asn = Some(reader);
        Ok(())
    }

    /// Returns `true` if GeoIP database is loaded.
    #[must_use]
    pub const fn has_geoip(&self) -> bool {
        self.geoip.is_some()
    }

    /// Returns `true` if ASN database is loaded.
    #[must_use]
    pub const fn has_asn(&self) -> bool {
        self.asn.is_some()
    }

    /// Look up ISO country code for `ip` (`None` if DB not loaded or IP absent).
    #[must_use]
    pub fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        let reader = self.geoip.as_ref()?;
        let res = reader.lookup(ip).ok()?;
        let country: maxminddb::geoip2::Country<'_> = res.decode().ok()??;
        country.country.iso_code.map(|c| c.to_ascii_uppercase())
    }

    /// Look up ASN number for `ip` (`None` if DB not loaded or IP absent).
    #[must_use]
    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        let reader = self.asn.as_ref()?;
        let res = reader.lookup(ip).ok()?;
        let asn: maxminddb::geoip2::Asn<'_> = res.decode().ok()??;
        asn.autonomous_system_number
    }
}

/// Decoded fixed-size (20-byte) node inside `FlatAstPool`.
#[derive(Debug, Clone, Copy)]
pub struct FlatAstNode {
    /// Opcode constant (`XO_AST_*`).
    pub opcode: u8,
    /// Per-opcode flags.
    pub flags: u8,
    /// Operand A.
    pub a: u32,
    /// Operand B.
    pub b: u32,
}

/// Read-only view of `FlatAstPool`.
pub struct FlatAst {
    nodes: Vec<FlatAstNode>,
}

impl FlatAst {
    /// Construct an empty `FlatAst` pool.
    #[must_use]
    pub const fn empty() -> Self {
        Self { nodes: Vec::new() }
    }

    /// Decode `FlatAstPool` bytes safely (20 bytes per node).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, XoError> {
        if !bytes.len().is_multiple_of(20) {
            return Err(XoError::BinCorrupt("FlatAstPool length not multiple of 20".into()));
        }
        let count = bytes.len() / 20;
        let mut nodes = Vec::with_capacity(count);
        for i in 0..count {
            let off = i * 20;
            let opcode = *bytes
                .get(off)
                .ok_or_else(|| XoError::BinBounds("ast opcode missing".into()))?;
            let flags = *bytes
                .get(off + 1)
                .ok_or_else(|| XoError::BinBounds("ast flags missing".into()))?;
            let a = read_u32_le(bytes, off + 4)
                .ok_or_else(|| XoError::BinBounds("ast operand a missing".into()))?;
            let b = read_u32_le(bytes, off + 8)
                .ok_or_else(|| XoError::BinBounds("ast operand b missing".into()))?;
            nodes.push(FlatAstNode {
                opcode,
                flags,
                a,
                b,
            });
        }
        Ok(Self { nodes })
    }

    /// Get node by `u32` index.
    #[must_use]
    pub fn get(&self, idx: u32) -> Option<FlatAstNode> {
        self.nodes.get(idx as usize).copied()
    }
}

/// Check if `port` falls within any `(start, end)` pair encoded in `pattern_pool`.
#[must_use]
pub fn match_port_ranges(pattern_pool: &[u8], off: u32, count: u32, port: u16) -> bool {
    let base = off as usize;
    for i in 0..(count as usize) {
        let Some(p_off) = i.checked_mul(4).and_then(|d| base.checked_add(d)) else {
            return false;
        };
        let (Some(start), Some(end)) = (
            read_u16_le(pattern_pool, p_off),
            read_u16_le(pattern_pool, p_off + 2),
        ) else {
            return false;
        };
        if port >= start && port <= end {
            return true;
        }
    }
    false
}
