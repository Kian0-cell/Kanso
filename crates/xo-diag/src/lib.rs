//! `xo-diag` — Redacted diagnostic `.zip` bundle exporter (`zip >= 9.0.5`) and
//! zero-dependency Wireshark-compatible `.pcapng` writer.
//!
//! Strictly excluded from the iOS `KansoTunnel` extension (`xo-ffi`).

pub mod bundle;
pub mod pcapng;
pub mod redact;

pub use bundle::{
    MAX_DIAG_BUNDLE_BYTES, XoDiagBundleInput, export_redacted_zip, verify_and_extract_zip,
};
pub use pcapng::{
    PCAPNG_BYTE_ORDER_MAGIC, PCAPNG_EPB_TYPE, PCAPNG_IDB_TYPE, PCAPNG_SHB_TYPE,
    XoRedactedPacket, encode_pcapng,
};
pub use redact::{mask_ip_str, redact_diagnostic_text};
