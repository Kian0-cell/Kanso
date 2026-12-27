//! `xo-tls` provides the global `aws-lc-rs` crypto provider, data-driven TLS
//! fingerprint profiles, cross-packet ClientHello reassembly, `JA4`/`JA4_r`
//! offline self-checking (`ja4 0.3.3`), and standard TLS connection helpers.

pub mod client_hello;
pub mod connector;
pub mod ja4_check;
pub mod profile;
pub mod provider;
pub mod reality;
pub mod reality_client;

pub use client_hello::{
    MAX_TLS_RECORD_BYTES, XoParsedClientHello, XoTlsRecordReassembler, parse_client_hello,
};
pub use connector::{
    XoClientHelloFragmentStream, XoStandardTlsStream, XoTlsConnectOptions, build_client_config,
    connect_tls, connect_tls_fragmented, shared_root_store,
};
pub use ja4_check::{XoJa4FieldDiff, XoJa4Report, inspect_client_hello, loopback_self_check};
pub use profile::{XoTlsProfile, is_grease};
pub use provider::{GROUP_X25519_MLKEM768, default_pq_enabled, ensure_crypto_provider};
pub use reality::{
    REALITY_CLIENT_VERSION, XoRealityClientHello, XoRealityConfig, build_reality_client_hello,
    decode_short_id, derive_auth_key, encode_session_id_plaintext, open_session_id,
    seal_session_id, sign_reality_cert_hmac, verify_reality_cert_hmac,
};
pub use reality_client::{XoRealityStream, XoRealityTlsResult, connect_reality};
