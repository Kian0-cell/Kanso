//! `xo-proto` implements the three-layer orthogonal proxy protocol stack
//! (`Protocol × Security × Transport`), SOCKS5/HTTP inbounds, and Tier 1 outbounds.
//!
//! Phase 2A ships core traits, SOCKS5/HTTP inbounds, Direct/Reject/SOCKS5/Shadowsocks
//! (AEAD 2017 + SIP022 SS-2022)/Trojan outbounds, and explicit `XoError::ProtocolDeferred`
//! guards for Tier 2 protocols (VMess / TUIC v5 / AnyTLS / WireGuard).

pub mod addr;
pub mod error;
pub mod inbound;
pub mod outbound;
pub mod security;
pub mod traits;
pub mod transport;

pub use addr::{XoEndpoint, XoTargetAddr};
pub use error::{is_private_or_loopback_host, map_io_err};
pub use traits::{
    XoBoxFuture, XoDialContext, XoHttpHook, XoNetwork, XoNoopHttpHook, XoOutbound,
    XoProtectSocketFn, XoSecuredStream, XoSecurity, XoStageTiming, XoStream, XoTransport,
    XoUdpRelay,
};
