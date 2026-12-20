//! `xo-dns` provides a lean pure-Rust RFC 1035 DNS resolver supporting UDP/53,
//! DoT, and DoH (strictly bound to `rustls` + `aws-lc-rs`, zero `ring`), pure-IP
//! Bootstrap enforcement, bounded LRU + `serveStale` + `singleflight` caching,
//! and an O(1) bidirectional Fake-IP pool.

pub mod cache;
pub mod config;
pub mod fake_ip;
pub mod resolver;
pub mod transport;
pub mod wire;

pub use cache::{XoCacheLookup, XoDnsCache, XoDnsCacheEntry};
pub use config::{XoBootstrapIp, XoDnsConfig, XoUpstreamSpec};
pub use fake_ip::XoFakeIpPool;
pub use resolver::{XoDnsAnswer, XoDnsResolver, XoLiveDnsOracle};
pub use transport::XoDnsTransport;
pub use wire::{XoDnsMessage, XoDnsRecord, XoQueryType};
