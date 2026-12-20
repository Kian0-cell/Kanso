//! Isolated QuickJS-NG script sandbox with Surge/Loon & Quantumult X shims.

pub mod host_http;
pub mod limits;
pub mod persist;
pub mod pool;
pub mod runtime;
pub mod shims_qx;
pub mod shims_surge;

pub use host_http::{XO_INTERNAL_BYPASS_HEADER, is_forbidden_ip, validate_subrequest_url};
pub use limits::XoJsLimits;
pub use persist::{XoMemoryScriptStore, XoScriptStore};
pub use pool::XoJsVmPool;
pub use runtime::{XoJsScriptInput, XoJsScriptOutput, XoJsVm};
