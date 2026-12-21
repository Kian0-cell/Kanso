//! Offline `rquickjs 0.15.0` JS → bytecode compiler (with syntax validation).
//!
//! Uses QuickJS's default allocator (NO `rust-alloc` / `allocator` feature).
//! Compiled blobs are stamped with `XO_QUICKJS_ENGINE_FINGERPRINT`.

use rquickjs::module::WriteOptions;
use rquickjs::{Context, Module, Runtime};
use xo_core::XoError;

use crate::format::XO_QUICKJS_ENGINE_FINGERPRINT;

/// Compile a JavaScript module source string into QuickJS-NG bytecode offline.
pub fn compile_js_to_bytecode(name: &str, source: &str) -> Result<Vec<u8>, XoError> {
    let rt = Runtime::new()
        .map_err(|e| XoError::ModuleParse(format!("failed to create quickjs runtime: {e}")))?;
    rt.set_memory_limit(8 * 1024 * 1024);
    rt.set_max_stack_size(256 * 1024);

    let ctx = Context::full(&rt)
        .map_err(|e| XoError::ModuleParse(format!("failed to create quickjs context: {e}")))?;

    ctx.with(|ctx| {
        // Defense-in-depth against CVE-2026-120440 during offline compilation.
        let _ = ctx.eval::<(), _>(
            "try { delete globalThis.Atomics; delete globalThis.SharedArrayBuffer; \
             Object.defineProperty(globalThis, 'Atomics', { value: undefined, writable: false, configurable: false, enumerable: false }); \
             Object.defineProperty(globalThis, 'SharedArrayBuffer', { value: undefined, writable: false, configurable: false, enumerable: false }); } catch (_) {}",
        );
        let module = Module::declare(ctx, name, source).map_err(|e| {
            XoError::ModuleParse(format!("js syntax error in '{name}': {e}"))
        })?;
        module
            .write(WriteOptions::default())
            .map_err(|e| XoError::ModuleParse(format!("bytecode emit failed for '{name}': {e}")))
    })
}

/// Returns the ABI fingerprint stamped into every `XOMOD1` artifact.
#[must_use]
pub const fn engine_fingerprint() -> &'static str {
    XO_QUICKJS_ENGINE_FINGERPRINT
}
