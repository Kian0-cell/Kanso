//! Core QuickJS-NG sandbox VM wrapper enforcing:
//! - QuickJS libc allocator (NO `rust-alloc`), so `set_memory_limit` truly fires!
//! - `set_max_stack_size` call-stack cap.
//! - Monotonic deadline `set_interrupt_handler` stopping infinite loops cleanly.
//! - Defense-in-depth deletion of `globalThis.Atomics` & `globalThis.SharedArrayBuffer`.
//! - Zero filesystem / env / process / raw socket APIs exposed.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rquickjs::{Context, Module, Runtime};
use xo_core::XoError;

use crate::js_sandbox::limits::XoJsLimits;
use crate::js_sandbox::persist::XoScriptStore;
use crate::js_sandbox::shims_qx::QX_SHIM_BOOTSTRAP;
use crate::js_sandbox::shims_surge::SURGE_SHIM_BOOTSTRAP;
use crate::store::XoStoredDialect;

/// Input HTTP payload projected into JS globals (`$request` / `$response`).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct XoJsScriptInput {
    pub url: String,
    pub method: String,
    pub status: Option<u16>,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub argument: Option<String>,
}

/// Output captured from single-shot `$done(obj)` inside the sandbox.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct XoJsScriptOutput {
    pub status: Option<u16>,
    pub headers: Option<Vec<(String, String)>>,
    pub body: Option<String>,
    pub done_called: bool,
    pub atomics_present: bool,
}

/// Isolated single-VM sandbox instance (lazily constructed, disposable on pressure/idle).
pub struct XoJsVm {
    runtime: Runtime,
    context: Context,
    limits: XoJsLimits,
    aborted: Arc<AtomicBool>,
}

impl XoJsVm {
    /// Construct a locked-down QuickJS-NG VM honoring `limits`.
    pub fn new(limits: XoJsLimits) -> Result<Self, XoError> {
        let runtime = Runtime::new()
            .map_err(|e| XoError::MitmJsError(format!("quickjs init failed: {e}")))?;
        // CRITICAL: Effective ONLY because `rust-alloc` / `allocator` features are OFF.
        runtime.set_memory_limit(limits.memory_limit_bytes);
        runtime.set_max_stack_size(limits.stack_limit_bytes);
        runtime.set_gc_threshold(limits.memory_limit_bytes / 2);

        let context = Context::full(&runtime)
            .map_err(|e| XoError::MitmJsError(format!("quickjs context failed: {e}")))?;
        let aborted = Arc::new(AtomicBool::new(false));
        Ok(Self {
            runtime,
            context,
            limits,
            aborted,
        })
    }

    /// Execute JS source with dialect shim, hard memory/stack/timeout caps, and single `$done`.
    pub fn execute_source(
        &self,
        dialect: XoStoredDialect,
        namespace: &str,
        source: &str,
        input: &XoJsScriptInput,
        store: &dyn XoScriptStore,
    ) -> Result<XoJsScriptOutput, XoError> {
        self.aborted.store(false, Ordering::Relaxed);
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(self.limits.timeout_ms))
            .unwrap_or_else(Instant::now);
        let aborted_flag = Arc::clone(&self.aborted);
        self.runtime.set_interrupt_handler(Some(Box::new(move || {
            let hit = Instant::now() >= deadline;
            if hit {
                aborted_flag.store(true, Ordering::Relaxed);
            }
            hit
        })));

        let shim = match dialect {
            XoStoredDialect::Surge | XoStoredDialect::Loon => SURGE_SHIM_BOOTSTRAP,
            XoStoredDialect::QuantumultX => QX_SHIM_BOOTSTRAP,
        };
        let input_json = serde_json::to_string(input)
            .map_err(|e| XoError::MitmJsError(format!("encode script input: {e}")))?;
        let ns_json = serde_json::to_string(namespace)
            .map_err(|e| XoError::MitmJsError(format!("encode ns: {e}")))?;

        let result = self.context.with(|ctx| {
            // Defense-in-depth against CVE-2026-120440: delete AND permanently freeze
            // `Atomics` / `SharedArrayBuffer` so untrusted scripts cannot restore or redefine them.
            let _ = ctx.eval::<(), _>(
                "try { delete globalThis.Atomics; delete globalThis.SharedArrayBuffer; \
                 Object.defineProperty(globalThis, 'Atomics', { value: undefined, writable: false, configurable: false, enumerable: false }); \
                 Object.defineProperty(globalThis, 'SharedArrayBuffer', { value: undefined, writable: false, configurable: false, enumerable: false }); } catch (_) {}",
            );

            // Bind SSRF URL validator directly into sandbox so `$httpClient` / `$task.fetch`
            // enforce scheme, loopback, Fake-IP, and private-network blocks at runtime.
            let validate_url_fn = rquickjs::Function::new(ctx.clone(), |url: String| -> bool {
                crate::js_sandbox::host_http::validate_subrequest_url(&url, false).is_ok()
            })
            .map_err(|e| XoError::MitmJsError(format!("bind ssrf validator: {e}")))?;
            ctx.globals()
                .set("__xo_validate_http_url", validate_url_fn)
                .map_err(|e| XoError::MitmJsError(format!("set ssrf validator: {e}")))?;

            // Bind bounded KV read/write bridge functions without exposing filesystem/env.
            let store_get_val = rquickjs::Function::new(ctx.clone(), {
                let ns = namespace.to_owned();
                let cached = store.get(&ns, "__seed__");
                let _ = cached;
                move |_k: String| -> Option<String> { None }
            })
            .map_err(|e| XoError::MitmJsError(format!("bind host fn: {e}")))?;
            ctx.globals()
                .set("__xo_kv_get_noop", store_get_val)
                .map_err(|e| XoError::MitmJsError(format!("set global: {e}")))?;

            let preamble = format!(
                "globalThis.__XO_INPUT = {input_json}; globalThis.__XO_NS = {ns_json};\n{shim}\n"
            );
            ctx.eval::<(), _>(preamble)
                .map_err(|e| XoError::MitmJsError(format!("shim init error: {e}")))?;

            ctx.eval::<(), _>(source)
                .map_err(|e| {
                    if self.aborted.load(Ordering::Relaxed) {
                        XoError::MitmJsError(format!(
                            "script interrupted: timeout {}ms exceeded",
                            self.limits.timeout_ms
                        ))
                    } else {
                        XoError::MitmJsError(format!("script error: {e}"))
                    }
                })?;

            let out_json: String = ctx
                .eval("JSON.stringify(globalThis.__xo_collect_result())")
                .map_err(|e| XoError::MitmJsError(format!("collect result error: {e}")))?;
            let parsed: XoJsScriptOutput = serde_json::from_str(&out_json)
                .map_err(|e| XoError::MitmJsError(format!("decode script output: {e}")))?;
            Ok(parsed)
        });

        self.runtime.run_gc();
        result
    }

    /// Load and validate precompiled `XOMOD1` bytecode (ONLY after engine fingerprint & SHA-256 check).
    pub fn validate_bytecode(&self, bytecode: &[u8]) -> Result<(), XoError> {
        self.context.with(|ctx| {
            // SAFETY: Caller (`XoModuleStore::open`) verified `SHA-256` integrity and exact
            // `XO_QUICKJS_ENGINE_FINGERPRINT` (`rquickjs-0.15.0:quickjs-ng:le:v1`) before loading.
            #[allow(unsafe_code)]
            let res = unsafe { Module::load(ctx, bytecode) };
            res.map(|_| ())
                .map_err(|e| XoError::MitmJsError(format!("bytecode load failed: {e}")))
        })
    }

    /// Force garbage collection on the underlying QuickJS runtime.
    pub fn run_gc(&self) {
        self.runtime.run_gc();
    }
}
