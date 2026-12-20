//! FFI boundary safety helpers: panic catching (`panic = "unwind"`), crash marker
//! panic hook, strict null/length/UTF-8 pointer validation, and error mapping.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use xo_core::XoError;
use xo_ipc::{XoCrashMarker, write_crash_marker};

use crate::abi::XoFfiStatus;

static CRASH_MARKER_DIR: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static PANIC_HOOK_INSTALLED: OnceLock<()> = OnceLock::new();

/// Register the active `shared_dir` used by the global panic hook to leave
/// `xo-crash-marker.json` before returning `ErrPanic`.
pub fn set_crash_marker_dir(dir: Option<PathBuf>) {
    let slot = CRASH_MARKER_DIR.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = dir;
    }
    let _ = PANIC_HOOK_INSTALLED.get_or_init(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Some(m) = CRASH_MARKER_DIR.get()
                && let Ok(g) = m.lock()
                && let Some(dir) = g.as_ref()
            {
                let ts_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let marker = XoCrashMarker {
                    ts_unix,
                    reason: "rust_panic".to_owned(),
                    mem_bytes: 0,
                    active_conns: 0,
                };
                let _ = write_crash_marker(dir, &marker);
            }
            prev(info);
        }));
    });
}

/// Run an `extern "C"` body inside `catch_unwind` so panics never escape across FFI (UB).
#[must_use]
pub fn ffi_guard<F>(f: F) -> XoFfiStatus
where
    F: FnOnce() -> XoFfiStatus,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(status) => status,
        Err(_) => XoFfiStatus::ErrPanic,
    }
}

/// Map `XoError` onto stable `XoFfiStatus`.
#[must_use]
pub fn map_xo_error(err: &XoError) -> XoFfiStatus {
    match err {
        XoError::IpcSocketPathTooLong { .. } => XoFfiStatus::ErrSocketPathTooLong,
        XoError::BinMagic | XoError::BinVersion(_) | XoError::BinChecksum | XoError::BinBounds(_) | XoError::BinCorrupt(_) => {
            XoFfiStatus::ErrRuntimeCorrupt
        }
        XoError::Io(_) => XoFfiStatus::ErrIo,
        XoError::ReloadRejected(_) => XoFfiStatus::ErrMemBudgetLow,
        _ => XoFfiStatus::ErrInternal,
    }
}

/// Validate a `(ptr, len)` UTF-8 byte pair without assuming NUL termination.
///
/// # Safety
/// Caller must ensure `ptr` (when `len > 0`) points to `len` readable initialized bytes
/// valid for the duration of this call.
#[allow(unsafe_code)]
pub unsafe fn slice_to_str<'a>(ptr: *const u8, len: usize) -> Result<&'a str, XoFfiStatus> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err(XoFfiStatus::ErrNullPtr);
    }
    if len > isize::MAX as usize {
        return Err(XoFfiStatus::ErrInvalidArg);
    }
    // SAFETY: Non-null, `len <= isize::MAX`, and caller contract guarantees validity for `'a`.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).map_err(|_| XoFfiStatus::ErrInvalidUtf8)
}

/// Validate a `(ptr, len)` raw byte slice without assuming NUL termination.
///
/// # Safety
/// Caller must ensure `ptr` (when `len > 0`) points to `len` readable initialized bytes.
#[allow(unsafe_code)]
pub unsafe fn raw_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], XoFfiStatus> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(XoFfiStatus::ErrNullPtr);
    }
    if len > isize::MAX as usize {
        return Err(XoFfiStatus::ErrInvalidArg);
    }
    // SAFETY: Non-null, `len <= isize::MAX`, and caller contract guarantees validity for `'a`.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}
