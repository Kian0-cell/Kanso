//! Cross-platform error stubs returned on non-Windows targets (never fakes success).

#[cfg(not(windows))]
use xo_core::XoError;

#[cfg(not(windows))]
pub fn run_windows_only_notice(feature: &str) -> Result<(), XoError> {
    Err(XoError::HelperService(format!(
        "{feature} is only available on Windows"
    )))
}
