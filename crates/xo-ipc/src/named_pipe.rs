//! Windows Named Pipe transport helpers enforcing safe SDDL DACLs,
//! `.pipe_mode(Byte)` before `.reject_remote_clients(true)` (`GHSA-7rrj-xr53-82p7`),
//! `first_pipe_instance` anti-squatting, and bounded `ERROR_PIPE_BUSY` retries.

#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions};
#[cfg(windows)]
use xo_core::XoError;

/// Default maximum time spent retrying `ERROR_PIPE_BUSY` when opening the pipe.
#[cfg(windows)]
pub const XO_PIPE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// RAII wrapper around a Win32 `PSECURITY_DESCRIPTOR` allocated by
/// `ConvertStringSecurityDescriptorToSecurityDescriptorW` (freed via `LocalFree`).
#[cfg(windows)]
#[allow(unsafe_code)]
pub struct XoSecurityDescriptor {
    ptr: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl XoSecurityDescriptor {
    /// Parse a strict SDDL string into an owned `SECURITY_DESCRIPTOR`.
    ///
    /// Rejects permissive ACEs targeting `Everyone` (`WD`), `Anonymous` (`AN`),
    /// or `Authenticated Users` (`AU`).
    pub fn from_sddl(sddl: &str) -> Result<Self, XoError> {
        let upper = sddl.to_ascii_uppercase();
        if upper.contains(";;;WD") || upper.contains(";;;AN") || upper.contains(";;;AU") {
            return Err(XoError::SystemPolicy(
                "refused overly permissive Named Pipe SDDL (WD/AN/AU forbidden)".into(),
            ));
        }

        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16 valid for the duration of the call;
        // `sd` is an out-pointer receiving a LocalAlloc buffer freed in `Drop`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(XoError::SystemPolicy(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { ptr: sd })
    }

    /// Build a `SECURITY_ATTRIBUTES` struct borrowing this descriptor.
    #[must_use]
    pub fn as_security_attributes(&self) -> windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.ptr,
            bInheritHandle: 0,
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl Drop for XoSecurityDescriptor {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`
            // and is freed exactly once here when `XoSecurityDescriptor` drops.
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.ptr);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

/// Build the canonical minimal-privilege SDDL string for `XoHelperService`'s pipe.
///
/// If `interactive_user_sid` is `None` (no user logged into console session),
/// only `SYSTEM` (`SY`) and `Administrators` (`BA`) are granted access.
#[must_use]
pub fn build_pipe_sddl(interactive_user_sid: Option<&str>) -> String {
    match interactive_user_sid {
        Some(sid) if !sid.trim().is_empty() => {
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{})", sid.trim())
        }
        _ => "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_owned(),
    }
}

/// Create a Windows Named Pipe server instance with strict DACL, anti-squatting
/// (`first_pipe_instance`), and safe `.pipe_mode(Byte)` -> `.reject_remote_clients(true)` ordering.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn create_secure_pipe_server(
    pipe_name: &str,
    sddl: &str,
    first_instance: bool,
) -> Result<NamedPipeServer, XoError> {
    let sd = XoSecurityDescriptor::from_sddl(sddl)?;
    let mut sa = sd.as_security_attributes();

    let mut opts = ServerOptions::new();
    // Order is security-critical (GHSA-7rrj-xr53-82p7): set pipe_mode BEFORE reject_remote_clients.
    opts.pipe_mode(PipeMode::Byte)
        .reject_remote_clients(true)
        .first_pipe_instance(first_instance)
        .in_buffer_size(64 * 1024)
        .out_buffer_size(64 * 1024);

    // SAFETY: `sa` and its inner `SECURITY_DESCRIPTOR` live throughout the synchronous
    // `create_with_security_attributes_raw` call.
    let server = unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES).cast(),
        )
    }
    .map_err(|e| XoError::IpcProtocol(format!("create named pipe '{pipe_name}': {e}")))?;

    Ok(server)
}

/// Connect to a Windows Named Pipe with bounded backoff retry on `ERROR_PIPE_BUSY (231)`.
#[cfg(windows)]
pub async fn connect_named_pipe(pipe_name: &str, timeout: Duration) -> Result<NamedPipeClient, XoError> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut delay = Duration::from_millis(25);

    loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(XoError::DnsTimeout(format!(
                        "named pipe '{pipe_name}' remained busy"
                    )));
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_millis(250));
            }
            Err(e) => {
                return Err(XoError::IpcDisconnected(format!(
                    "open named pipe '{pipe_name}': {e}"
                )));
            }
        }
    }
}
