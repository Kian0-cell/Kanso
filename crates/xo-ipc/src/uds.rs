//! Unix Domain Socket transport abstraction with strict Darwin `sun_path` validation
//! (`<= 103` usable bytes for `sockaddr_un.sun_path[104]`, reused by Phase 5 iOS extension).

use std::path::Path;

use xo_core::XoError;

/// Maximum usable Unix Domain Socket path length in bytes (reserves 1 byte for trailing NUL
/// inside Darwin's fixed 104-byte `sockaddr_un.sun_path`).
pub const XO_DARWIN_MAX_SUN_PATH_BYTES: usize = 103;

/// Validate that `path` fits safely inside Darwin's 104-byte `sockaddr_un.sun_path` buffer.
pub fn validate_sun_path(path: &Path) -> Result<(), XoError> {
    let raw_len = path.as_os_str().len();
    if raw_len == 0 {
        return Err(XoError::IpcProtocol("socket path cannot be empty".into()));
    }
    if raw_len > XO_DARWIN_MAX_SUN_PATH_BYTES {
        return Err(XoError::IpcSocketPathTooLong {
            len: raw_len,
            max: XO_DARWIN_MAX_SUN_PATH_BYTES,
        });
    }
    Ok(())
}

/// Bind a Unix Domain Socket listener (Unix only), checking path length, stale socket
/// cleanup (refuses to clobber a live listener), and tightening permissions to `0o600`.
#[cfg(unix)]
pub async fn bind_uds_listener(path: &Path) -> Result<tokio::net::UnixListener, XoError> {
    use std::os::unix::fs::PermissionsExt;

    validate_sun_path(path)?;
    if path.exists() {
        // Probe whether another instance is actively listening before removing.
        if tokio::net::UnixStream::connect(path).await.is_ok() {
            return Err(XoError::IpcProtocol(
                "unix socket already in use by active daemon".into(),
            ));
        }
        let _ = std::fs::remove_file(path);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(listener)
}

/// Connect to a Unix Domain Socket server (Unix only).
#[cfg(unix)]
pub async fn connect_uds(path: &Path) -> Result<tokio::net::UnixStream, XoError> {
    validate_sun_path(path)?;
    tokio::net::UnixStream::connect(path)
        .await
        .map_err(|e| XoError::IpcDisconnected(format!("connect uds: {e}")))
}
