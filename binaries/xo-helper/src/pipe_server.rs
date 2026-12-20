//! Hardened Named Pipe server with interactive user SID resolution (`Session 0` safe
//! via `WTSGetActiveConsoleSessionId` + `WTSQueryUserToken` + `GetTokenInformation`).

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn query_interactive_user_sid(console_mode: bool) -> Option<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSGetActiveConsoleSessionId, WTSQueryUserToken,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::win_raii::win::{XoLocalMem, XoWinHandle};

    let mut raw_token = std::ptr::null_mut();
    let ok = if console_mode {
        // SAFETY: Current process pseudo-handle is always valid; output token wrapped in XoWinHandle.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) != 0 }
    } else {
        // SAFETY: Returns active console session id or 0xFFFF_FFFF when no session exists.
        let sess_id = unsafe { WTSGetActiveConsoleSessionId() };
        if sess_id == u32::MAX {
            return None;
        }
        // SAFETY: In Session 0 service context, WTSQueryUserToken retrieves the logged-in user token.
        unsafe { WTSQueryUserToken(sess_id, &mut raw_token) != 0 }
    };
    if !ok {
        return None;
    }
    let token = XoWinHandle::new(raw_token)?;

    let mut needed = 0u32;
    // SAFETY: First call queries required buffer byte length for `TokenUser`.
    unsafe {
        let _ = GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 4096 {
        return None;
    }

    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` is at least `needed` bytes and writable.
    let ok2 = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) != 0
    };
    if !ok2 {
        return None;
    }

    // SAFETY: `buf` was successfully populated with a `TOKEN_USER` struct.
    let user_sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    if user_sid.is_null() {
        return None;
    }

    let mut str_ptr: *mut u16 = std::ptr::null_mut();
    // SAFETY: `user_sid` points inside `buf` which stays alive across this call;
    // `str_ptr` is freed via `LocalFree` inside `XoLocalMem`.
    let conv_ok = unsafe { ConvertSidToStringSidW(user_sid, &mut str_ptr) != 0 };
    if !conv_ok || str_ptr.is_null() {
        return None;
    }
    let _guard = XoLocalMem(str_ptr.cast());

    let mut len = 0usize;
    // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
    unsafe {
        while len < 128 && *str_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(str_ptr, len);
        String::from_utf16(slice).ok()
    }
}

/// Start the secure multi-instance Named Pipe server loop on Windows.
#[cfg(windows)]
pub async fn run_pipe_server(
    pipe_name: String,
    console_mode: bool,
    daemon: std::sync::Arc<crate::daemon::XoHelperDaemon>,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(), xo_core::XoError> {
    use tracing::{debug, info};
    use xo_ipc::named_pipe::create_secure_pipe_server;
    use xo_ipc::{XO_IPC_CTRL_QUEUE_CAP, XO_IPC_RT_QUEUE_CAP, XoIpcWriter, read_frame};

    let sid = query_interactive_user_sid(console_mode);
    let sddl = xo_ipc::build_pipe_sddl(sid.as_deref());
    info!(
        target: "xo::helper",
        pipe = %pipe_name,
        has_user_sid = sid.is_some(),
        "starting secure Named Pipe server"
    );

    let mut first = true;
    loop {
        let server = create_secure_pipe_server(&pipe_name, &sddl, first)?;
        first = false;

        tokio::select! {
            () = shutdown.cancelled() => break,
            res = server.connect() => {
                if let Err(e) = res {
                    debug!(target: "xo::helper", "pipe accept error: {e}");
                    continue;
                }
                let d = std::sync::Arc::clone(&daemon);
                tokio::spawn(async move {
                    let (mut reader, writer_half) = tokio::io::split(server);
                    let (writer, _wtask) =
                        XoIpcWriter::spawn(writer_half, XO_IPC_CTRL_QUEUE_CAP, XO_IPC_RT_QUEUE_CAP);
                    while let Ok(frame) = read_frame(&mut reader).await {
                        let Ok(msg) = xo_ipc::XoIpcMessage::from_frame(&frame) else {
                            break;
                        };
                        let resp = d.handle_rpc(msg).await;
                        if let Ok(rf) = resp.to_frame(frame.req_id)
                            && writer.send_control(rf).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn query_interactive_user_sid(_console_mode: bool) -> Option<String> {
    None
}
