#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    unsafe_code
)]

use std::ffi::c_void;
use std::fs;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use xo_ffi::mem_watchdog::{XoMemThresholds, XoMemWatchdog};
use xo_ffi::safety::ffi_guard;
use xo_ffi::{
    XO_FFI_ABI_VERSION, XoFfiCallbacks, XoFfiHandle, XoFfiMemInfo, XoFfiOwnedBytes,
    XoFfiPacketView, XoFfiPressureLevel, XoFfiRuntimeStats, XoFfiStartConfig, XoFfiStatus,
    xo_ffi_abi_version, xo_ffi_create, xo_ffi_destroy, xo_ffi_flush_stats, xo_ffi_free_bytes,
    xo_ffi_get_mem_stats, xo_ffi_handle_app_message, xo_ffi_on_memory_pressure,
    xo_ffi_on_network_change, xo_ffi_push_packets, xo_ffi_start, xo_ffi_stop,
};
use xo_ipc::{XO_CRASH_MARKER_FILE, XoIpcMessage, XoIpcReloadClosePolicy};
use xo_sub::{XoCompileOptions, compile_runtime_artifacts, merge_overrides, parse_clash_yaml};

struct MockHost {
    rx_from_rust: Mutex<Vec<(u8, Vec<u8>)>>,
    write_limit_half: AtomicBool,
    phys_footprint: AtomicU64,
    available_bytes: AtomicU64,
    notify_count: AtomicUsize,
    last_notify: AtomicU32,
}

extern "C" fn mock_write_packets(
    ctx: *mut c_void,
    packets: *const XoFfiPacketView,
    count: usize,
) -> usize {
    let host = unsafe { &*(ctx as *const MockHost) };
    let slice = unsafe { std::slice::from_raw_parts(packets, count) };
    let accept = if host.write_limit_half.load(Ordering::Relaxed) && count > 1 {
        count / 2
    } else {
        count
    };
    let mut guard = host.rx_from_rust.lock().unwrap();
    for v in slice.iter().take(accept) {
        let bytes = unsafe { std::slice::from_raw_parts(v.data, v.len) };
        guard.push((v.proto_family, bytes.to_vec()));
    }
    accept
}

extern "C" fn mock_query_memory(ctx: *mut c_void, out: *mut XoFfiMemInfo) -> bool {
    let host = unsafe { &*(ctx as *const MockHost) };
    unsafe {
        (*out).phys_footprint_bytes = host.phys_footprint.load(Ordering::Relaxed);
        (*out).available_bytes = host.available_bytes.load(Ordering::Relaxed);
    }
    true
}

extern "C" fn mock_post_notify(ctx: *mut c_void, event_kind: u32) {
    let host = unsafe { &*(ctx as *const MockHost) };
    host.notify_count.fetch_add(1, Ordering::Relaxed);
    host.last_notify.store(event_kind, Ordering::Relaxed);
}

fn compile_gen_bytes(compile_gen: u64) -> Vec<u8> {
    let yaml = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n";
    let profile = parse_clash_yaml(yaml, &Default::default()).unwrap().profile;
    let merged = merge_overrides(&profile, &[]);
    compile_runtime_artifacts(
        &merged,
        &XoCompileOptions {
            compile_gen,
            low_mem: true,
            lint_issues: Vec::new(),
        },
    )
    .unwrap()
    .runtime_bytes
}

fn build_icmpv4_echo_req(src: [u8; 4], dst: [u8; 4], id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + 8 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.extend_from_slice(&[0x45, 0x00]);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 64, 1, 0, 0]);
    pkt.extend_from_slice(&src);
    pkt.extend_from_slice(&dst);
    pkt.push(8); // Echo Request
    pkt.push(0);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

#[test]
fn abi_version_null_ptrs_and_panic_guard() {
    assert_eq!(xo_ffi_abi_version(), XO_FFI_ABI_VERSION);
    assert_eq!(
        unsafe { xo_ffi_create(std::ptr::null(), std::ptr::null_mut()) },
        XoFfiStatus::ErrNullPtr
    );
    assert_eq!(
        unsafe { xo_ffi_start(std::ptr::null_mut(), std::ptr::null()) },
        XoFfiStatus::ErrNullPtr
    );
    assert_eq!(
        unsafe { xo_ffi_push_packets(std::ptr::null_mut(), std::ptr::null(), 0, std::ptr::null_mut()) },
        XoFfiStatus::ErrNullPtr
    );
    assert_eq!(
        unsafe { xo_ffi_handle_app_message(std::ptr::null_mut(), std::ptr::null(), 0, std::ptr::null_mut()) },
        XoFfiStatus::ErrNullPtr
    );
    assert_eq!(
        unsafe { xo_ffi_stop(std::ptr::null_mut(), 0, 100) },
        XoFfiStatus::ErrNullPtr
    );
    assert_eq!(unsafe { xo_ffi_get_mem_stats(std::ptr::null_mut(), std::ptr::null_mut()) }, XoFfiStatus::ErrNullPtr);
    // Panic inside guarded boundary MUST return ErrPanic rather than unwinding across C ABI.
    let st = ffi_guard(|| panic!("simulated ffi panic"));
    assert_eq!(st, XoFfiStatus::ErrPanic);
}

#[test]
fn watchdog_hysteresis_and_reload_headroom_gate() {
    let wd = XoMemWatchdog::new(XoMemThresholds::default());
    assert_eq!(wd.level(), XoFfiPressureLevel::Normal);
    assert!(wd.allow_reload(2 * 1024 * 1024));

    let (lv1, changed1) = wd.update(None, 35 * 1024 * 1024, 15 * 1024 * 1024);
    assert_eq!(lv1, XoFfiPressureLevel::Warn);
    assert!(changed1);

    // Hysteresis keeps Warn at 33 MiB (only recovers below 32 MiB).
    let (lv_h, _) = wd.update(None, 33 * 1024 * 1024, 20 * 1024 * 1024);
    assert_eq!(lv_h, XoFfiPressureLevel::Warn);

    // Critical rejects reload (< 10 MiB headroom).
    let (lv2, _) = wd.update(None, 40 * 1024 * 1024, 5 * 1024 * 1024);
    assert_eq!(lv2, XoFfiPressureLevel::Critical);
    assert!(!wd.allow_reload(1024));
}

#[test]
fn full_c_abi_lifecycle_packet_bridge_pressure_and_reload_gate() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("xo-runtime-1.bin"), compile_gen_bytes(1)).unwrap();
    fs::write(dir.path().join("xo-runtime-2.bin"), compile_gen_bytes(2)).unwrap();

    let host = Box::new(MockHost {
        rx_from_rust: Mutex::new(Vec::new()),
        write_limit_half: AtomicBool::new(false),
        phys_footprint: AtomicU64::new(12 * 1024 * 1024),
        available_bytes: AtomicU64::new(38 * 1024 * 1024),
        notify_count: AtomicUsize::new(0),
        last_notify: AtomicU32::new(0),
    });
    let host_ptr: *mut c_void = (&*host as *const MockHost).cast_mut().cast();

    let cbs = XoFfiCallbacks {
        user_ctx: host_ptr,
        write_packets: Some(mock_write_packets),
        query_memory: Some(mock_query_memory),
        post_notify: Some(mock_post_notify),
        on_fatal_error: None,
        on_log: None,
    };

    let mut handle: *mut XoFfiHandle = std::ptr::null_mut();
    assert_eq!(unsafe { xo_ffi_create(&cbs, &mut handle) }, XoFfiStatus::Ok);
    assert!(!handle.is_null());

    // 1) Overlong socket name (> 103B sun_path) must be rejected cleanly.
    let dir_str = dir.path().to_string_lossy().into_owned();
    let long_sock = "s".repeat(120);
    let bad_cfg = XoFfiStartConfig {
        shared_dir_ptr: dir_str.as_ptr(),
        shared_dir_len: dir_str.len(),
        socket_name_ptr: long_sock.as_ptr(),
        socket_name_len: long_sock.len(),
        manifest_path_ptr: std::ptr::null(),
        manifest_path_len: 0,
        run_mode: 0,
        mtu: 1400,
        enable_ipv6: false,
        tokio_workers: 1,
        warn_mem_bytes: 0,
        critical_mem_bytes: 0,
        min_reload_headroom_bytes: 0,
    };
    assert_eq!(unsafe { xo_ffi_start(handle, &bad_cfg) }, XoFfiStatus::ErrSocketPathTooLong);

    // 2) Valid start with ios-low-mem & workers=1.
    let sock_name = "xo.sock";
    let cfg = XoFfiStartConfig {
        shared_dir_ptr: dir_str.as_ptr(),
        shared_dir_len: dir_str.len(),
        socket_name_ptr: sock_name.as_ptr(),
        socket_name_len: sock_name.len(),
        manifest_path_ptr: std::ptr::null(),
        manifest_path_len: 0,
        run_mode: 0,
        mtu: 1400,
        enable_ipv6: false,
        tokio_workers: 1,
        warn_mem_bytes: 34 * 1024 * 1024,
        critical_mem_bytes: 39 * 1024 * 1024,
        min_reload_headroom_bytes: 10 * 1024 * 1024,
    };
    assert_eq!(unsafe { xo_ffi_start(handle, &cfg) }, XoFfiStatus::Ok);
    assert_eq!(unsafe { xo_ffi_start(handle, &cfg) }, XoFfiStatus::ErrAlreadyRunning);

    // 3) Push real ICMPv4 Echo Request via mock readPackets -> expect Echo Reply via write_packets!
    let echo = build_icmpv4_echo_req([10, 0, 0, 2], [198, 18, 0, 1], 7, 1, b"xo-ffi");
    let view = XoFfiPacketView {
        proto_family: 4,
        data: echo.as_ptr(),
        len: echo.len(),
    };
    let mut accepted = 0usize;
    assert_eq!(unsafe { xo_ffi_push_packets(handle, &view, 1, &mut accepted) }, XoFfiStatus::Ok);
    assert_eq!(accepted, 1);

    let mut got_reply = false;
    for _ in 0..80 {
        if let Some((fam, bytes)) = host.rx_from_rust.lock().unwrap().first().cloned() {
            assert_eq!(fam, 4);
            assert_eq!(bytes[20], 0); // Echo Reply
            got_reply = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(got_reply, "expected ICMP Echo Reply through XoFfiPacketDevice");

    // 4) ReloadConfig rejected when available_bytes = 5 MiB (< 10 MiB headroom).
    host.phys_footprint.store(40 * 1024 * 1024, Ordering::Relaxed);
    host.available_bytes.store(5 * 1024 * 1024, Ordering::Relaxed);
    let reload_req = postcard::to_allocvec(&XoIpcMessage::ReloadConfig {
        target_gen: 2,
        manifest_path: "xo-manifest-2.json".into(),
        close_policy: XoIpcReloadClosePolicy::KeepExisting,
    })
    .unwrap();
    let mut resp_buf = XoFfiOwnedBytes::empty();
    assert_eq!(
        unsafe { xo_ffi_handle_app_message(handle, reload_req.as_ptr(), reload_req.len(), &mut resp_buf) },
        XoFfiStatus::Ok
    );
    let resp_slice = unsafe { std::slice::from_raw_parts(resp_buf.ptr, resp_buf.len) };
    let msg: XoIpcMessage = postcard::from_bytes(resp_slice).unwrap();
    unsafe { xo_ffi_free_bytes(resp_buf) };
    assert!(matches!(
        msg,
        XoIpcMessage::ReloadAck {
            ok: false,
            error_code: Some(ref code),
            ..
        } if code == "XO_MEM_BUDGET_LOW"
    ));

    // 5) Restore headroom -> ReloadConfig gen 2 succeeds!
    host.phys_footprint.store(15 * 1024 * 1024, Ordering::Relaxed);
    host.available_bytes.store(35 * 1024 * 1024, Ordering::Relaxed);
    assert_eq!(
        unsafe { xo_ffi_on_memory_pressure(handle, 0, 15 * 1024 * 1024, 35 * 1024 * 1024) },
        XoFfiStatus::Ok
    );
    let mut resp2 = XoFfiOwnedBytes::empty();
    assert_eq!(
        unsafe { xo_ffi_handle_app_message(handle, reload_req.as_ptr(), reload_req.len(), &mut resp2) },
        XoFfiStatus::Ok
    );
    let msg2: XoIpcMessage = postcard::from_bytes(unsafe { std::slice::from_raw_parts(resp2.ptr, resp2.len) }).unwrap();
    unsafe { xo_ffi_free_bytes(resp2) };
    assert!(matches!(msg2, XoIpcMessage::ReloadAck { compile_gen: 2, ok: true, .. }));

    // 6) Trigger Critical pressure -> writes xo-crash-marker.json.
    assert_eq!(
        unsafe { xo_ffi_on_memory_pressure(handle, 2, 41 * 1024 * 1024, 4 * 1024 * 1024) },
        XoFfiStatus::Ok
    );
    assert!(dir.path().join(XO_CRASH_MARKER_FILE).exists());

    // 7) Flush stats, network change, stats read, idempotent stop, destroy.
    assert_eq!(unsafe { xo_ffi_on_network_change(handle, 1, true, false) }, XoFfiStatus::Ok);
    assert_eq!(unsafe { xo_ffi_flush_stats(handle) }, XoFfiStatus::Ok);
    let mut stats = XoFfiRuntimeStats::default();
    assert_eq!(unsafe { xo_ffi_get_mem_stats(handle, &mut stats) }, XoFfiStatus::Ok);
    assert_eq!(stats.active_gen, 2);
    assert!(stats.rx_packets >= 1);

    assert_eq!(unsafe { xo_ffi_stop(handle, 1, 1500) }, XoFfiStatus::Ok);
    assert_eq!(unsafe { xo_ffi_stop(handle, 1, 1500) }, XoFfiStatus::Ok);
    unsafe { xo_ffi_destroy(handle) };
}
