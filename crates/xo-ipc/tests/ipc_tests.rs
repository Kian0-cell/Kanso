#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xo_core::XoRunMode;
use xo_ipc::{
    XO_DARWIN_MAX_SUN_PATH_BYTES, XO_IPC_MAX_CONTROL_FRAME, XO_IPC_PROTOCOL_VERSION,
    XoActiveGenPtr, XoClientKind, XoCrashMarker, XoDaemonStateSnapshot, XoIpcClient, XoIpcMessage,
    XoIpcRawFrame, XoIpcReloadClosePolicy, XoIpcTimelineEvent, XoIpcWriter, XoStatBatch,
    XoStatDeltaRow, read_active_gen_ptr, read_crash_marker, read_frame,
    validate_sun_path, write_active_gen_ptr, write_crash_marker, write_frame,
};

#[test]
fn postcard_message_roundtrip_and_oversized_frame_guard() {
    let msgs = [
        XoIpcMessage::Hello {
            proto_ver: XO_IPC_PROTOCOL_VERSION,
            client_kind: XoClientKind::KansoApp,
            last_seen_gen: 7,
            last_event_id: 42,
        },
        XoIpcMessage::ReloadConfig {
            target_gen: 8,
            manifest_path: "xo-manifest-8.json".into(),
            close_policy: XoIpcReloadClosePolicy::KeepExisting,
        },
        XoIpcMessage::TimelineEvent {
            event: XoIpcTimelineEvent {
                event_id: 99,
                compile_gen: 8,
                rule_id: Some(12),
                ts_unix_ms: 1_700_000_000_123,
                inbound_proto: "tun-tcp".into(),
                target_display: "example.com:443".into(),
                process_name: Some("chrome.exe".into()),
                outbound_label: "PROXY".into(),
                action: "PROXY".into(),
                bytes_up: 1024,
                bytes_down: 4096,
                end_reason: "normal".into(),
            },
            dropped_events: 3,
        },
        XoIpcMessage::SetRunMode {
            mode: XoRunMode::Rule,
        },
    ];

    for (i, msg) in msgs.iter().enumerate() {
        let frame = msg.to_frame((i + 1) as u64).unwrap();
        let wire = frame.to_wire_bytes().unwrap();
        let decoded_frame = XoIpcRawFrame::from_wire_bytes(&wire).unwrap();
        let decoded_msg = XoIpcMessage::from_frame(&decoded_frame).unwrap();
        assert_eq!(&decoded_msg, msg);
    }

    // Oversized frame header (> 256 KiB payload) must fail BEFORE allocating payload.
    let mut evil = Vec::new();
    let evil_len = (XO_IPC_MAX_CONTROL_FRAME + 10 + 1) as u32;
    evil.extend_from_slice(&evil_len.to_le_bytes());
    evil.extend_from_slice(&1u16.to_le_bytes());
    evil.extend_from_slice(&1u64.to_le_bytes());
    let err = XoIpcRawFrame::from_wire_bytes(&evil).unwrap_err();
    assert_eq!(err.code(), "XO_IPC_FRAME_TOO_LARGE");

    // Truncated header must fail cleanly.
    assert!(XoIpcRawFrame::from_wire_bytes(&[1, 2, 3]).is_err());
}

#[test]
fn darwin_sun_path_enforces_103_byte_limit() {
    let ok_path = PathBuf::from("a".repeat(XO_DARWIN_MAX_SUN_PATH_BYTES));
    assert!(validate_sun_path(&ok_path).is_ok());

    let bad_path = PathBuf::from("a".repeat(XO_DARWIN_MAX_SUN_PATH_BYTES + 1));
    let err = validate_sun_path(&bad_path).unwrap_err();
    assert_eq!(err.code(), "XO_IPC_SOCKET_PATH_TOO_LONG");
}

#[test]
fn stat_batch_roundtrip_and_sha256_tamper_detection() {
    let batch = XoStatBatch {
        boot_id: 1001,
        batch_seq: 5,
        rows: vec![XoStatDeltaRow {
            hour_bucket: 480_000,
            net_type: 1,
            domain_key: "example.com".into(),
            process_name: Some("curl.exe".into()),
            node_key: "hk-01".into(),
            group_key: "Proxy".into(),
            action: 1,
            bytes_up: 512,
            bytes_down: 8192,
            conn_count: 2,
            blocked_count: 0,
            rewritten_count: 0,
        }],
    };
    let mut encoded = batch.encode().unwrap();
    assert_eq!(batch.filename(), "xo-stat-1001-5.bin");
    let decoded = XoStatBatch::decode(&encoded).unwrap();
    assert_eq!(decoded, batch);

    // Flip last byte -> SHA-256 mismatch.
    if let Some(last) = encoded.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(XoStatBatch::decode(&encoded).unwrap_err().code(), "XO_BIN_CHECKSUM");
}

#[test]
fn atomic_active_gen_ptr_and_crash_marker_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let ptr = XoActiveGenPtr {
        compile_gen: 12,
        manifest_filename: "xo-manifest-12.json".into(),
        updated_at_unix: 1_700_000_000,
    };
    write_active_gen_ptr(dir.path(), &ptr).unwrap();
    assert_eq!(read_active_gen_ptr(dir.path()).unwrap(), Some(ptr));

    let marker = XoCrashMarker {
        ts_unix: 1_700_000_001,
        reason: "memory_pressure".into(),
        mem_bytes: 42 * 1024 * 1024,
        active_conns: 18,
    };
    write_crash_marker(dir.path(), &marker).unwrap();
    assert_eq!(read_crash_marker(dir.path(), true).unwrap(), Some(marker));
    assert_eq!(read_crash_marker(dir.path(), false).unwrap(), None);
}

#[tokio::test]
async fn writer_drops_oldest_realtime_without_blocking_control_frames() {
    let (client_io, mut server_io) = tokio::io::duplex(512);
    let (writer, _task) = XoIpcWriter::spawn(client_io, 16, 8);

    // Pump 10,000 real-time RateTicks while reader is paused (slow consumer).
    for i in 0u64..10_000 {
        let tick = XoIpcMessage::RateTick {
            ts_unix_ms: i,
            up_bps: i,
            down_bps: i * 2,
            active_conns: 1,
            mem_bytes: 1024,
            dropped_ticks: 0,
        };
        let frame = tick.to_frame(0).unwrap();
        writer.push_realtime(frame);
    }
    assert!(writer.dropped_count() > 0, "expected DropOldest evictions");

    // Enqueue high-priority ReloadAck — MUST be delivered ahead of remaining ticks without loss!
    let ack = XoIpcMessage::ReloadAck {
        compile_gen: 99,
        ok: true,
        error_code: None,
        error_msg: None,
        warnings: Vec::new(),
    };
    writer.send_control(ack.to_frame(777).unwrap()).await.unwrap();

    let mut saw_ack = false;
    for _ in 0..32 {
        let f = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut server_io))
            .await
            .unwrap()
            .unwrap();
        if let Ok(XoIpcMessage::ReloadAck { compile_gen: 99, ok: true, .. }) =
            XoIpcMessage::from_frame(&f)
        {
            saw_ack = true;
            assert_eq!(f.req_id, 777);
            break;
        }
    }
    assert!(saw_ack, "high-priority ReloadAck must arrive intact");
}

#[tokio::test]
async fn async_reader_rejects_oversized_length_before_allocating() {
    let (mut tx, mut rx) = tokio::io::duplex(64);
    let evil_len = (XO_IPC_MAX_CONTROL_FRAME + 10 + 100) as u32;
    let mut hdr = Vec::new();
    hdr.extend_from_slice(&evil_len.to_le_bytes());
    hdr.extend_from_slice(&1u16.to_le_bytes());
    hdr.extend_from_slice(&1u64.to_le_bytes());
    tx.write_all(&hdr).await.unwrap();

    let err = read_frame(&mut rx).await.unwrap_err();
    assert_eq!(err.code(), "XO_IPC_FRAME_TOO_LARGE");
    // Ensure reader didn't try to drain body bytes.
    let mut probe = [0u8; 1];
    drop(tx);
    assert_eq!(rx.read(&mut probe).await.unwrap(), 0);
}

#[tokio::test]
async fn ipc_client_hello_handshake_and_version_mismatch() {
    let (c_io, mut s_io) = tokio::io::duplex(8 * 1024);
    let (client, _events) = XoIpcClient::from_stream(c_io);

    let srv = tokio::spawn(async move {
        let f = read_frame(&mut s_io).await.unwrap();
        let req = XoIpcMessage::from_frame(&f).unwrap();
        assert!(matches!(req, XoIpcMessage::Hello { proto_ver: XO_IPC_PROTOCOL_VERSION, .. }));
        let ack = XoIpcMessage::HelloAck {
            proto_ver: XO_IPC_PROTOCOL_VERSION,
            compatible: true,
            boot_id: 55,
            state: XoDaemonStateSnapshot {
                running: true,
                active_gen: 3,
                ..Default::default()
            },
        };
        write_frame(&mut s_io, &ack.to_frame(f.req_id).unwrap()).await.unwrap();

        // Second hello returns incompatible version.
        let f2 = read_frame(&mut s_io).await.unwrap();
        let bad = XoIpcMessage::HelloAck {
            proto_ver: 99,
            compatible: false,
            boot_id: 55,
            state: XoDaemonStateSnapshot::default(),
        };
        write_frame(&mut s_io, &bad.to_frame(f2.req_id).unwrap()).await.unwrap();
    });

    let (boot_id, st) = client
        .hello(XoClientKind::TestHarness, 1, 0, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(boot_id, 55);
    assert_eq!(st.active_gen, 3);

    let err = client
        .hello(XoClientKind::TestHarness, 3, 0, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "XO_IPC_VERSION_MISMATCH");

    srv.await.unwrap();
}

#[cfg(windows)]
#[test]
fn windows_pipe_sddl_rejects_wd_an_au() {
    use xo_ipc::{build_pipe_sddl, named_pipe::XoSecurityDescriptor};
    let sddl = build_pipe_sddl(None);
    assert_eq!(sddl, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    assert!(XoSecurityDescriptor::from_sddl(&sddl).is_ok());

    for bad in [
        "D:P(A;;GA;;;WD)",
        "D:P(A;;GA;;;AN)",
        "D:P(A;;GA;;;AU)",
    ] {
        assert!(XoSecurityDescriptor::from_sddl(bad).is_err(), "must reject {bad}");
    }
}
