#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use xo_diag::{
    PCAPNG_BYTE_ORDER_MAGIC, PCAPNG_SHB_TYPE, XoDiagBundleInput, XoRedactedPacket,
    export_redacted_zip, mask_ip_str, verify_and_extract_zip,
};

#[test]
fn diagnostic_zip_zero_secret_leak_and_valid_pcapng() {
    let input = XoDiagBundleInput {
        system_check_json: r#"{"password=SECRET_PW_999","url":"https://sub.example.com/list?token=LEAK_TOK"}"#.into(),
        lint_report_json: "uuid=11111111-2222-4333-8444-555555555555".into(),
        xray_summary_json: "Cookie: sid=LEAK_COOKIE\nAuthorization: Bearer LEAK_BEARER".into(),
        crash_markers_json: "-----BEGIN PRIVATE KEY-----\nSUPER_SECRET_KEY\n-----END PRIVATE KEY-----\n".into(),
        packets: vec![XoRedactedPacket {
            ts_micros: 1_700_000_000_000_000,
            header_bytes: vec![0x45, 0x00, 0x00, 0x28, 0x00, 0x01],
            original_len: 1400,
        }],
    };

    let zip_bytes = export_redacted_zip(&input).unwrap();
    let entries = verify_and_extract_zip(&zip_bytes).unwrap();
    assert!(entries.iter().any(|(n, _)| n == "manifest.json"));

    let mut found_pcap = false;
    for (name, bytes) in entries {
        if name == "trace_redacted.pcapng" {
            found_pcap = true;
            assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), PCAPNG_SHB_TYPE);
            assert_eq!(
                u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
                PCAPNG_BYTE_ORDER_MAGIC
            );
            continue;
        }
        let text = String::from_utf8(bytes).unwrap();
        for sentinel in [
            "SECRET_PW_999",
            "LEAK_TOK",
            "LEAK_COOKIE",
            "LEAK_BEARER",
            "SUPER_SECRET_KEY",
            "11111111-2222-4333-8444-555555555555",
        ] {
            assert!(
                !text.contains(sentinel),
                "sentinel '{sentinel}' leaked in {name}: {text}"
            );
        }
    }
    assert!(found_pcap);
    assert_eq!(mask_ip_str("203.0.113.42"), "203.0.x.x");
}
