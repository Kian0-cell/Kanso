#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use xo_proto::outbound::hysteria2::{
    build_hy2_auth_request, build_hy2_quic_config, parse_hy2_auth_response, parse_port_hop_ranges,
};
use xo_proto::outbound::vless::{
    VLESS_CMD_TCP, XoVlessOutbound, encode_vless_request, parse_uuid_bytes,
    read_vless_response_header,
};
use xo_proto::outbound::{XoTrojanOutbound};
use xo_proto::security::XoPlainSecurity;
use xo_proto::transport::XoTcpTransport;
use xo_proto::transport::httpupgrade::upgrade_http_upgrade;
use xo_proto::{XoDialContext, XoEndpoint, XoNetwork, XoOutbound, XoStageTiming, XoTargetAddr};

fn sha224_hex(s: &str) -> String {
    Sha224::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[tokio::test]
async fn trojan_loopback_valid_and_wrong_password() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let expected_hash = sha224_hex("right-secret");

    tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let exp = expected_hash.clone();
            tokio::spawn(async move {
                let mut h = [0u8; 58];
                if s.read_exact(&mut h).await.is_err() {
                    return;
                }
                if &h[..56] != exp.as_bytes() || &h[56..58] != b"\r\n" {
                    // Reject/close on wrong password
                    let _ = s.shutdown().await;
                    return;
                }
                let mut cmd = [0u8; 1];
                if s.read_exact(&mut cmd).await.is_err() {
                    return;
                }
                let _target = XoTargetAddr::read_socks5(&mut s).await.unwrap();
                let mut crlf = [0u8; 2];
                s.read_exact(&mut crlf).await.unwrap();
                let mut buf = [0u8; 128];
                let n = s.read(&mut buf).await.unwrap();
                let _ = s.write_all(&buf[..n]).await;
            });
        }
    });

    // Valid password echoes cleanly
    let ob_ok = XoTrojanOutbound::new(
        "tr-ok",
        XoEndpoint::new("127.0.0.1", srv_addr.port()),
        "right-secret",
        Arc::new(XoTcpTransport::default()),
        Arc::new(XoPlainSecurity),
    );
    let mut ctx = XoDialContext {
        target: XoTargetAddr::from_host_port("example.com", 443),
        inbound_source: SocketAddr::from(([127, 0, 0, 1], 40000)),
        network: XoNetwork::Tcp,
        sniffed_domain: None,
        cancel: CancellationToken::new(),
        timing: XoStageTiming::default(),
    };
    let mut stream = ob_ok.dial_tcp(&mut ctx).await.unwrap();
    stream.write_all(b"trojan-echo").await.unwrap();
    let mut out = [0u8; 11];
    stream.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"trojan-echo");

    // Wrong password closes cleanly (EOF, no panic)
    let ob_bad = XoTrojanOutbound::new(
        "tr-bad",
        XoEndpoint::new("127.0.0.1", srv_addr.port()),
        "wrong-secret",
        Arc::new(XoTcpTransport::default()),
        Arc::new(XoPlainSecurity),
    );
    let mut bad_stream = ob_bad.dial_tcp(&mut ctx).await.unwrap();
    let mut eof_buf = [0u8; 16];
    let n = bad_stream.read(&mut eof_buf).await.unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn httpupgrade_preserves_leftover_bytes_after_101() {
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let srv = tokio::spawn(async move {
        let mut req = [0u8; 512];
        let _ = server_io.read(&mut req).await.unwrap();
        // Send 101 response PLUS immediate leftover payload bytes in the same write!
        server_io
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nLEFTOVER!")
            .await
            .unwrap();
    });

    let mut upgraded = upgrade_http_upgrade(
        Box::new(client_io),
        "example.com",
        "/hu",
        &BTreeMap::new(),
    )
    .await
    .unwrap();
    let mut got = [0u8; 9];
    upgraded.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"LEFTOVER!");
    srv.await.unwrap();
}

#[tokio::test]
async fn vless_header_order_response_strip_and_encryption_deferral() {
    let uuid = parse_uuid_bytes("11111111-1111-4111-8111-111111111111").unwrap();
    let dst = XoTargetAddr::from_host_port("example.com", 443);
    let hdr = encode_vless_request(&uuid, VLESS_CMD_TCP, &dst, None).unwrap();
    assert_eq!(hdr[0], 0x00); // version
    assert_eq!(&hdr[1..17], &uuid);
    assert_eq!(hdr[17], 0x00); // addons len
    assert_eq!(hdr[18], VLESS_CMD_TCP); // cmd BEFORE port!
    assert_eq!(&hdr[19..21], &443u16.to_be_bytes());
    assert_eq!(hdr[21], 0x02); // domain atyp

    // Invalid non-"none" VLESS Encryption returns XO_INVALID_CONFIG without leaking key material
    let err = XoVlessOutbound::new(
        "vless-pq",
        XoEndpoint::new("127.0.0.1", 443),
        "11111111-1111-4111-8111-111111111111",
        "mlkem768x25519plus.native.0rtt.SECRETKEYMATERIALMUSTNOTLEAK",
        None,
        Arc::new(XoTcpTransport::default()),
        Arc::new(XoPlainSecurity),
    )
    .err()
    .unwrap();
    assert_eq!(err.code(), "XO_INVALID_CONFIG");
    assert!(!err.to_string().contains("SECRETKEYMATERIALMUSTNOTLEAK"));
    assert!(err.to_string().contains("<redacted>"));

    // Response header stripping
    let (mut c, mut s) = tokio::io::duplex(256);
    s.write_all(&[0x00, 0x02, 0xaa, 0xbb, b'O', b'K']).await.unwrap();
    let addons = read_vless_response_header(&mut c).await.unwrap();
    assert_eq!(addons, vec![0xaa, 0xbb]);
    let mut rest = [0u8; 2];
    c.read_exact(&mut rest).await.unwrap();
    assert_eq!(&rest, b"OK");
}

#[test]
fn hysteria2_auth_quic_config_and_port_hopping() {
    let req = build_hy2_auth_request("pw123", 12_500_000).unwrap();
    assert_eq!(req.uri().path(), "/auth");
    assert_eq!(req.headers().get("Hysteria-Auth").unwrap(), "pw123");
    assert!(req.headers().get("Hysteria-Padding").is_some());

    let ok_auth = parse_hy2_auth_response(233, Some("true"), Some("auto")).unwrap();
    assert!(ok_auth.udp_enabled);
    assert_eq!(ok_auth.cc_rx.as_deref(), Some("auto"));
    assert_eq!(
        parse_hy2_auth_response(403, None, None).unwrap_err().code(),
        "XO_PROXY_AUTH_FAILED"
    );

    assert!(build_hy2_quic_config(&[], true, Some(10_000_000)).is_ok());
    assert_eq!(
        parse_port_hop_ranges("20000-20010,443"),
        vec![(20000, 20010), (443, 443)]
    );
}
