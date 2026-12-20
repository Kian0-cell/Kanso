#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::net::Ipv4Addr;
use std::sync::Arc;

use base64::Engine;
use xo_proto::addr::{XoEndpoint, XoTargetAddr};
use xo_proto::outbound::anytls::{
    ANYTLS_CMD_SYN, XoAnyTlsOutbound, encode_anytls_frame, encode_anytls_initial_auth,
};
use xo_proto::outbound::tuic::{
    TUIC_VER, XoTuicFragAssembler, encode_tuic_auth, encode_tuic_dissociate,
    encode_tuic_heartbeat, encode_tuic_packet_frag,
};
use xo_proto::outbound::vmess::header::{
    XoVmessSecurity, open_vmess_response_header, seal_vmess_aead_header,
    seal_vmess_response_header,
};
use xo_proto::outbound::vmess::kdf::derive_response_body_key_iv;
use xo_proto::outbound::wireguard::XoWireGuardOutbound;
use xo_proto::security::XoPlainSecurity;
use xo_proto::transport::XoTcpTransport;

#[test]
fn vmess_aead_header_and_zero_ad_response_roundtrip() {
    let uuid = [0x11u8; 16];
    let target = XoTargetAddr::Domain("example.com".into(), 443);
    let req_key = [0x22u8; 16];
    let req_iv = [0x33u8; 16];
    let sealed = seal_vmess_aead_header(
        &uuid,
        XoVmessSecurity::Aes128Gcm,
        &target,
        false,
        1_700_000_000,
        42,
        [0x44u8; 8],
        req_key,
        req_iv,
        0x7a,
    )
    .unwrap();
    assert!(sealed.wire_bytes.len() > 16 + 18 + 8);

    let (rk, ri) = derive_response_body_key_iv(&req_key, &req_iv);
    let resp = seal_vmess_response_header(&rk, &ri, 0x7a).unwrap();
    let v = open_vmess_response_header(&rk, &ri, &resp[..18], &resp[18..]).unwrap();
    assert_eq!(v, 0x7a);
}

#[test]
fn tuic_v5_framing_and_fragment_reassembly() {
    let auth = encode_tuic_auth(&[1u8; 16], &[2u8; 32]);
    assert_eq!(auth[0], TUIC_VER);
    assert_eq!(auth.len(), 50);
    assert_eq!(encode_tuic_dissociate(7)[0], TUIC_VER);
    assert_eq!(encode_tuic_heartbeat(), [0x05, 0x04]);

    let target = XoTargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 53);
    let f0 = encode_tuic_packet_frag(9, 100, 2, 0, &target, b"hello ").unwrap();
    let f1 = encode_tuic_packet_frag(9, 100, 2, 1, &target, b"world").unwrap();
    assert!(f0.len() > f1.len()); // Non-first fragment uses 0xff None addr!

    let mut asm = XoTuicFragAssembler::new(8);
    assert!(asm.push(9, 100, 2, 1, None, b"world".to_vec()).is_none());
    let (dst, full) = asm
        .push(9, 100, 2, 0, Some(target.clone()), b"hello ".to_vec())
        .unwrap();
    assert_eq!(dst, target);
    assert_eq!(full, b"hello world");
}

#[test]
fn anytls_and_gotatun_wireguard_construction() {
    let auth = encode_anytls_initial_auth("secret", &[0u8; 30]);
    assert_eq!(auth.len(), 32 + 2 + 30);
    let syn = encode_anytls_frame(ANYTLS_CMD_SYN, 1, b"").unwrap();
    assert_eq!(syn[0], ANYTLS_CMD_SYN);

    let anytls = XoAnyTlsOutbound::new(
        "at".into(),
        XoEndpoint::new("example.com", 443),
        "pw".into(),
        3,
        Arc::new(XoTcpTransport::default()),
        Arc::new(XoPlainSecurity),
    );
    assert!(anytls.update_padding_scheme("stop=8\n0=16-32\n"));
    if cfg!(feature = "ios-low-mem") {
        assert_eq!(anytls.min_idle_session, 0);
    }

    let priv_b64 = base64::engine::general_purpose::STANDARD.encode([5u8; 32]);
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode([6u8; 32]);
    let wg = XoWireGuardOutbound::new(
        "wg".into(),
        XoEndpoint::new("198.51.100.1", 51820),
        &priv_b64,
        &pub_b64,
        None,
        vec!["10.0.0.2/32".into()],
        Some(1420),
        Some([0xaa, 0xbb, 0xcc]),
    )
    .unwrap();
    assert_eq!(wg.reserved(), [0xaa, 0xbb, 0xcc]);
    assert!(wg.build_tunn().is_ok());
}
