#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use xo_echod::auth::{XoAuthGuard, mint_xo_token, sign_xo_token};
use xo_echod::config::{XoEchodConfig, XoProxyProtocolMode, XoStunMode};
use xo_echod::h2_sniff::{
    FLAG_PADDED, FLAG_PRIORITY, H2_MAX_WINDOW, XoH2ConnState, strip_headers_padding_and_priority,
};
use xo_echod::http_server::XoDownPayload;
use xo_echod::proxy_proto::{PROXY_V2_SIG, parse_proxy_v1_bytes, read_proxy_header};
use xo_echod::stun::codec::{
    decode_stun_request, decode_stun_response, encode_stun_request,
};
use xo_echod::stun::keepalive::spawn_keepalive_probe;
use xo_echod::{build_tls_acceptor_from_der, start_echod_server};

const TEST_SECRET: &[u8] = b"xo-echod-test-secret-0123456789abcdef";

#[derive(Debug)]
struct AcceptAnyCert;

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn make_test_cert() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
    (vec![cert_der], key_der)
}

fn make_client_connector(alpn: Vec<Vec<u8>>) -> TlsConnector {
    xo_tls::ensure_crypto_provider().unwrap();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
    .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    TlsConnector::from(Arc::new(cfg))
}

fn base_config(proxy_protocol: XoProxyProtocolMode, stun_mode: XoStunMode) -> XoEchodConfig {
    XoEchodConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        cert_path: "unused.pem".into(),
        key_path: "unused.key".into(),
        secret: TEST_SECRET.to_vec(),
        allow_insecure_no_auth: false,
        proxy_protocol,
        echo_ip_default: false,
        max_down_bytes: 16 * 1024 * 1024,
        max_up_bytes: 16 * 1024 * 1024,
        max_concurrent_speed: 2,
        stun_mode,
        stun_primary: SocketAddr::from(([127, 0, 0, 1], 0)),
        stun_alt_port: 0,
        stun_secondary_ip: None,
        stun_peer_ctrl: None,
        stun_peer_other: None,
        stun_ctrl_listen: None,
        global_rate_limit_rps: 200,
        max_keepalive_secs: 180,
    }
}

#[test]
fn auth_guard_rejects_skew_tamper_and_replay() {
    let guard = XoAuthGuard::new(TEST_SECRET.to_vec(), false, 2, 100);
    let now = 1_700_000_000u64;
    let tok = sign_xo_token(TEST_SECRET, now, "aabbccdd11223344", "GET", "/v1/down");

    assert!(guard.verify_token_at(Some(&tok), "GET", "/v1/down", now).is_ok());
    // Replay must fail!
    assert!(guard.verify_token_at(Some(&tok), "GET", "/v1/down", now).is_err());
    // Clock skew > 60s must fail!
    let old_tok = sign_xo_token(TEST_SECRET, now - 61, "1111222233334444", "GET", "/v1/down");
    assert!(guard.verify_token_at(Some(&old_tok), "GET", "/v1/down", now).is_err());
    // Wrong method/path must fail!
    let bad_path = sign_xo_token(TEST_SECRET, now, "deadbeefcafebabe", "POST", "/v1/down");
    assert!(guard.verify_token_at(Some(&bad_path), "GET", "/v1/down", now).is_err());
    // Missing token must fail!
    assert!(guard.verify_token_at(None, "GET", "/v1/down", now).is_err());
}

#[test]
fn h2_flow_control_and_padding_guards_prevent_cve_2026_123007_class_bugs() {
    let mut st = XoH2ConnState::default();
    assert!(st.apply_send_window_update(0, 0).is_err());
    // Overflow past 2^31 - 1 must fail.
    assert!(st.apply_send_window_update(0, H2_MAX_WINDOW as u32).is_err());
    assert!(st.apply_send_window_update(1, H2_MAX_WINDOW as u32).is_err());
    // Underflow must fail.
    assert!(st.consume_send_window(70_000).is_err());
    // Receive window overflow must fail.
    assert!(st.replenish_recv_window(H2_MAX_WINDOW as u32).is_err());

    // Valid PADDED + PRIORITY HEADERS frame stripping.
    let payload = [2u8, 0, 0, 0, 1, 15, 0x82, 0x86, 0xaa, 0xbb];
    let frag = strip_headers_padding_and_priority(FLAG_PADDED | FLAG_PRIORITY, &payload).unwrap();
    assert_eq!(frag, &[0x82, 0x86]);
    // Oversized pad_len must fail safely.
    assert!(strip_headers_padding_and_priority(FLAG_PADDED, &[10u8, 0x01]).is_err());
}

#[test]
fn down_payload_is_high_entropy_non_zero() {
    let p = XoDownPayload::generate();
    assert_eq!(p.as_bytes().len(), 64 * 1024);
    let zeros = p.as_bytes().iter().filter(|&&b| b == 0).count();
    assert!(zeros < 500, "unexpectedly low entropy: {zeros} zeros in 64 KiB");
}

#[tokio::test]
async fn proxy_protocol_v1_and_v2_parse_and_reject_mismatches() {
    let h1 = parse_proxy_v1_bytes(b"PROXY TCP4 198.51.100.10 127.0.0.1 54321 443\r\n").unwrap();
    assert!(h1.used_proxy_protocol);
    assert_eq!(h1.client_addr, Some("198.51.100.10:54321".parse().unwrap()));
    assert!(parse_proxy_v1_bytes(b"GET / HTTP/1.1\r\n").is_err());

    // Valid v2 TCPv4 header.
    let mut v2 = Vec::new();
    v2.extend_from_slice(&PROXY_V2_SIG);
    v2.push(0x21); // v2 PROXY
    v2.push(0x11); // TCPv4
    v2.extend_from_slice(&12u16.to_be_bytes());
    v2.extend_from_slice(&[203, 0, 113, 55]); // src ip
    v2.extend_from_slice(&[127, 0, 0, 1]); // dst ip
    v2.extend_from_slice(&44444u16.to_be_bytes()); // src port
    v2.extend_from_slice(&443u16.to_be_bytes()); // dst port
    let mut cursor = std::io::Cursor::new(v2);
    let parsed = read_proxy_header(&mut cursor, XoProxyProtocolMode::V2).await.unwrap();
    assert!(parsed.used_proxy_protocol);
    assert_eq!(parsed.client_addr, Some("203.0.113.55:44444".parse().unwrap()));

    // Raw TLS bytes sent to v2 listener must fail immediately.
    let mut bad = std::io::Cursor::new(vec![0x16u8; 32]);
    assert!(read_proxy_header(&mut bad, XoProxyProtocolMode::V2).await.is_err());
}

#[tokio::test]
async fn fragmented_client_hello_h1_fp_privacy_and_ws_echo() {
    let (certs, key) = make_test_cert();
    let acceptor = build_tls_acceptor_from_der(certs, key).unwrap();
    let shutdown = CancellationToken::new();
    let server = start_echod_server(
        base_config(XoProxyProtocolMode::Off, XoStunMode::Off),
        acceptor,
        shutdown.clone(),
    )
    .await
    .unwrap();

    // 1) Wrap TcpStream inside a 150-byte fragmenting writer to prove lossless ClientHello reassembly!
    let tcp = TcpStream::connect(server.listen_addr).await.unwrap();
    let frag_tcp = FragmentWriter {
        inner: tcp,
        chunk: 150,
    };
    let connector = make_client_connector(vec![b"http/1.1".to_vec()]);
    let sni = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(sni, frag_tcp).await.unwrap();

    // Default /v1/fp hides client_ip (`echo_ip=false`).
    tls.write_all(b"GET /v1/fp HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await.unwrap();
    let body_idx = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let json: serde_json::Value = serde_json::from_slice(&resp[body_idx..]).unwrap();
    assert!(json["ja4"].as_str().unwrap().starts_with('t'));
    assert!(json.get("client_ip").is_none(), "client_ip must be hidden by default");
    assert!(json.get("ja4s").is_none() && json.get("ja4h").is_none() && json.get("ja4x").is_none());

    // 2) Masked IP when requested.
    let tcp2 = TcpStream::connect(server.listen_addr).await.unwrap();
    let mut tls2 = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp2)
        .await
        .unwrap();
    tls2.write_all(b"GET /v1/fp?echo_ip=masked HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut resp2 = Vec::new();
    tls2.read_to_end(&mut resp2).await.unwrap();
    let body2 = resp2.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let json2: serde_json::Value = serde_json::from_slice(&resp2[body2..]).unwrap();
    assert_eq!(json2["client_ip"].as_str(), Some("127.0.0.0/24"));

    // 3) Unauthorized /v1/down returns 404.
    let tcp3 = TcpStream::connect(server.listen_addr).await.unwrap();
    let mut tls3 = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp3)
        .await
        .unwrap();
    tls3.write_all(b"GET /v1/down?bytes=1024 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut resp3 = String::new();
    tls3.read_to_string(&mut resp3).await.unwrap();
    assert!(resp3.starts_with("HTTP/1.1 404"), "expected 404, got: {resp3}");

    // 4) /v1/ws-echo over ALPN http/1.1 echoes text frames cleanly.
    let tcp4 = TcpStream::connect(server.listen_addr).await.unwrap();
    let tls4 = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp4)
        .await
        .unwrap();
    let (mut ws, _) =
        tokio_tungstenite::client_async("wss://localhost/v1/ws-echo", tls4)
            .await
            .unwrap();
    ws.send(tokio_tungstenite::tungstenite::Message::Text("hello-xo-ws".into()))
        .await
        .unwrap();
    let echoed = ws.next().await.unwrap().unwrap();
    assert_eq!(echoed.into_text().unwrap(), "hello-xo-ws");
    let _ = ws.close(None).await;

    shutdown.cancel();
}

struct FragmentWriter {
    inner: TcpStream,
    chunk: usize,
}

impl tokio::io::AsyncRead for FragmentWriter {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for FragmentWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let take = buf.len().min(self.chunk);
        std::pin::Pin::new(&mut self.inner).poll_write(cx, &buf[..take])
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn h2_client_verifies_akamai_1_5mib_down_2mib_up_rst_abort_and_ws_reject() {
    let (certs, key) = make_test_cert();
    let acceptor = build_tls_acceptor_from_der(certs, key).unwrap();
    let shutdown = CancellationToken::new();
    let server = start_echod_server(
        base_config(XoProxyProtocolMode::Off, XoStunMode::Off),
        acceptor,
        shutdown.clone(),
    )
    .await
    .unwrap();
    let connector = make_client_connector(vec![b"h2".to_vec()]);

    // Helper closure to open a fresh H2 connection.
    let open_h2 = || async {
        let tcp = TcpStream::connect(server.listen_addr).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (send_req, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        send_req.ready().await.unwrap()
    };

    // 1) /v1/fp over H2 returns Akamai string, settings, pseudo_order, and browser diffs.
    {
        let mut client = open_h2().await;
        let req = http::Request::builder()
            .method("GET")
            .uri("https://localhost/v1/fp")
            .body(())
            .unwrap();
        let (resp_fut, _) = client.send_request(req, true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let c = chunk.unwrap();
            let _ = body.flow_control().release_capacity(c.len());
            data.extend_from_slice(&c);
        }
        let v: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert_eq!(v["alpn"].as_str(), Some("h2"));
        assert!(v["h2"]["akamai"].as_str().unwrap().contains('|'));
        assert!(v["h2"]["diffs"]["chrome"].is_array());
    }

    // 2) /v1/down > 1 MiB (1.5 MiB) forcing multi-round WINDOW_UPDATE across stream 0 & stream window.
    {
        let down_len = 1_572_864usize;
        let tok = mint_xo_token(TEST_SECRET, "GET", "/v1/down").unwrap();
        let mut client = open_h2().await;
        let req = http::Request::builder()
            .method("GET")
            .uri(format!("https://localhost/v1/down?bytes={down_len}"))
            .header("x-xo-token", tok)
            .body(())
            .unwrap();
        let (resp_fut, _) = client.send_request(req, true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        let mut total = 0usize;
        let mut non_zero = 0usize;
        while let Some(chunk) = body.data().await {
            let c = chunk.unwrap();
            total += c.len();
            non_zero += c.iter().filter(|&&b| b != 0).count();
            let _ = body.flow_control().release_capacity(c.len());
        }
        assert_eq!(total, down_len);
        assert!(non_zero > down_len / 2);
    }

    // 3) /v1/up 2 MiB exercising dual WINDOW_UPDATE (stream 0 + stream ID) with checked arithmetic.
    {
        let up_len = 2 * 1024 * 1024usize;
        let tok = mint_xo_token(TEST_SECRET, "POST", "/v1/up").unwrap();
        let mut client = open_h2().await;
        let req = http::Request::builder()
            .method("POST")
            .uri("https://localhost/v1/up")
            .header("x-xo-token", tok)
            .body(())
            .unwrap();
        let (resp_fut, mut send_stream) = client.send_request(req, false).unwrap();

        let send_task = tokio::spawn(async move {
            let chunk = vec![0x5au8; 32 * 1024];
            let mut rem = up_len;
            while rem > 0 {
                let take = rem.min(chunk.len());
                send_stream.reserve_capacity(take);
                while send_stream.capacity() == 0 {
                    let cap = futures_util::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                        .await
                        .unwrap()
                        .unwrap();
                    if cap > 0 {
                        break;
                    }
                }
                let actual = take.min(send_stream.capacity());
                rem -= actual;
                send_stream
                    .send_data(Bytes::copy_from_slice(&chunk[..actual]), rem == 0)
                    .unwrap();
            }
        });

        let resp = tokio::time::timeout(Duration::from_secs(10), resp_fut)
            .await
            .unwrap()
            .unwrap();
        send_task.await.unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        let mut data = Vec::new();
        while let Some(c) = body.data().await {
            let bytes = c.unwrap();
            let _ = body.flow_control().release_capacity(bytes.len());
            data.extend_from_slice(&bytes);
        }
        let v: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert_eq!(v["received_bytes"].as_u64(), Some(up_len as u64));
    }

    // 4) Mid-stream RST_STREAM cancels /v1/down and releases concurrency semaphore permit immediately!
    {
        let tok = mint_xo_token(TEST_SECRET, "GET", "/v1/down").unwrap();
        let mut client = open_h2().await;
        let req = http::Request::builder()
            .method("GET")
            .uri("https://localhost/v1/down?bytes=8388608")
            .header("x-xo-token", tok)
            .body(())
            .unwrap();
        let (resp_fut, mut send_stream) = client.send_request(req, true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        let first = body.data().await.unwrap().unwrap();
        assert!(!first.is_empty());
        // Drop body & send explicit RST_STREAM.
        send_stream.send_reset(h2::Reason::CANCEL);
        drop(body);
        drop(client);

        // Give the server task a moment to process RST_STREAM and drop permit.
        let mut restored = false;
        for _ in 0..40 {
            if server.auth.available_speed_slots() == 2 {
                restored = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(restored, "concurrency semaphore permit was not released after RST_STREAM");
    }

    // 5) /v1/ws-echo over H2 must be rejected (strictly ALPN http/1.1 only).
    {
        let mut client = open_h2().await;
        let req = http::Request::builder()
            .method("GET")
            .uri("https://localhost/v1/ws-echo")
            .body(())
            .unwrap();
        let (resp_fut, _) = client.send_request(req, true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), 400);
    }

    shutdown.cancel();
}

#[tokio::test]
async fn stun_single_ip_omits_other_addr_and_two_node_peer_collaborates() {
    let (certs, key) = make_test_cert();
    let acceptor = build_tls_acceptor_from_der(certs, key).unwrap();
    let shutdown = CancellationToken::new();

    // 1) single_ip_partial MUST omit OTHER-ADDRESS (honest degradation).
    let single = start_echod_server(
        base_config(XoProxyProtocolMode::Off, XoStunMode::SingleIpPartial),
        acceptor.clone(),
        shutdown.clone(),
    )
    .await
    .unwrap();
    let st = single.stun.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tx_id = [1u8; 12];
    let req = encode_stun_request(tx_id, false, false, None);
    client.send_to(&req, st.primary_addr).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, st.primary_addr);
    let resp = decode_stun_response(&buf[..n]).unwrap();
    assert_eq!(resp.tx_id, tx_id);
    assert!(resp.other_address.is_none(), "single_ip_partial must NEVER emit OTHER-ADDRESS");
    assert_eq!(resp.xor_mapped, Some(client.local_addr().unwrap()));

    // Change-Port works from alt_port_addr.
    let req_cp = encode_stun_request([2u8; 12], false, true, None);
    client.send_to(&req_cp, st.primary_addr).await.unwrap();
    let (n2, from2) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from2, st.alt_port_addr);
    let _ = decode_stun_response(&buf[..n2]).unwrap();

    // 2) two_node_peer: secondary node replies from its own real socket via HMAC control channel.
    let mut node_b_cfg = base_config(XoProxyProtocolMode::Off, XoStunMode::SingleIpPartial);
    node_b_cfg.stun_primary = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0);
    node_b_cfg.stun_ctrl_listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    let node_b = start_echod_server(node_b_cfg, acceptor.clone(), shutdown.clone())
        .await
        .unwrap();
    let b_stun = node_b.stun.unwrap();

    let mut node_a_cfg = base_config(XoProxyProtocolMode::Off, XoStunMode::TwoNodePeer);
    node_a_cfg.stun_peer_ctrl = b_stun.ctrl_addr;
    node_a_cfg.stun_peer_other = Some(b_stun.primary_addr);
    let node_a = start_echod_server(node_a_cfg, acceptor, shutdown.clone())
        .await
        .unwrap();
    let a_stun = node_a.stun.unwrap();

    let tx3 = [3u8; 12];
    let req_ci = encode_stun_request(tx3, true, false, None);
    client.send_to(&req_ci, a_stun.primary_addr).await.unwrap();
    let (n3, from3) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from3, b_stun.primary_addr, "CHANGE-IP must originate from peer B's real socket");
    let resp3 = decode_stun_response(&buf[..n3]).unwrap();
    assert_eq!(resp3.tx_id, tx3);
    assert_eq!(resp3.other_address, Some(b_stun.primary_addr));

    // Malformed STUN request roundtrip & keepalive cap check.
    assert!(decode_stun_request(&[0u8; 8]).is_err());
    let ka_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    assert!(spawn_keepalive_probe(Arc::clone(&ka_sock), client.local_addr().unwrap(), b"ka".to_vec(), 181, 180).is_err());
    assert!(spawn_keepalive_probe(ka_sock, client.local_addr().unwrap(), b"ka".to_vec(), 0, 180).is_ok());
    let (kn, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..kn], b"ka");

    // 3) dual_ip_local (127.0.0.1 + 127.0.0.2 if OS allows binding 127.0.0.2).
    if UdpSocket::bind("127.0.0.2:0").await.is_ok() {
        let mut dual_cfg = base_config(XoProxyProtocolMode::Off, XoStunMode::DualIpLocal);
        dual_cfg.stun_primary = SocketAddr::from(([127, 0, 0, 1], 0));
        dual_cfg.stun_secondary_ip = Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
        // Pick explicit ephemeral free ports so primary and secondary share port numbers.
        let p_probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port1 = p_probe.local_addr().unwrap().port();
        let p_probe2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port2 = p_probe2.local_addr().unwrap().port();
        drop(p_probe);
        drop(p_probe2);
        dual_cfg.stun_primary = SocketAddr::from(([127, 0, 0, 1], port1));
        dual_cfg.stun_alt_port = port2;
        if let Ok(dual) = start_echod_server(dual_cfg, acceptor_for_dual(), shutdown.clone()).await {
            let ds = dual.stun.unwrap();
            let req_d = encode_stun_request([4u8; 12], true, true, None);
            client.send_to(&req_d, ds.primary_addr).await.unwrap();
            let (nd, from_d) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from_d, ds.secondary_alt_addr.unwrap());
            let resp_d = decode_stun_response(&buf[..nd]).unwrap();
            assert_eq!(resp_d.other_address, ds.secondary_alt_addr);
        }
    }

    shutdown.cancel();
}

fn acceptor_for_dual() -> tokio_rustls::TlsAcceptor {
    let (certs, key) = make_test_cert();
    build_tls_acceptor_from_der(certs, key).unwrap()
}
