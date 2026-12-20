#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use etherparse::{IpNumber, Ipv6Header, PacketBuilder};
use smoltcp::iface::{Config as SmolConfig, Interface, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use xo_core::{TUN_MAX_IPV6_EXT_HEADERS, XoBuiltinAction, XoError, XoPlatform, XoRunMode};
use xo_dns::{XoDnsConfig, XoDnsResolver, XoQueryType};
use xo_engine::{XoRuntimeSnapshot, XoStatsAggregator, XoXRayRing};
use xo_proto::outbound::{XoDirectOutbound, XoRejectOutbound};
use xo_proto::{XoBoxFuture, XoTargetAddr, XoUdpRelay};
use xo_router::XoCompiledRules;
use xo_sub::{XoCompileOptions, compile_runtime_artifacts, merge_overrides, parse_clash_yaml};
use xo_tun::{
    XoL4Packet, XoPacketPool, XoSmoltcpStack, XoTcpStack, XoTunConfig, XoTunRouterBridge,
    XoTunRunner, XoUdpNatKey, XoUdpNatTable, build_icmpv4_echo_reply, build_icmpv4_frag_needed,
    build_icmpv6_echo_reply, build_icmpv6_packet_too_big, build_udp_packet, memory_tun_pair,
    parse_dns_query_packet, parse_ip_packet, validate_wintun_ring_capacity,
};

#[test]
fn wintun_ring_validator_checks_power_of_two_and_bounds() {
    assert_eq!(validate_wintun_ring_capacity(0x20_000).unwrap(), 0x20_000);
    assert_eq!(validate_wintun_ring_capacity(0x40_0000).unwrap(), 0x40_0000);
    assert_eq!(
        validate_wintun_ring_capacity(0x400_0000).unwrap(),
        0x400_0000
    );
    assert!(validate_wintun_ring_capacity(0).is_err());
    assert!(validate_wintun_ring_capacity(0x10_000).is_err());
    assert!(validate_wintun_ring_capacity(0x30_000).is_err()); // not power of two
    assert!(validate_wintun_ring_capacity(0x800_0000).is_err()); // exceeds 64 MiB
}

#[test]
fn parser_rejects_malformed_and_deep_ipv6_ext_headers() {
    assert!(parse_ip_packet(&[]).is_err());
    assert!(parse_ip_packet(&[0x50; 20]).is_err()); // bad IP version
    assert!(parse_ip_packet(&[0x45, 0x00, 0x00, 0x04]).is_err()); // truncated IPv4

    // Build an IPv6 packet with TUN_MAX_IPV6_EXT_HEADERS + 2 chained Hop-by-Hop headers.
    let chain = TUN_MAX_IPV6_EXT_HEADERS + 2;
    let payload_len = (chain * 8) as u16;
    let hdr = Ipv6Header {
        traffic_class: 0,
        flow_label: etherparse::Ipv6FlowLabel::ZERO,
        payload_length: payload_len,
        next_header: IpNumber::IPV6_HEADER_HOP_BY_HOP,
        hop_limit: 64,
        source: Ipv6Addr::LOCALHOST.octets(),
        destination: Ipv6Addr::LOCALHOST.octets(),
    };
    let mut pkt = Vec::new();
    hdr.write(&mut pkt).unwrap();
    for i in 0..chain {
        let next = if i + 1 == chain {
            IpNumber::UDP.0
        } else {
            IpNumber::IPV6_HEADER_HOP_BY_HOP.0
        };
        pkt.push(next);
        pkt.push(0); // 8 bytes total
        pkt.extend_from_slice(&[0u8; 6]);
    }
    let err = parse_ip_packet(&pkt).unwrap_err();
    assert_eq!(err.code(), "XO_TUN_MALFORMED_PACKET");

    // Truncated IPv6 extension length claiming 256 bytes inside 8-byte buffer.
    let mut bad = Vec::new();
    let hdr2 = Ipv6Header {
        traffic_class: 0,
        flow_label: etherparse::Ipv6FlowLabel::ZERO,
        payload_length: 8,
        next_header: IpNumber::IPV6_HEADER_HOP_BY_HOP,
        hop_limit: 64,
        source: Ipv6Addr::LOCALHOST.octets(),
        destination: Ipv6Addr::LOCALHOST.octets(),
    };
    hdr2.write(&mut bad).unwrap();
    bad.extend_from_slice(&[IpNumber::UDP.0, 31, 0, 0, 0, 0, 0, 0]);
    assert!(parse_ip_packet(&bad).is_err());
}

#[test]
fn icmp_and_ptb_builders_produce_valid_packets() {
    let r4 = build_icmpv4_echo_reply(
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(198, 18, 0, 2),
        0x1234,
        7,
        b"ping!",
    )
    .unwrap();
    assert_eq!(r4[0] >> 4, 4);
    assert_eq!(r4[20], 0); // Echo Reply type

    let r6 = build_icmpv6_echo_reply(
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
        0xabcd,
        9,
        b"ping6",
    )
    .unwrap();
    assert_eq!(r6[0] >> 4, 6);
    assert_eq!(r6[40], 129); // ICMPv6 Echo Reply type

    let ptb4 = build_icmpv4_frag_needed(
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(198, 18, 0, 2),
        1400,
        &r4,
    )
    .unwrap();
    assert_eq!(ptb4[20], 3);
    assert_eq!(ptb4[21], 4);

    let ptb6 = build_icmpv6_packet_too_big(
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
        1280,
        &r6,
    )
    .unwrap();
    assert_eq!(ptb6[40], 2);
}

#[test]
fn ios_low_mem_quota_profile_tightens_tun_limits() {
    let low = XoTunConfig::low_mem();
    assert!(low.validate().is_ok());
    assert_eq!(low.max_tcp_conns, 256);
    assert_eq!(low.max_udp_sessions, 512);
    assert_eq!(low.tcp_rx_buf_bytes, 32 * 1024);
    assert_eq!(low.pool_max_buffers, 128);
    if cfg!(feature = "ios-low-mem") {
        let def = XoTunConfig::default();
        assert_eq!(def.max_tcp_conns, 256);
        assert_eq!(def.max_udp_sessions, 512);
    }
}

/// Minimal test `Device` representing the client end of a virtual L3 link.
struct ClientVirtDev {
    rx: Vec<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

struct ClientRx(Vec<u8>);
impl RxToken for ClientRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct ClientTx<'a>(&'a mut Vec<Vec<u8>>);
impl<'a> TxToken for ClientTx<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push(buf);
        res
    }
}

impl Device for ClientVirtDev {
    type RxToken<'a> = ClientRx;
    type TxToken<'a> = ClientTx<'a>;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx.is_empty() {
            return None;
        }
        let pkt = self.rx.remove(0);
        Some((ClientRx(pkt), ClientTx(&mut self.tx)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ClientTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1420;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

#[tokio::test]
async fn smoltcp_virtual_tun_transfers_2mib_tcp_echo_with_half_close() {
    const TOTAL_BYTES: usize = 2 * 1024 * 1024;
    let payload: Vec<u8> = (0..TOTAL_BYTES).map(|i| (i.wrapping_mul(31) as u8) ^ 0x5a).collect();

    let cfg = XoTunConfig {
        enable_ipv6: false,
        tcp_rx_buf_bytes: 32 * 1024,
        tcp_tx_buf_bytes: 32 * 1024,
        ..XoTunConfig::default()
    };
    let pool = XoPacketPool::new(cfg.mtu, 256);
    let mut stack = XoSmoltcpStack::new(cfg, pool).unwrap();

    // Idle stack should NOT demand 1ms busy-polling.
    assert!(stack.next_poll_delay_ms(0).is_none());

    let mut cdev = ClientVirtDev {
        rx: Vec::new(),
        tx: Vec::new(),
    };
    let mut c_iface = Interface::new(
        SmolConfig::new(HardwareAddress::Ip),
        &mut cdev,
        SmolInstant::from_millis(0),
    );
    c_iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24)).unwrap();
    });
    c_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1))
        .unwrap();

    let mut c_sockets = SocketSet::new(Vec::new());
    let c_sock = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
        TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
    );
    let c_handle = c_sockets.add(c_sock);
    c_sockets
        .get_mut::<TcpSocket>(c_handle)
        .connect(
            c_iface.context(),
            IpEndpoint::new(IpAddress::v4(203, 0, 113, 42), 8080),
            (IpAddress::v4(10, 0, 0, 2), 51234),
        )
        .unwrap();

    let mut sent = 0usize;
    let mut recvd = Vec::with_capacity(TOTAL_BYTES);
    let mut server_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut egress = Vec::new();
    let mut closed_client = false;
    for now_ms in 0u64..200_000 {
        let now = SmolInstant::from_millis(now_ms as i64);
        let _ = c_iface.poll(now, &mut cdev, &mut c_sockets);

        for pkt in cdev.tx.drain(..) {
            let _ = stack.ingest_ip_packet(&pkt, now_ms).unwrap();
        }

        if let Some(accepted) = stack.accept_stream() {
            let mut s = accepted.stream;
            server_task = Some(tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    let n = s.read(&mut buf).await.unwrap();
                    if n == 0 {
                        let _ = s.shutdown().await;
                        break;
                    }
                    s.write_all(&buf[..n]).await.unwrap();
                }
            }));
        }

        stack.poll_egress(&mut egress, 64, now_ms);
        for pkt in egress.drain(..) {
            cdev.rx.push(pkt.into_vec());
        }

        let sock = c_sockets.get_mut::<TcpSocket>(c_handle);
        if sent < TOTAL_BYTES && sock.can_send() {
            let end = (sent + 16 * 1024).min(TOTAL_BYTES);
            let n = sock.send_slice(&payload[sent..end]).unwrap();
            sent += n;
        }
        if sent == TOTAL_BYTES && !closed_client && sock.may_send() {
            sock.close();
            closed_client = true;
        }
        if sock.can_recv() {
            let mut tmp = [0u8; 16 * 1024];
            if let Ok(n) = sock.recv_slice(&mut tmp) {
                recvd.extend_from_slice(&tmp[..n]);
            }
        }
        if recvd.len() == TOTAL_BYTES {
            break;
        }

        // Yield cooperatively so the async echo task drains/writes its buffers.
        tokio::task::yield_now().await;
    }

    assert_eq!(sent, TOTAL_BYTES);
    assert_eq!(recvd.len(), TOTAL_BYTES);
    assert_eq!(recvd, payload);
    if let Some(h) = server_task {
        h.await.unwrap();
    }
    assert_eq!(stack.stats().accepted_total, 1);
}

struct MockFullConeRelay {
    sent_count: Arc<AtomicUsize>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
}

impl XoUdpRelay for MockFullConeRelay {
    fn send_to<'a>(&'a self, _payload: &'a [u8], _dst: &'a XoTargetAddr) -> XoBoxFuture<'a, Result<(), XoError>> {
        Box::pin(async move {
            self.sent_count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> XoBoxFuture<'a, Result<(usize, XoTargetAddr), XoError>> {
        Box::pin(async move {
            let mut guard = self.rx.lock().await;
            match guard.recv().await {
                Some((src, data)) => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok((n, XoTargetAddr::from_socket_addr(src)))
                }
                None => Err(XoError::Io("mock relay closed".into())),
            }
        })
    }
}

#[tokio::test]
async fn udp_nat_enforces_rfc4787_eim_eif_hairpin_and_pressure_eviction() {
    let cfg = XoTunConfig {
        max_udp_sessions: 4,
        udp_hairpinning: true,
        ..XoTunConfig::default()
    };
    let mut nat = XoUdpNatTable::new(cfg);

    let created = Arc::new(AtomicUsize::new(0));
    let sent_a = Arc::new(AtomicUsize::new(0));
    let (inject_tx, inject_rx) = mpsc::channel(8);
    let inject_rx_slot = Arc::new(std::sync::Mutex::new(Some(inject_rx)));

    let client_a: SocketAddr = "10.0.0.2:40001".parse().unwrap();
    let dest_1: SocketAddr = "1.1.1.1:5353".parse().unwrap();
    let dest_2: SocketAddr = "8.8.4.4:9999".parse().unwrap();
    let unseen_remote_3: SocketAddr = "198.51.100.77:12345".parse().unwrap();

    // First send creates relay #1.
    let c1 = Arc::clone(&created);
    let sa1 = Arc::clone(&sent_a);
    let rx_slot = Arc::clone(&inject_rx_slot);
    let hp = nat
        .send_packet(client_a, dest_1, b"hello1", |_, _| {
            c1.fetch_add(1, Ordering::Relaxed);
            let sa = Arc::clone(&sa1);
            let rx = rx_slot.lock().unwrap().take().unwrap();
            async move {
                Ok(Arc::new(MockFullConeRelay {
                    sent_count: sa,
                    rx: tokio::sync::Mutex::new(rx),
                }) as Arc<dyn XoUdpRelay>)
            }
        })
        .await
        .unwrap();
    assert!(hp.is_none());

    // EIM: same (src_ip, src_port) to a DIFFERENT destination MUST reuse relay #1!
    let c2 = Arc::clone(&created);
    let hp2 = nat
        .send_packet(client_a, dest_2, b"hello2", |_, _| {
            c2.fetch_add(1, Ordering::Relaxed);
            async move { Err(XoError::TransportError("must not create second relay".into())) }
        })
        .await
        .unwrap();
    assert!(hp2.is_none());
    assert_eq!(created.load(Ordering::Relaxed), 1);
    assert_eq!(sent_a.load(Ordering::Relaxed), 2);

    // EIF: reply from an UNSEEN remote_3 must be delivered verbatim to client_a!
    inject_tx
        .send((unseen_remote_3, b"eif-reply".to_vec()))
        .await
        .unwrap();
    let ret_pkt = tokio::time::timeout(Duration::from_secs(2), nat.recv_return())
        .await
        .unwrap()
        .unwrap();
    let parsed = parse_ip_packet(&ret_pkt).unwrap();
    match parsed.l4 {
        XoL4Packet::Udp { src, dst, payload } => {
            assert_eq!(src, unseen_remote_3);
            assert_eq!(dst, client_a);
            assert_eq!(payload, b"eif-reply");
        }
        other => panic!("expected UDP reply, got {other:?}"),
    }

    // Create client_b mapping, then verify Hairpinning between client_b -> client_a!
    let client_b: SocketAddr = "10.0.0.3:40002".parse().unwrap();
    let (_b_tx, b_rx) = mpsc::channel(4);
    let _ = nat
        .send_packet(client_b, dest_1, b"single-pkt", |_, _| {
            let sa = Arc::new(AtomicUsize::new(0));
            async move {
                Ok(Arc::new(MockFullConeRelay {
                    sent_count: sa,
                    rx: tokio::sync::Mutex::new(b_rx),
                }) as Arc<dyn XoUdpRelay>)
            }
        })
        .await
        .unwrap();

    let hairpinned = nat
        .send_packet(client_b, client_a, b"hairpin-msg", |_, _| async move {
            Err(XoError::TransportError("hairpin must bypass relay".into()))
        })
        .await
        .unwrap()
        .expect("expected hairpinned packet");
    let parsed_hp = parse_ip_packet(&hairpinned).unwrap();
    match parsed_hp.l4 {
        XoL4Packet::Udp { src, dst, payload } => {
            assert_eq!(src, client_b);
            assert_eq!(dst, client_a);
            assert_eq!(payload, b"hairpin-msg");
        }
        other => panic!("expected hairpinned UDP, got {other:?}"),
    }

    // Pressure eviction: client_b has fewer packets (wait: add a DNS-short 1-packet client_c)
    // Add client_c targeting port 53 (is_dns_short = true, 1 packet).
    let client_c: SocketAddr = "10.0.0.4:40003".parse().unwrap();
    let dns_dst: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let (_c_tx, c_rx) = mpsc::channel(4);
    let _ = nat
        .send_packet(client_c, dns_dst, b"dns-one", |_, _| {
            let sa = Arc::new(AtomicUsize::new(0));
            async move {
                Ok(Arc::new(MockFullConeRelay {
                    sent_count: sa,
                    rx: tokio::sync::Mutex::new(c_rx),
                }) as Arc<dyn XoUdpRelay>)
            }
        })
        .await
        .unwrap();

    assert_eq!(nat.len(), 3);
    assert_eq!(nat.evict_pressure(1), 1);
    assert!(!nat.contains_key(&XoUdpNatKey::from_src(client_c)));
    assert!(nat.contains_key(&XoUdpNatKey::from_src(client_a)));
}

#[tokio::test]
async fn runner_handles_icmp_and_dns53_fake_ip_fast_path() {
    let dir = tempfile::tempdir().unwrap();
    let yaml = r#"
proxies: []
proxy-groups: []
rules:
  - MATCH,DIRECT
"#;
    let profile = parse_clash_yaml(yaml, &Default::default()).unwrap().profile;
    let merged = merge_overrides(&profile, &[]);
    let artifacts = compile_runtime_artifacts(
        &merged,
        &XoCompileOptions {
            compile_gen: 1,
            low_mem: false,
            lint_issues: Vec::new(),
        },
    )
    .unwrap();
    let _ = dir;
    let rules = Arc::new(XoCompiledRules::from_bytes_owned(artifacts.runtime_bytes).unwrap());
    let dns = Arc::new(XoDnsResolver::new(XoDnsConfig::default()).unwrap());
    let snap = Arc::new(XoRuntimeSnapshot::new(
        1,
        XoRunMode::Rule,
        rules,
        dns,
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoDirectOutbound::new("PROXY")),
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject)),
    ));
    let bridge = Arc::new(XoTunRouterBridge::new(
        Arc::new(ArcSwap::from(snap)),
        Arc::new(XoXRayRing::default()),
        Arc::new(XoStatsAggregator::new()),
        XoPlatform::Windows,
        Duration::from_secs(10),
        true,
    ));

    let cfg = XoTunConfig::default();
    let pool = XoPacketPool::new(cfg.mtu, 64);
    let stack = XoSmoltcpStack::new(cfg.clone(), pool).unwrap();
    let (stack_dev, mut app_dev) = memory_tun_pair(cfg.mtu, 32, false);
    let shutdown = CancellationToken::new();
    let mut runner = XoTunRunner::new(cfg, stack_dev, stack, bridge, shutdown.clone()).unwrap();

    let handle = tokio::spawn(async move { runner.run().await.unwrap() });

    // 1) Send ICMPv4 Echo Request and expect Echo Reply.
    let mut echo_req = Vec::new();
    PacketBuilder::ipv4([10, 0, 0, 2], [198, 18, 0, 1], 64)
        .icmpv4_echo_request(0x42, 1)
        .write(&mut echo_req, b"xo")
        .unwrap();
    app_dev
        .try_send(xo_tun::XoPacketBuf::from_vec(echo_req))
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), app_dev.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply[20], 0); // Echo Reply

    // 2) Send UDP/53 DNS query and expect instant Fake-IP response (198.18.x.x).
    let q = xo_dns::wire::encode_query(0x7788, "example.com", XoQueryType::A).unwrap();
    assert_eq!(
        parse_dns_query_packet(&q),
        Some((0x7788, "example.com".into(), XoQueryType::A))
    );
    let udp_q = build_udp_packet(
        "10.0.0.2:55555".parse().unwrap(),
        "198.18.0.1:53".parse().unwrap(),
        &q,
    )
    .unwrap();
    app_dev
        .try_send(xo_tun::XoPacketBuf::from_vec(udp_q))
        .unwrap();

    let dns_resp_pkt = tokio::time::timeout(Duration::from_secs(2), app_dev.recv())
        .await
        .unwrap()
        .unwrap();
    let parsed = parse_ip_packet(&dns_resp_pkt).unwrap();
    match parsed.l4 {
        XoL4Packet::Udp { src, dst, payload } => {
            assert_eq!(src, "198.18.0.1:53".parse().unwrap());
            assert_eq!(dst, "10.0.0.2:55555".parse().unwrap());
            let decoded = xo_dns::wire::decode_response(payload, Some(0x7788)).unwrap();
            assert_eq!(decoded.tx_id, 0x7788);
            assert_eq!(decoded.answers.len(), 1);
            match decoded.answers[0].ip {
                IpAddr::V4(v4) => assert_eq!(v4.octets()[0..2], [198, 18]),
                IpAddr::V6(_) => panic!("expected IPv4 Fake-IP"),
            }
        }
        other => panic!("expected DNS UDP reply, got {other:?}"),
    }

    shutdown.cancel();
    let stats = handle.await.unwrap();
    assert_eq!(stats.icmp_replies, 1);
    assert_eq!(stats.rx_packets, 2);
}
