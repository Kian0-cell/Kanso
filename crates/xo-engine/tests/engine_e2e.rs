#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use xo_core::{XoBuiltinAction, XoProfileIR, XoRunMode};
use xo_dns::{XoDnsConfig, XoDnsResolver};
use xo_engine::{XoEngine, XoEngineConfig, XoReloadClosePolicy, XoRuntimeSnapshot};
use xo_proto::inbound::socks5::{decode_socks5_udp_packet, encode_socks5_udp_packet};
use xo_proto::outbound::{XoDirectOutbound, XoRejectOutbound};
use xo_proto::XoTargetAddr;
use xo_router::XoCompiledRules;
use xo_sub::{XoCompileOptions, compile_runtime_artifacts, merge_overrides, parse_rule_line};

fn compile_rules(lines: &[&str], compile_gen: u64) -> Arc<XoCompiledRules> {
    let mut profile = XoProfileIR::default();
    for l in lines {
        profile.rules.push(parse_rule_line(l).unwrap());
    }
    let merged = merge_overrides(&profile, &[]);
    let artifacts = compile_runtime_artifacts(
        &merged,
        &XoCompileOptions {
            compile_gen,
            low_mem: false,
            lint_issues: vec![],
        },
    )
    .unwrap();
    Arc::new(XoCompiledRules::from_bytes_owned(artifacts.runtime_bytes).unwrap())
}

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> (TcpStream, u8) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    s.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00];
    XoTargetAddr::from_socket_addr(target)
        .encode_socks5(&mut req)
        .unwrap();
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    (s, rep[1])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_http_1mib_echo_udp_associate_and_reject_stats() {
    let echo_tcp = spawn_tcp_echo().await;
    let echo_udp = spawn_udp_echo().await;

    let rules = compile_rules(
        &[
            "DOMAIN,blocked.local,REJECT",
            "FINAL,DIRECT",
        ],
        1,
    );
    let dns = Arc::new(XoDnsResolver::new(XoDnsConfig::default()).unwrap());
    let snap = Arc::new(XoRuntimeSnapshot::new(
        1,
        XoRunMode::Rule,
        rules,
        dns,
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject)),
    ));
    let engine = XoEngine::new(
        XoEngineConfig {
            socks_listen: Some("127.0.0.1:0".parse().unwrap()),
            http_listen: Some("127.0.0.1:0".parse().unwrap()),
            ..XoEngineConfig::default()
        },
        snap,
    );
    let (socks_addr, http_addr) = engine.start_listeners().await.unwrap();
    let socks_addr = socks_addr.unwrap();
    let http_addr = http_addr.unwrap();

    // 1. SOCKS5 CONNECT 1 MiB echo
    let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| (i % 251) as u8).collect();
    let (s5, rep) = socks5_connect(socks_addr, echo_tcp).await;
    assert_eq!(rep, 0x00);
    let p_send = payload.clone();
    let writer = tokio::spawn(async move {
        let (mut rd, mut wr) = s5.into_split();
        let w = tokio::spawn(async move {
            wr.write_all(&p_send).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let mut received = Vec::with_capacity(1024 * 1024);
        rd.read_to_end(&mut received).await.unwrap();
        w.await.unwrap();
        received
    });
    let got_s5 = writer.await.unwrap();
    assert_eq!(got_s5, payload);

    // 2. HTTP CONNECT 1 MiB echo
    let mut h = TcpStream::connect(http_addr).await.unwrap();
    let req = format!("CONNECT {echo_tcp} HTTP/1.1\r\nHost: {echo_tcp}\r\n\r\n");
    h.write_all(req.as_bytes()).await.unwrap();
    let mut hresp = [0u8; 64];
    let n = h.read(&mut hresp).await.unwrap();
    assert!(std::str::from_utf8(&hresp[..n]).unwrap().contains("200 Connection Established"));
    let (mut hrd, mut hwr) = h.into_split();
    let p_http = payload.clone();
    let hw = tokio::spawn(async move {
        hwr.write_all(&p_http).await.unwrap();
        hwr.shutdown().await.unwrap();
    });
    let mut got_http = Vec::with_capacity(1024 * 1024);
    hrd.read_to_end(&mut got_http).await.unwrap();
    hw.await.unwrap();
    assert_eq!(got_http, payload);

    // 3. SOCKS5 UDP ASSOCIATE
    let mut ctrl = TcpStream::connect(socks_addr).await.unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut gr = [0u8; 2];
    ctrl.read_exact(&mut gr).await.unwrap();
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut rep_udp = [0u8; 10];
    ctrl.read_exact(&mut rep_udp).await.unwrap();
    assert_eq!(rep_udp[1], 0x00);
    let bnd_port = u16::from_be_bytes([rep_udp[8], rep_udp[9]]);
    let bnd_addr: SocketAddr = format!("127.0.0.1:{bnd_port}").parse().unwrap();

    let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dgram = encode_socks5_udp_packet(&XoTargetAddr::from_socket_addr(echo_udp), b"hello-udp")
        .unwrap();
    cli_udp.send_to(&dgram, bnd_addr).await.unwrap();
    let mut rbuf = [0u8; 512];
    let (rn, _) = tokio::time::timeout(Duration::from_secs(2), cli_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let decoded = decode_socks5_udp_packet(&rbuf[..rn]).unwrap().unwrap();
    assert_eq!(decoded.payload, b"hello-udp");
    assert_eq!(decoded.addr, XoTargetAddr::from_socket_addr(echo_udp));

    // 4. Reject domain increments blocked_count
    let mut rj = TcpStream::connect(http_addr).await.unwrap();
    rj.write_all(b"CONNECT blocked.local:443 HTTP/1.1\r\nHost: blocked.local:443\r\n\r\n")
        .await
        .unwrap();
    let mut rj_resp = [0u8; 64];
    let rn = rj.read(&mut rj_resp).await.unwrap();
    assert!(std::str::from_utf8(&rj_resp[..rn]).unwrap().contains("403 Forbidden"));

    let stats_snap = engine.stats().snapshot();
    assert!(stats_snap.iter().any(|b| b.blocked_count >= 1));

    engine.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn atomic_hot_reload_keep_existing_and_close_matching_zero_gen_skew() {
    let echo_tcp = spawn_tcp_echo().await;
    let rules_g1 = compile_rules(&["FINAL,DIRECT"], 1);
    let rules_g2 = compile_rules(&["IP-CIDR,127.0.0.1/32,REJECT,no-resolve", "FINAL,DIRECT"], 2);
    let rules_g3 = compile_rules(&["FINAL,DIRECT"], 3);

    let dns = Arc::new(XoDnsResolver::new(XoDnsConfig::default()).unwrap());
    let snap1 = Arc::new(XoRuntimeSnapshot::new(
        1,
        XoRunMode::Rule,
        rules_g1,
        Arc::clone(&dns),
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject)),
    ));
    let engine = XoEngine::new(
        XoEngineConfig {
            socks_listen: Some("127.0.0.1:0".parse().unwrap()),
            http_listen: None,
            ..XoEngineConfig::default()
        },
        snap1,
    );
    let (socks_addr, _) = engine.start_listeners().await.unwrap();
    let socks_addr = socks_addr.unwrap();

    // Open long-lived connection on gen=1
    let (mut long_conn, rep) = socks5_connect(socks_addr, echo_tcp).await;
    assert_eq!(rep, 0x00);
    long_conn.write_all(b"ping1").await.unwrap();
    let mut b1 = [0u8; 5];
    long_conn.read_exact(&mut b1).await.unwrap();
    assert_eq!(&b1, b"ping1");

    // Verify real-time in-flight counters & active connection registry BEFORE close!
    let (live_up, live_down) = engine.live_bytes();
    assert!(live_up >= 5 && live_down >= 5);
    let active_list = engine.active_conn_snapshots(16);
    assert_eq!(active_list.len(), 1);
    assert_eq!(active_list[0].compile_gen, 1);
    assert!(active_list[0].bytes_up >= 5 && active_list[0].bytes_down >= 5);

    // Hot-reload gen 1 -> 2 (KeepExisting): old stream MUST survive, new conn MUST be rejected!
    let snap2 = Arc::new(XoRuntimeSnapshot::new(
        2,
        XoRunMode::Rule,
        rules_g2,
        Arc::clone(&dns),
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject)),
    ));
    assert_eq!(engine.reload(snap2, XoReloadClosePolicy::KeepExisting).unwrap(), 1);
    assert_eq!(engine.active_gen(), 2);

    // Existing gen=1 connection keeps echoing!
    long_conn.write_all(b"still").await.unwrap();
    let mut b2 = [0u8; 5];
    long_conn.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"still");

    // New connection hits gen=2 REJECT
    let (_, rep_new) = socks5_connect(socks_addr, echo_tcp).await;
    assert_eq!(rep_new, 0x02);

    // Close old gen=1 connection cleanly and verify X-Ray recorded exact compile_gen=1 & compile_gen=2
    drop(long_conn);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let events = engine.xray().snapshot();
    assert!(events.iter().any(|e| e.compile_gen == 1));
    assert!(events.iter().any(|e| e.compile_gen == 2 && e.action == "REJECT"));

    // Reject stale generation reload (gen 2 -> 2)
    let bad_gen = Arc::new(XoRuntimeSnapshot::new(
        2,
        XoRunMode::Rule,
        compile_rules(&["FINAL,DIRECT"], 2),
        Arc::clone(&dns),
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject)),
    ));
    assert_eq!(
        engine.reload(bad_gen, XoReloadClosePolicy::KeepExisting).unwrap_err().code(),
        "XO_RELOAD_REJECTED"
    );

    // Test CloseMatching cancels active gen=2 -> 3
    let snap3 = Arc::new(XoRuntimeSnapshot::new(
        3,
        XoRunMode::Rule,
        rules_g3,
        dns,
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoDirectOutbound::new("DIRECT")),
        Arc::new(XoRejectOutbound::new(XoBuiltinAction::Reject)),
    ));
    assert_eq!(engine.reload(snap3, XoReloadClosePolicy::CloseMatching).unwrap(), 2);
    assert_eq!(engine.active_gen(), 3);

    engine.shutdown();
}
