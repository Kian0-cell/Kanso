#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use xo_dns::wire::{XoDnsRecord, XoQueryType, encode_response};
use xo_dns::{XoBootstrapIp, XoDnsConfig, XoDnsResolver, XoUpstreamSpec};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_udp_serve_stale_and_singleflight_coalesce_to_one_refresh() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_bg = Arc::clone(&hit_count);

    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = server.recv_from(&mut buf).await else {
                break;
            };
            if n < 12 {
                continue;
            }
            let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
            let count = hit_bg.fetch_add(1, Ordering::SeqCst) + 1;
            // First query returns 10.10.10.1 (TTL=1s); refreshes add a small delay and return 10.10.10.2.
            let ip = if count == 1 {
                "10.10.10.1".parse().unwrap()
            } else {
                tokio::time::sleep(Duration::from_millis(80)).await;
                "10.10.10.2".parse().unwrap()
            };
            let resp = encode_response(
                tx_id,
                "stale.test",
                XoQueryType::A,
                &[XoDnsRecord { ip, ttl_secs: 1 }],
            )
            .unwrap();
            let _ = server.send_to(&resp, peer).await;
        }
    });

    let cfg = XoDnsConfig {
        bootstrap: vec![XoBootstrapIp(server_addr)],
        upstreams: vec![XoUpstreamSpec::Udp { addr: server_addr }],
        timeout: Duration::from_secs(2),
        serve_stale: true,
        stale_grace: Duration::from_secs(30),
        ..XoDnsConfig::default()
    };
    let resolver = Arc::new(XoDnsResolver::new(cfg).unwrap());

    // 1. Cold query populates cache with 10.10.10.1 (TTL=1s)
    let first = resolver.resolve("stale.test", XoQueryType::A).await.unwrap();
    assert_eq!(first.ips, vec!["10.10.10.1".parse::<std::net::IpAddr>().unwrap()]);
    assert!(!first.from_stale);
    assert_eq!(hit_count.load(Ordering::SeqCst), 1);

    // 2. Wait for TTL=1s to expire into stale grace window
    tokio::time::sleep(Duration::from_millis(1_150)).await;

    // 3. Fire 10 concurrent queries -> all should return stale 10.10.10.1 immediately,
    //    while singleflight triggers ONLY 1 background upstream refresh!
    let mut handles = Vec::new();
    for _ in 0..10 {
        let r = Arc::clone(&resolver);
        handles.push(tokio::spawn(async move {
            r.resolve("stale.test", XoQueryType::A).await.unwrap()
        }));
    }
    for h in handles {
        let ans = h.await.unwrap();
        assert_eq!(ans.ips, vec!["10.10.10.1".parse::<std::net::IpAddr>().unwrap()]);
        assert!(ans.from_stale);
    }

    // Wait for background singleflight refresh to complete
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        hit_count.load(Ordering::SeqCst),
        2,
        "expected exactly 1 initial + 1 singleflight refresh"
    );

    // 4. Subsequent query gets fresh refreshed value 10.10.10.2
    let refreshed = resolver.resolve("stale.test", XoQueryType::A).await.unwrap();
    assert_eq!(refreshed.ips, vec!["10.10.10.2".parse::<std::net::IpAddr>().unwrap()]);
    assert!(!refreshed.from_stale);

    srv_task.abort();
}
