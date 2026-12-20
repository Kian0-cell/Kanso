#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use xo_core::{XoGroupOverrideStrategy, XoProxyGroupKind, XoRunMode, XoTransportPreset};
use xo_engine::{
    XoGroupSelector, XoGroupState, XoHealthMetrics, XoNetworkKind, XoSceneRule,
    format_terminal_proxy_env, match_scene, score_node_health,
};

#[test]
fn health_score_fail_closed_scene_and_terminal_env() {
    let good = score_node_health(&XoHealthMetrics {
        handshake_ms: 40,
        ttfb_ms: 80,
        packet_loss_pct: 0.0,
        jitter_ms: 5,
    });
    let lossy = score_node_health(&XoHealthMetrics {
        handshake_ms: 40,
        ttfb_ms: 80,
        packet_loss_pct: 35.0,
        jitter_ms: 60,
    });
    assert!(good.reachable && lossy.reachable);
    assert!(good.score > lossy.score);
    assert!(!score_node_health(&XoHealthMetrics {
        handshake_ms: 0,
        ttfb_ms: 0,
        packet_loss_pct: 100.0,
        jitter_ms: 0,
    })
    .reachable);

    let sticky = XoGroupState {
        name: "AI-Strict".into(),
        kind: XoProxyGroupKind::Select,
        members: vec!["node-a".into(), "node-b".into()],
        selected: Some("node-a".into()),
        override_strategy: XoGroupOverrideStrategy::StickyFailClosed,
    };
    let err = XoGroupSelector::pick_strict(&sticky, |m| m == "node-b").unwrap_err();
    assert_eq!(err.code(), "XO_GROUP_FAIL_CLOSED");
    assert_eq!(XoGroupSelector::pick_strict(&sticky, |m| m == "node-a").unwrap(), "node-a");

    let scenes = vec![XoSceneRule {
        name: "PublicWifi".into(),
        kind: Some(XoNetworkKind::Wifi),
        ssid_exact: Some("CafeFree".into()),
        target_mode: XoRunMode::Rule,
        target_transport: XoTransportPreset::Stealth,
    }];
    assert_eq!(
        match_scene(&scenes, XoNetworkKind::Wifi, Some("cafefree"))
            .unwrap()
            .target_transport,
        XoTransportPreset::Stealth
    );

    let ps = format_terminal_proxy_env("127.0.0.1", 7890, "powershell").unwrap();
    assert!(ps.contains("$env:HTTPS_PROXY='http://127.0.0.1:7890'"));
    let cmd = format_terminal_proxy_env("127.0.0.1", 7890, "cmd").unwrap();
    assert!(cmd.contains("set HTTPS_PROXY=http://127.0.0.1:7890"));
    let sh = format_terminal_proxy_env("127.0.0.1", 7890, "bash").unwrap();
    assert!(sh.contains("export HTTP_PROXY='http://127.0.0.1:7890'"));
    assert!(format_terminal_proxy_env("127.0.0.1; rm -rf /", 7890, "bash").is_err());
    assert!(format_terminal_proxy_env("127.0.0.1", 0, "bash").is_err());
}
