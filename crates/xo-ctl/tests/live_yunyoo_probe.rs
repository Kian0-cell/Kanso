//! Live redacted end-to-end regression test against the user's locally saved
//! `YunYoo-DE-Xo` node in `%APPDATA%\Kanso\Kanso\private_db\kanso_state.json`.
//!
//! Marked `#[ignore]` so CI stays green and zero secrets/hosts/keys ever enter Git.
//! Run before releasing proxy changes:
//! `cargo test -p xo-ctl --test live_yunyoo_probe -- --ignored --nocapture`

use xo_ctl::live_proxy::probe_node;

#[test]
#[ignore = "requires locally saved YunYoo-DE-Xo node in %APPDATA%"]
fn live_yunyoo_de_xo_end_to_end_probe() -> Result<(), String> {
    let appdata = std::env::var("APPDATA").map_err(|_| "APPDATA not set".to_owned())?;
    let state_path = std::path::PathBuf::from(appdata)
        .join("Kanso")
        .join("Kanso")
        .join("private_db")
        .join("kanso_state.json");
    let raw = std::fs::read_to_string(&state_path)
        .map_err(|e| format!("failed to read local state: {e}"))?;
    let state: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse local state: {e}"))?;
    let nodes = state
        .get("nodes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "local state missing nodes array".to_owned())?;
    let entry = nodes
        .iter()
        .find(|n| {
            n.get("displayName").and_then(|v| v.as_str()) == Some("YunYoo-DE-Xo")
                || n.get("name").and_then(|v| v.as_str()) == Some("YunYoo-DE-Xo")
        })
        .ok_or_else(|| "YunYoo-DE-Xo not found in local kanso_state.json".to_owned())?;
    let node_json = entry
        .get("nodeJson")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "YunYoo-DE-Xo missing nodeJson".to_owned())?;

    let res = probe_node(node_json, true, 12_000);
    // Print ONLY non-sensitive metrics (zero UUID, key, password, or server host).
    eprintln!(
        "LIVE_PROBE ok={} hs_ms={:?} rtt_ms={:?} status={:?} down_bps={:?} speed_bytes={} err={:?} speed_err={:?}",
        res.ok,
        res.handshake_ms,
        res.rtt_ms,
        res.http_status,
        res.down_bps,
        res.speed_bytes,
        res.error,
        res.speed_error
    );
    if !res.ok {
        return Err(format!("live YunYoo-DE-Xo probe failed: {:?}", res.error));
    }
    if res.http_status != Some(204) {
        return Err(format!("expected HTTP 204, got {:?}", res.http_status));
    }
    Ok(())
}
