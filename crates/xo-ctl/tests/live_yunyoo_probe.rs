//! Live redacted end-to-end regression test against the user's locally saved
//! `YunYoo-DE-Xo` node in `%APPDATA%\Kanso\Kanso\private_db\kanso_state.json`.
//!
//! Marked `#[ignore]` so CI stays green and zero secrets/hosts/keys ever enter Git.
//! Run before releasing proxy changes:
//! `cargo test -p xo-ctl --test live_yunyoo_probe -- --ignored --nocapture`

use std::io::Write as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber};
use xo_ctl::live_proxy::{get_live_telemetry, probe_node, start_live_proxy, stop_live_proxy};

struct PrintVisitor;
impl Visit for PrintVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = write!(std::io::stderr(), " {}={value:?}", field.name());
    }
}
struct DebugSub;
impl Subscriber for DebugSub {
    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        *meta.level() <= Level::DEBUG && meta.target().starts_with("xo::")
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        static N: AtomicU64 = AtomicU64::new(1);
        tracing::span::Id::from_u64(N.fetch_add(1, Ordering::Relaxed))
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &Event<'_>) {
        let m = event.metadata();
        let _ = write!(std::io::stderr(), "[{} {}]", m.level(), m.target());
        event.record(&mut PrintVisitor);
        let _ = writeln!(std::io::stderr());
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}
fn init_log() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(DebugSub);
    });
}

fn load_yunyoo_node_json() -> Result<String, String> {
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
    entry
        .get("nodeJson")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| "YunYoo-DE-Xo missing nodeJson".to_owned())
}

#[test]
#[ignore = "requires locally saved YunYoo-DE-Xo node in %APPDATA%"]
fn live_yunyoo_de_xo_end_to_end_probe() -> Result<(), String> {
    let node_json = load_yunyoo_node_json()?;

    let res = probe_node(&node_json, true, 18_000);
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

#[test]
#[ignore = "requires locally saved YunYoo-DE-Xo node in %APPDATA%"]
fn live_yunyoo_concurrent_and_speed_bench() -> Result<(), String> {
    init_log();
    let base_json = load_yunyoo_node_json()?;
    let base_val: serde_json::Value =
        serde_json::from_str(&base_json).map_err(|e| format!("parse nodeJson: {e}"))?;

    let modes: &[(&str, &str, u16)] = &[
        ("packet-up", "packet-up", 17910),
        ("stream-up", "stream-up", 17912),
        ("stream-one", "stream-one", 17914),
    ];

    for &(label, mode, port) in modes {
        let mut node = base_val.clone();
        if let Some(t) = node
            .pointer_mut("/spec/transport")
            .and_then(|v| v.as_object_mut())
        {
            t.insert("mode".into(), serde_json::Value::String(mode.into()));
        }
        let json = serde_json::to_string(&node).map_err(|e| format!("ser: {e}"))?;
        start_live_proxy(&json, "global", port, port + 1, false)
            .map_err(|e| format!("start {label}: {e}"))?;

        if label == "stream-one" {
            let yt_home = std::process::Command::new("curl.exe")
                .args([
                    "-sS",
                    "-o",
                    "NUL",
                    "-w",
                    "code=%{http_code} size=%{size_download} time=%{time_total}",
                    "--max-time",
                    "12",
                    "-x",
                    &format!("http://127.0.0.1:{port}"),
                    "https://www.youtube.com/",
                ])
                .output()
                .map(|o| {
                    format!(
                        "exit={:?} out=[{}] err=[{}]",
                        o.status.code(),
                        String::from_utf8_lossy(&o.stdout).trim(),
                        String::from_utf8_lossy(&o.stderr).trim()
                    )
                })
                .unwrap_or_default();
            eprintln!("  YOUTUBE_HOME={yt_home}");
        }

        let t_burst = std::time::Instant::now();
        let urls = [
            "https://www.google.com/generate_204",
            "https://github.com/robots.txt",
            "https://www.youtube.com/robots.txt",
        ];
        let mut handles = Vec::new();
        for i in 0..16usize {
            let url = urls
                .get(i % urls.len())
                .copied()
                .unwrap_or("https://www.google.com/generate_204");
            let proxy = format!("http://127.0.0.1:{port}");
            handles.push(std::thread::spawn(move || {
                let out = std::process::Command::new("curl.exe")
                    .args([
                        "-sS",
                        "-o",
                        "NUL",
                        "-w",
                        "%{http_code} %{time_total}",
                        "--max-time",
                        "12",
                        "-x",
                        &proxy,
                        url,
                    ])
                    .output();
                match out {
                    Ok(o) => {
                        let s = String::from_utf8_lossy(&o.stdout).trim().to_owned();
                        let e = String::from_utf8_lossy(&o.stderr).trim().replace('\n', " ");
                        (o.status.success(), format!("{s} err=[{e}]"))
                    }
                    Err(e) => (false, e.to_string()),
                }
            }));
        }
        let mut ok_cnt = 0usize;
        let mut fail_samples: Vec<String> = Vec::new();
        for (idx, h) in handles.into_iter().enumerate() {
            match h.join() {
                Ok((true, s)) if s.starts_with("200") || s.starts_with("204") => {
                    ok_cnt += 1;
                }
                Ok((ok, s)) => {
                    let u = urls.get(idx % urls.len()).copied().unwrap_or("?");
                    fail_samples.push(format!("#{idx}({u}): ok={ok} out={s}"));
                }
                Err(_) => fail_samples.push(format!("#{idx}: join_err")),
            }
        }
        let burst_ms = t_burst.elapsed().as_millis();
        if !fail_samples.is_empty() {
            eprintln!("  FAILS({label}): {:?}", fail_samples);
        }

        // Real 25 MiB single-stream download via curl (Cloudflare rejects 100 MiB with HTTP 403)
        let proxy = format!("http://127.0.0.1:{port}");
        let dl = std::process::Command::new("curl.exe")
            .args([
                "-sS",
                "-o",
                "NUL",
                "-w",
                "code=%{http_code} size=%{size_download} time=%{time_total} speed=%{speed_download}",
                "--max-time",
                "25",
                "-x",
                &proxy,
                "https://speed.cloudflare.com/__down?bytes=26214400",
            ])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default();

        // Real 4-stream parallel download (4 x 25 MiB = 100 MiB total) to measure sustained Mbps
        let t_par = std::time::Instant::now();
        let mut par_handles = Vec::new();
        for _ in 0..4usize {
            let p = proxy.clone();
            par_handles.push(std::thread::spawn(move || {
                let out = std::process::Command::new("curl.exe")
                    .args([
                        "-sS",
                        "-o",
                        "NUL",
                        "-w",
                        "%{size_download}",
                        "--max-time",
                        "25",
                        "-x",
                        &p,
                        "https://speed.cloudflare.com/__down?bytes=26214400",
                    ])
                    .output();
                out.ok()
                    .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
                    .unwrap_or(0)
            }));
        }
        let mut par_bytes = 0u64;
        for h in par_handles {
            if let Ok(b) = h.join() {
                par_bytes = par_bytes.saturating_add(b);
            }
        }
        let par_ms = t_par.elapsed().as_millis().max(1) as u64;
        let par_mbps = (par_bytes as f64 * 8.0) / (par_ms as f64 * 1000.0);

        std::thread::sleep(std::time::Duration::from_millis(800));
        let tel = get_live_telemetry();
        eprintln!(
            "BENCH mode={label} burst_ok={ok_cnt}/16 burst_ms={burst_ms} dl=[{dl}] par4x25m={par_bytes}B/{par_ms}ms ({par_mbps:.2} Mbps) active_after={} total_conns={} up={} down={}",
            tel.active_conns, tel.total_conns, tel.bytes_up, tel.bytes_down
        );
        stop_live_proxy();
        if ok_cnt != 16 {
            return Err(format!("mode {label} had {ok_cnt}/16 burst successes"));
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires locally saved YunYoo-DE-Xo node in %APPDATA%"]
fn live_yunyoo_youtube_matrix() -> Result<(), String> {
    init_log();
    let base_json = load_yunyoo_node_json()?;
    let base_val: serde_json::Value =
        serde_json::from_str(&base_json).map_err(|e| format!("parse nodeJson: {e}"))?;

    let test_urls = [
        "https://www.youtube.com/",
        "https://www.youtube.com/sw.js",
        "https://www.youtube.com/robots.txt",
        "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg",
        "https://www.gstatic.com/youtube/img/branding/favicon/favicon_144x144.png",
        "https://www.google.com/generate_204",
        "https://github.com/robots.txt",
        "https://www.youtube.com/youtubei/v1/visitor_id?prettyPrint=false",
    ];

    for &(label, mode, port) in &[
        ("auto", "auto", 17920u16),
        ("packet-up", "packet-up", 17922u16),
        ("stream-one", "stream-one", 17924u16),
        ("stream-up", "stream-up", 17926u16),
    ] {
        let mut node = base_val.clone();
        if let Some(t) = node
            .pointer_mut("/spec/transport")
            .and_then(|v| v.as_object_mut())
        {
            t.insert("mode".into(), serde_json::Value::String(mode.into()));
        }
        let json = serde_json::to_string(&node).map_err(|e| format!("ser: {e}"))?;
        start_live_proxy(&json, "global", port, port + 1, false)
            .map_err(|e| format!("start {label}: {e}"))?;
        let proxy = format!("http://127.0.0.1:{port}");
        eprintln!("=== MODE {label} ===");
        let mut handles = Vec::new();
        for url in test_urls {
            let p = proxy.clone();
            handles.push(std::thread::spawn(move || {
                let is_post = url.contains("visitor_id");
                let mut cmd = std::process::Command::new("curl.exe");
                cmd.args([
                    "-sS",
                    "-o",
                    "NUL",
                    "-w",
                    "code=%{http_code} size=%{size_download} ttfb=%{time_starttransfer} tot=%{time_total}",
                    "--max-time",
                    "12",
                    "-x",
                    &p,
                ]);
                if is_post {
                    cmd.args([
                        "-X",
                        "POST",
                        "-H",
                        "Content-Type: application/json",
                        "-d",
                        r#"{"context":{"client":{"clientName":"WEB","clientVersion":"2.20261201.00.00"}}}"#,
                    ]);
                }
                cmd.arg(url);
                let out = cmd.output();
                match out {
                    Ok(o) => format!(
                        "{} -> exit={:?} {} err=[{}]",
                        url,
                        o.status.code(),
                        String::from_utf8_lossy(&o.stdout).trim(),
                        String::from_utf8_lossy(&o.stderr).trim().replace('\n', " ")
                    ),
                    Err(e) => format!("{url} -> spawn_err={e}"),
                }
            }));
        }
        for h in handles {
            if let Ok(line) = h.join() {
                eprintln!("  {line}");
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(600));
        let tel = get_live_telemetry();
        eprintln!(
            "  SUMMARY active={} total={} up={} down={} dns_q={}",
            tel.active_conns, tel.total_conns, tel.bytes_up, tel.bytes_down, tel.dns_total_queries
        );
        for c in &tel.active_conn_list {
            eprintln!(
                "    STILL_ACTIVE {} {} up={} down={} hs_us={}",
                c.inbound_proto, c.target_display, c.bytes_up, c.bytes_down, c.t_handshake_us
            );
        }
        for ev in tel.recent_events.iter().take(12) {
            eprintln!(
                "    EV {} {} reason={} up={} down={} hs_ms={} ttfb_ms={} end_ms={}",
                ev.inbound_proto,
                ev.target_display,
                ev.end_reason,
                ev.bytes_up,
                ev.bytes_down,
                ev.t_handshake_us / 1000,
                ev.t_ttfb_us / 1000,
                ev.t_end_us / 1000
            );
        }
        stop_live_proxy();
    }
    Ok(())
}
