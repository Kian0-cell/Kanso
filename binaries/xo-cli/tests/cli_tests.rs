#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::PathBuf;
use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_xo-cli")
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join(name)
}

#[test]
fn cli_runs_all_five_subcommands_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg1 = fixture("sample_clash.yaml");
    let cfg2 = fixture("sample_clash_v2.yaml");

    // 1. check --json
    let out_check = Command::new(bin_path())
        .args(["--json", "check"])
        .arg(&cfg1)
        .output()
        .unwrap();
    assert!(out_check.status.success(), "stderr: {}", String::from_utf8_lossy(&out_check.stderr));
    let v_check: serde_json::Value = serde_json::from_slice(&out_check.stdout).unwrap();
    assert_eq!(v_check["ok"], true);
    assert_eq!(v_check["node_count"], 1);

    // 2. compile --out --gen 1 --preset upstream --json
    let out_compile = Command::new(bin_path())
        .args(["--json", "compile"])
        .arg(&cfg1)
        .args(["--out"])
        .arg(tmp.path())
        .args(["--gen", "1", "--preset", "upstream"])
        .output()
        .unwrap();
    assert!(out_compile.status.success(), "stderr: {}", String::from_utf8_lossy(&out_compile.stderr));
    let v_compile: serde_json::Value = serde_json::from_slice(&out_compile.stdout).unwrap();
    assert_eq!(v_compile["ok"], true);
    let runtime_bin = tmp.path().join("xo-runtime-1.bin");
    let meta_db = tmp.path().join("xo-meta.db");
    assert!(runtime_bin.exists());
    assert!(meta_db.exists());

    // 3. sim with --meta-db and --overlay-rule
    let out_sim = Command::new(bin_path())
        .args(["--json", "sim"])
        .arg(&runtime_bin)
        .args(["--meta-db"])
        .arg(&meta_db)
        .args([
            "--host",
            "notgoogle.com",
            "--platform",
            "ios",
            "--dns",
            "skip",
            "--overlay-rule",
            "DOMAIN-SUFFIX,notgoogle.com,REJECT",
        ])
        .output()
        .unwrap();
    assert!(out_sim.status.success(), "stderr: {}", String::from_utf8_lossy(&out_sim.stderr));
    let v_sim: serde_json::Value = serde_json::from_slice(&out_sim.stdout).unwrap();
    assert_eq!(v_sim["ok"], true);
    assert_eq!(v_sim["what_if"]["changed"], true);

    // 4. diff --json (detects renamed node!)
    let out_diff = Command::new(bin_path())
        .args(["--json", "diff"])
        .arg(&cfg1)
        .arg(&cfg2)
        .output()
        .unwrap();
    assert!(out_diff.status.success(), "stderr: {}", String::from_utf8_lossy(&out_diff.stderr));
    let v_diff: serde_json::Value = serde_json::from_slice(&out_diff.stdout).unwrap();
    assert_eq!(v_diff["nodes_renamed"].as_array().unwrap().len(), 1);

    // 5. dns-test --fake-ip --json
    let out_dns = Command::new(bin_path())
        .args(["--json", "dns-test", "--fake-ip", "demo.example.com"])
        .output()
        .unwrap();
    assert!(out_dns.status.success(), "stderr: {}", String::from_utf8_lossy(&out_dns.stderr));
    let v_dns: serde_json::Value = serde_json::from_slice(&out_dns.stdout).unwrap();
    assert_eq!(v_dns["ok"], true);
    assert_eq!(v_dns["fake_ip"], true);
    assert!(v_dns["ips"][0].as_str().unwrap().starts_with("198.18."));

    // 6. ja4-check --json (Phase 2A)
    let out_ja4 = Command::new(bin_path())
        .args(["--json", "ja4-check", "--profile", "chrome_latest"])
        .output()
        .unwrap();
    assert!(out_ja4.status.success(), "stderr: {}", String::from_utf8_lossy(&out_ja4.stderr));
    let v_ja4: serde_json::Value = serde_json::from_slice(&out_ja4.stdout).unwrap();
    assert!(v_ja4["ja4"].as_str().unwrap().starts_with('t'));
    assert_eq!(v_ja4["has_x25519_mlkem768"], true);
}
