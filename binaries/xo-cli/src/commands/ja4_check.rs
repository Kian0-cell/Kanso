//! `xo-cli ja4-check [--profile chrome_latest|safari|firefox]`

use xo_core::XoError;
use xo_tls::{XoTlsProfile, loopback_self_check};

pub fn run(profile_name: &str, json_out: bool) -> Result<(), XoError> {
    let profile = XoTlsProfile::by_name(profile_name);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| XoError::Io(format!("tokio runtime: {e}")))?;

    let report = rt.block_on(loopback_self_check(&profile))?;
    if json_out {
        let s = serde_json::to_string_pretty(&report)
            .map_err(|e| XoError::Io(format!("json encode: {e}")))?;
        println!("{s}");
    } else {
        println!(
            "JA4={} profile={} mlkem768={} sni={} alpn={:?} ciphers={} exts={}",
            report.ja4,
            profile.id,
            report.has_x25519_mlkem768,
            report.has_sni,
            report.alpn,
            report.cipher_count,
            report.ext_count
        );
        println!("JA4_r={}", report.ja4_r);
        for d in &report.diffs {
            println!("  [{} {}] expected={} observed={}", d.severity, d.field, d.expected, d.observed);
        }
    }
    Ok(())
}
