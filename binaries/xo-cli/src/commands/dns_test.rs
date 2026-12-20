//! `xo-cli dns-test [--server <ip:port>] [--fake-ip] <domain>`

use std::net::IpAddr;
use std::sync::Arc;

use serde::Serialize;
use xo_core::XoError;
use xo_dns::{XoDnsConfig, XoDnsResolver, XoQueryType, XoUpstreamSpec};

#[derive(Debug, Serialize)]
struct DnsTestOutput {
    ok: bool,
    domain: String,
    fake_ip: bool,
    from_stale: bool,
    ips: Vec<IpAddr>,
}

pub fn run(server: Option<&str>, fake_ip: bool, domain: &str, json_out: bool) -> Result<(), XoError> {
    let mut cfg = XoDnsConfig::default();
    if let Some(raw_srv) = server {
        cfg.upstreams = vec![XoUpstreamSpec::parse(raw_srv)?];
    }
    let resolver = Arc::new(XoDnsResolver::new(cfg)?);

    let (ips, from_stale) = if fake_ip {
        let allocated = resolver.fake_ip().allocate_v4(domain)?;
        let list = allocated.into_iter().map(IpAddr::V4).collect();
        (list, false)
    } else {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| XoError::Io(format!("tokio runtime: {e}")))?;
        let ans = rt.block_on(async { resolver.resolve(domain, XoQueryType::A).await })?;
        (ans.ips, ans.from_stale)
    };

    let out = DnsTestOutput {
        ok: true,
        domain: domain.to_owned(),
        fake_ip,
        from_stale,
        ips,
    };

    if json_out {
        let s = serde_json::to_string_pretty(&out)
            .map_err(|e| XoError::Io(format!("json encode: {e}")))?;
        println!("{s}");
    } else {
        println!(
            "DNS {} fake_ip={} from_stale={} ips={:?}",
            out.domain, out.fake_ip, out.from_stale, out.ips
        );
    }
    Ok(())
}
