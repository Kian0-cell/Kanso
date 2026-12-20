//! `hysteria2://` and `hy2://` URI parser supporting `mport`, `obfs`, `pinSHA256`, `up`/`down`.

use url::Url;
use xo_core::{
    XoError, XoHy2Obfs, XoNodeKey, XoProtocolSpec, XoProxyNodeIR, XoProxySpec, XoSecuritySpec,
    XoTransportSpec,
};

use crate::yaml::parse_bandwidth_mbps;

use super::{clean_url_host, parse_query_map, pct_decode};

/// Parse a single `hysteria2://` or `hy2://` URI into `XoProxyNodeIR`.
pub fn parse_hysteria2(raw: &str) -> Result<XoProxyNodeIR, XoError> {
    let url = Url::parse(raw).map_err(|e| XoError::UriInvalid(format!("hy2 parse: {e}")))?;
    let auth = match url.password() {
        Some(pw) => format!("{}:{}", pct_decode(url.username()), pct_decode(pw)),
        None => pct_decode(url.username()),
    };
    let server = clean_url_host(&url)?;
    let port = url.port().unwrap_or(443);
    let q = parse_query_map(&url);
    let name = url
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let obfs = q.get("obfs").filter(|s| !s.is_empty()).map(|kind| XoHy2Obfs {
        kind: kind.clone(),
        password: q.get("obfs-password").cloned().unwrap_or_default(),
    });
    let up_mbps = q.get("up").or_else(|| q.get("upmbps")).and_then(|s| parse_bandwidth_mbps(s));
    let down_mbps = q
        .get("down")
        .or_else(|| q.get("downmbps"))
        .and_then(|s| parse_bandwidth_mbps(s));
    let ports = q.get("mport").or_else(|| q.get("ports")).cloned();
    let skip_cert_verify = q
        .get("insecure")
        .or_else(|| q.get("allowinsecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let sni = q.get("sni").cloned().or_else(|| Some(server.clone()));
    let pin_sha256 = q.get("pinsha256").cloned();

    let spec = XoProxySpec {
        protocol: XoProtocolSpec::Hysteria2 {
            auth,
            obfs,
            up_mbps,
            down_mbps,
            ports,
            hop_interval_secs: None,
            udp: true,
        },
        security: XoSecuritySpec::Tls {
            sni,
            alpn: vec!["h3".into()],
            fingerprint: None,
            skip_cert_verify,
            ech_config: None,
            pin_sha256,
        },
        transport: XoTransportSpec::Quic,
    };
    let key = XoNodeKey::compute(None, &server, port, &spec, &name);
    Ok(XoProxyNodeIR {
        name,
        key,
        server,
        port,
        spec,
        dialer_proxy: None,
    })
}
