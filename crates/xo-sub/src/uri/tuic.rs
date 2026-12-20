//! `tuic://` v5 URI parser supporting `congestion_control`, `udp_relay_mode`, `alpn`, `sni`.

use url::Url;
use xo_core::{
    XoError, XoNodeKey, XoProtocolSpec, XoProxyNodeIR, XoProxySpec, XoSecuritySpec, XoTransportSpec,
};

use super::{clean_url_host, parse_query_map, pct_decode};

/// Parse a single `tuic://` URI into `XoProxyNodeIR`.
pub fn parse_tuic(raw: &str) -> Result<XoProxyNodeIR, XoError> {
    let url = Url::parse(raw).map_err(|e| XoError::UriInvalid(format!("tuic parse: {e}")))?;
    let uuid = pct_decode(url.username()).to_ascii_lowercase();
    let password = url.password().map(pct_decode).unwrap_or_default();
    if uuid.is_empty() {
        return Err(XoError::UriInvalid("tuic missing uuid".into()));
    }
    let server = clean_url_host(&url)?;
    let port = url
        .port()
        .ok_or_else(|| XoError::UriInvalid("tuic missing port".into()))?;
    let q = parse_query_map(&url);
    let name = url
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let congestion_controller = q
        .get("congestion_control")
        .or_else(|| q.get("congestion-controller"))
        .cloned();
    let udp_relay_mode = q
        .get("udp_relay_mode")
        .or_else(|| q.get("udp-relay-mode"))
        .cloned();
    let reduce_rtt = q
        .get("reduce_rtt")
        .or_else(|| q.get("reduce-rtt"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let alpn = q
        .get("alpn")
        .map(|s| s.split(',').map(|x| x.trim().to_owned()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_else(|| vec!["h3".into()]);
    let skip_cert_verify = q
        .get("allow_insecure")
        .or_else(|| q.get("allowinsecure"))
        .or_else(|| q.get("insecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let sni = q.get("sni").cloned().or_else(|| Some(server.clone()));

    let spec = XoProxySpec {
        protocol: XoProtocolSpec::Tuic {
            uuid,
            password,
            congestion_controller,
            udp_relay_mode,
            reduce_rtt,
            udp: true,
        },
        security: XoSecuritySpec::Tls {
            sni,
            alpn,
            fingerprint: None,
            skip_cert_verify,
            ech_config: None,
            pin_sha256: None,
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
