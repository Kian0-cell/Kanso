//! `trojan://` URI parser defaulting to `security = Tls` with `peer` SNI fallback.

use std::collections::BTreeMap;

use url::Url;
use xo_core::{
    XoError, XoNodeKey, XoProtocolSpec, XoProxyNodeIR, XoProxySpec, XoSecuritySpec, XoTransportSpec,
};

use super::{clean_url_host, parse_query_map, pct_decode};

/// Parse a single `trojan://` URI into `XoProxyNodeIR`.
pub fn parse_trojan(raw: &str) -> Result<XoProxyNodeIR, XoError> {
    let url = Url::parse(raw).map_err(|e| XoError::UriInvalid(format!("trojan parse: {e}")))?;
    let password = pct_decode(url.username());
    if password.is_empty() {
        return Err(XoError::UriInvalid("trojan missing password".into()));
    }
    let server = clean_url_host(&url)?;
    let port = url
        .port()
        .ok_or_else(|| XoError::UriInvalid("trojan missing port".into()))?;
    let q = parse_query_map(&url);
    let name = url
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let sni = q
        .get("sni")
        .or_else(|| q.get("peer"))
        .or_else(|| q.get("servername"))
        .cloned()
        .or_else(|| Some(server.clone()));
    let fp = q.get("fp").cloned();
    let alpn = q
        .get("alpn")
        .map(|s| s.split(',').map(|x| x.trim().to_owned()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let skip_cert_verify = q
        .get("allowinsecure")
        .or_else(|| q.get("insecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    // Trojan defaults to TLS unless explicitly disabled.
    let security = if q
        .get("security")
        .is_some_and(|s| s.eq_ignore_ascii_case("none"))
    {
        XoSecuritySpec::None
    } else {
        XoSecuritySpec::Tls {
            sni,
            alpn,
            fingerprint: fp,
            skip_cert_verify,
            ech_config: q.get("ech").cloned(),
            pin_sha256: q.get("pinsha256").cloned(),
        }
    };

    let ttype = q
        .get("type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".into());
    let path = q.get("path").cloned().unwrap_or_else(|| "/".into());
    let host = q.get("host").cloned();
    let transport = match ttype.as_str() {
        "ws" | "websocket" => {
            let mut headers = BTreeMap::new();
            if let Some(h) = host {
                headers.insert("Host".into(), h);
            }
            XoTransportSpec::WebSocket {
                path,
                headers,
                max_early_data: None,
                early_data_header_name: None,
            }
        }
        "grpc" => XoTransportSpec::Grpc {
            service_name: q.get("servicename").cloned().unwrap_or_default(),
            authority: q.get("authority").cloned(),
            multi_mode: false,
        },
        _ => XoTransportSpec::Tcp,
    };

    let spec = XoProxySpec {
        protocol: XoProtocolSpec::Trojan {
            password,
            udp: true,
        },
        security,
        transport,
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
