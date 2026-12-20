//! `vless://` URI parser supporting IPv6 hosts, REALITY (`support-x25519mlkem768`),
//! WS/gRPC/HTTPUpgrade/XHTTP modes, and JSON `extra` payload.

use std::collections::BTreeMap;

use url::Url;
use xo_core::{
    XoError, XoNodeKey, XoProtocolSpec, XoProxyNodeIR, XoProxySpec, XoSecuritySpec,
    XoTransportSpec, XoXHttpExtra, XoXHttpMode, XoXHttpXMux,
};

use super::{clean_url_host, parse_query_map, pct_decode};

/// Parse a single `vless://` URI into `XoProxyNodeIR`.
pub fn parse_vless(raw: &str) -> Result<XoProxyNodeIR, XoError> {
    let url = Url::parse(raw).map_err(|e| XoError::UriInvalid(format!("vless parse: {e}")))?;
    let uuid = pct_decode(url.username()).to_ascii_lowercase();
    if uuid.is_empty() {
        return Err(XoError::UriInvalid("vless missing uuid".into()));
    }
    let server = clean_url_host(&url)?;
    let port = url
        .port()
        .ok_or_else(|| XoError::UriInvalid("vless missing port".into()))?;
    let q = parse_query_map(&url);
    let name = url
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let encryption = q
        .get("encryption")
        .cloned()
        .unwrap_or_else(|| "none".into());
    let flow = q.get("flow").cloned().filter(|s| !s.is_empty());
    let packet_encoding = q.get("packetencoding").or_else(|| q.get("packet-encoding")).cloned();

    let sec_kind = q
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "none".into());
    let sni = q.get("sni").or_else(|| q.get("servername")).cloned();
    let fp = q.get("fp").cloned();
    let alpn: Vec<String> = q
        .get("alpn")
        .map(|s| s.split(',').map(|x| x.trim().to_owned()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let skip_cert_verify = q
        .get("allowinsecure")
        .or_else(|| q.get("insecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let security = match sec_kind.as_str() {
        "reality" => {
            let support_mlkem = q
                .get("support-x25519mlkem768")
                .or_else(|| q.get("supportx25519mlkem768"))
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            XoSecuritySpec::Reality {
                sni: sni.unwrap_or_default(),
                fingerprint: fp,
                public_key: q.get("pbk").cloned().unwrap_or_default(),
                short_id: q.get("sid").cloned().unwrap_or_default(),
                spider_x: q.get("spx").cloned(),
                support_x25519_mlkem768: support_mlkem,
            }
        }
        "tls" => XoSecuritySpec::Tls {
            sni,
            alpn,
            fingerprint: fp,
            skip_cert_verify,
            ech_config: q.get("ech").cloned(),
            pin_sha256: q.get("pcs").or_else(|| q.get("pinsha256")).cloned(),
        },
        _ => XoSecuritySpec::None,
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
            multi_mode: q
                .get("mode")
                .is_some_and(|m| m.eq_ignore_ascii_case("multi")),
        },
        "httpupgrade" => XoTransportSpec::HttpUpgrade {
            path,
            host,
            headers: BTreeMap::new(),
        },
        "xhttp" | "splithttp" => {
            let mode = match q.get("mode").map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("packet-up") => XoXHttpMode::PacketUp,
                Some("stream-up") => XoXHttpMode::StreamUp,
                Some("stream-one") => XoXHttpMode::StreamOne,
                _ => XoXHttpMode::Auto,
            };
            let extra = q.get("extra").and_then(|json_str| parse_xhttp_extra(json_str));
            XoTransportSpec::XHttp {
                mode,
                path,
                host,
                extra,
            }
        }
        _ => XoTransportSpec::Tcp,
    };

    let spec = XoProxySpec {
        protocol: XoProtocolSpec::Vless {
            uuid,
            encryption,
            flow,
            packet_encoding,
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

fn parse_xhttp_extra(raw_json: &str) -> Option<XoXHttpExtra> {
    let v: serde_json::Value = serde_json::from_str(raw_json).ok()?;
    let obj = v.as_object()?;
    let mut headers = BTreeMap::new();
    if let Some(hm) = obj.get("headers").and_then(serde_json::Value::as_object) {
        for (k, val) in hm {
            if let Some(s) = val.as_str() {
                headers.insert(k.clone(), s.to_owned());
            }
        }
    }
    let x_padding_bytes = obj
        .get("xPaddingBytes")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let xmux = obj
        .get("xmux")
        .and_then(serde_json::Value::as_object)
        .map(|xm| XoXHttpXMux {
            max_concurrency: xm.get("maxConcurrency").and_then(value_to_string),
            max_connections: xm.get("maxConnections").and_then(value_to_string),
            c_max_reuse_times: xm.get("cMaxReuseTimes").and_then(value_to_string),
            h_max_request_times: xm.get("hMaxRequestTimes").and_then(value_to_string),
            h_max_reusable_secs: xm.get("hMaxReusableSecs").and_then(value_to_string),
            h_keep_alive_period: xm.get("hKeepAlivePeriod").and_then(serde_json::Value::as_i64),
        });
    Some(XoXHttpExtra {
        headers,
        x_padding_bytes,
        xmux,
        download_settings: None,
    })
}

fn value_to_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
