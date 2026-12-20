//! `vmess://` Base64-JSON URI parser tolerating missing padding and mixed string/int `port`/`aid`.

use std::collections::BTreeMap;

use serde_json::Value;
use xo_core::{XoError, XoNodeKey, XoProtocolSpec, XoProxyNodeIR, XoProxySpec, XoSecuritySpec, XoTransportSpec};

use super::decode_base64_lenient;

/// Parse a single `vmess://` URI into `XoProxyNodeIR`.
pub fn parse_vmess(raw: &str) -> Result<XoProxyNodeIR, XoError> {
    let payload = raw
        .strip_prefix("vmess://")
        .or_else(|| raw.strip_prefix("VMESS://"))
        .ok_or_else(|| XoError::UriInvalid("missing vmess:// prefix".into()))?;
    let body = payload.split('#').next().unwrap_or(payload).trim();
    let bytes = decode_base64_lenient(body)?;
    let v: Value = serde_json::from_slice(&bytes)
        .map_err(|e| XoError::UriInvalid(format!("vmess json error: {e}")))?;
    let obj = v
        .as_object()
        .ok_or_else(|| XoError::UriInvalid("vmess payload must be JSON object".into()))?;

    let server = get_str(obj, "add")
        .ok_or_else(|| XoError::UriInvalid("vmess missing 'add'".into()))?;
    let port = get_u16(obj, "port")
        .ok_or_else(|| XoError::UriInvalid("vmess invalid/missing 'port'".into()))?;
    let uuid = get_str(obj, "id")
        .ok_or_else(|| XoError::UriInvalid("vmess missing 'id'".into()))?
        .to_ascii_lowercase();
    let alter_id = get_u16(obj, "aid").unwrap_or(0);
    let security_cipher = get_str(obj, "scy").unwrap_or_else(|| "auto".into());
    let name = get_str(obj, "ps")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let tls_on = get_str(obj, "tls").is_some_and(|t| t.eq_ignore_ascii_case("tls"));
    let sni = get_str(obj, "sni").or_else(|| get_str(obj, "host"));
    let fp = get_str(obj, "fp");
    let alpn = get_str(obj, "alpn")
        .map(|s| s.split(',').map(|x| x.trim().to_owned()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();

    let security = if tls_on {
        XoSecuritySpec::Tls {
            sni,
            alpn,
            fingerprint: fp,
            skip_cert_verify: false,
            ech_config: None,
            pin_sha256: None,
        }
    } else {
        XoSecuritySpec::None
    };

    let net = get_str(obj, "net")
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    let path = get_str(obj, "path").unwrap_or_else(|| "/".into());
    let host = get_str(obj, "host");
    let transport = match net.as_str() {
        "ws" => {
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
            service_name: path,
            authority: host,
            multi_mode: get_str(obj, "type").is_some_and(|t| t.eq_ignore_ascii_case("multi")),
        },
        "httpupgrade" => XoTransportSpec::HttpUpgrade {
            path,
            host,
            headers: BTreeMap::new(),
        },
        _ => XoTransportSpec::Tcp,
    };

    let spec = XoProxySpec {
        protocol: XoProtocolSpec::Vmess {
            uuid,
            alter_id,
            security_cipher,
            packet_encoding: None,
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

fn get_str(obj: &serde_json::Map<String, Value>, k: &str) -> Option<String> {
    obj.get(k).and_then(|v| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

fn get_u16(obj: &serde_json::Map<String, Value>, k: &str) -> Option<u16> {
    obj.get(k).and_then(|v| match v {
        Value::Number(n) => n.as_u64().and_then(|u| u16::try_from(u).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    })
}
