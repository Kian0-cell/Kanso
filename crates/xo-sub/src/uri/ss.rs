//! `ss://` URI parser supporting SIP002, SS-2022 plaintext userinfo, legacy Base64,
//! and SIP003 `plugin` parameter unescaping.

use std::collections::BTreeMap;

use url::Url;
use xo_core::{
    XoError, XoNodeKey, XoProtocolSpec, XoProxyNodeIR, XoProxySpec, XoSecuritySpec, XoSsPlugin,
    XoTransportSpec,
};

use super::{clean_url_host, decode_base64_lenient, parse_query_map, pct_decode};

/// Parse a single `ss://` URI into `XoProxyNodeIR`.
pub fn parse_ss(raw: &str) -> Result<XoProxyNodeIR, XoError> {
    let url = Url::parse(raw).map_err(|e| XoError::UriInvalid(format!("ss parse: {e}")))?;

    // Check legacy full-base64 form: `ss://<base64(method:pass@host:port)>#name`
    let (cipher, password, server, port, name, q) = if url.port().is_some() {
        let server = clean_url_host(&url)?;
        let port = url
            .port()
            .ok_or_else(|| XoError::UriInvalid("ss missing port".into()))?;
        let userinfo = pct_decode(url.username());
        let (cipher, password) = if let Some(pass) = url.password() {
            // SS-2022 or plaintext SIP002 `cipher:password@host:port`
            (userinfo, pct_decode(pass))
        } else if let Some((c, p)) = userinfo.split_once(':') {
            (c.to_owned(), p.to_owned())
        } else {
            // Base64-encoded `method:password`
            let decoded = decode_base64_lenient(&userinfo)?;
            let text = String::from_utf8(decoded)
                .map_err(|_| XoError::UriInvalid("ss userinfo not UTF-8".into()))?;
            let (c, p) = text
                .split_once(':')
                .ok_or_else(|| XoError::UriInvalid("ss userinfo missing ':'".into()))?;
            (c.to_owned(), p.to_owned())
        };
        let q = parse_query_map(&url);
        let name = url
            .fragment()
            .map(pct_decode)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{server}:{port}"));
        (cipher, password, server, port, name, q)
    } else {
        // Legacy format
        let without_scheme = raw
            .strip_prefix("ss://")
            .or_else(|| raw.strip_prefix("SS://"))
            .ok_or_else(|| XoError::UriInvalid("missing ss:// prefix".into()))?;
        let (before_frag, frag) = match without_scheme.split_once('#') {
            Some((a, b)) => (a, Some(pct_decode(b))),
            None => (without_scheme, None),
        };
        let decoded = decode_base64_lenient(before_frag)?;
        let text = String::from_utf8(decoded)
            .map_err(|_| XoError::UriInvalid("ss legacy payload not UTF-8".into()))?;
        let (creds, hostport) = text
            .rsplit_once('@')
            .ok_or_else(|| XoError::UriInvalid("ss legacy missing '@'".into()))?;
        let (cipher, password) = creds
            .split_once(':')
            .ok_or_else(|| XoError::UriInvalid("ss legacy missing ':' in creds".into()))?;
        let synthetic = Url::parse(&format!("http://{hostport}"))
            .map_err(|_| XoError::UriInvalid("ss legacy invalid host:port".into()))?;
        let server = clean_url_host(&synthetic)?;
        let port = synthetic
            .port()
            .ok_or_else(|| XoError::UriInvalid("ss legacy missing port".into()))?;
        let name = frag
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{server}:{port}"));
        (
            cipher.to_owned(),
            password.to_owned(),
            server,
            port,
            name,
            BTreeMap::new(),
        )
    };

    if cipher.is_empty() {
        return Err(XoError::UriInvalid("ss missing cipher".into()));
    }

    let plugin = q.get("plugin").and_then(|p| parse_sip003_plugin(p));
    let spec = XoProxySpec {
        protocol: XoProtocolSpec::Shadowsocks {
            cipher,
            password,
            plugin,
            udp: true,
            uot: q.get("uot").is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
        },
        security: XoSecuritySpec::None,
        transport: XoTransportSpec::Tcp,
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

fn parse_sip003_plugin(raw: &str) -> Option<XoSsPlugin> {
    let decoded = pct_decode(raw);
    let mut parts = decoded.split(';');
    let name = parts.next()?.trim().to_owned();
    if name.is_empty() {
        return None;
    }
    let mut opts = BTreeMap::new();
    for part in parts {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            opts.insert(unescape_sip003(k.trim()), unescape_sip003(v.trim()));
        } else {
            opts.insert(unescape_sip003(trimmed), String::new());
        }
    }
    Some(XoSsPlugin { name, opts })
}

fn unescape_sip003(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}
