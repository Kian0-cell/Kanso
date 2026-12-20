//! Network-driven automatic scene switching (SSID / interface type → mode & transport preset).

use xo_core::{XoRunMode, XoTransportPreset};

/// Interface category emitted by OS network path observers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XoNetworkKind {
    Wifi,
    Cellular,
    Ethernet,
    Other,
}

/// User-defined scene matching rule evaluated on network transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoSceneRule {
    pub name: String,
    pub kind: Option<XoNetworkKind>,
    pub ssid_exact: Option<String>,
    pub target_mode: XoRunMode,
    pub target_transport: XoTransportPreset,
}

/// Resolve the first matching scene rule for `(kind, ssid)`.
#[must_use]
pub fn match_scene<'a>(
    rules: &'a [XoSceneRule],
    kind: XoNetworkKind,
    ssid: Option<&str>,
) -> Option<&'a XoSceneRule> {
    rules.iter().find(|r| {
        if let Some(req_kind) = r.kind
            && req_kind != kind
        {
            return false;
        }
        if let Some(ref req_ssid) = r.ssid_exact {
            return ssid.is_some_and(|s| s.eq_ignore_ascii_case(req_ssid));
        }
        true
    })
}

/// Build safe, escaped shell snippets for injecting local proxy variables.
/// Rejects invalid ports (`0`) and any host containing shell metacharacters.
pub fn format_terminal_proxy_env(
    host: &str,
    port: u16,
    shell: &str,
) -> Result<String, xo_core::XoError> {
    if port == 0 {
        return Err(xo_core::XoError::InvalidConfig("proxy port must be > 0".into()));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-'))
    {
        return Err(xo_core::XoError::InvalidConfig(
            "proxy host contains forbidden shell characters".into(),
        ));
    }
    let url = format!("http://{host}:{port}");
    Ok(match shell.to_ascii_lowercase().as_str() {
        "powershell" | "ps1" => format!(
            "$env:HTTP_PROXY='{url}'; $env:HTTPS_PROXY='{url}'; $env:ALL_PROXY='{url}'"
        ),
        "cmd" => format!("set HTTP_PROXY={url} && set HTTPS_PROXY={url} && set ALL_PROXY={url}"),
        _ => format!("export HTTP_PROXY='{url}' HTTPS_PROXY='{url}' ALL_PROXY='{url}'"),
    })
}
