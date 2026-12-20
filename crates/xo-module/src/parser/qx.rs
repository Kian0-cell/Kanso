//! Quantumult X `.snippet` / `.conf` parser preserving `XoModuleDialect::QuantumultX`
//! and segregating `[task_local]` entries as `XoScriptExecHost::HostAppOnly`.

use xo_core::XoError;

use crate::ir::{
    XoDegradedItem, XoModuleDialect, XoModuleIR, XoScriptExecHost, XoScriptKind, XoScriptSpec,
    XoUrlRewriteAction, XoUrlRewriteRule,
};
use crate::parser::surge::parse_mitm_line;

/// Parse a Quantumult X `.snippet` / `.conf` text into unified `XoModuleIR`.
pub fn parse_qx(content: &str) -> Result<XoModuleIR, XoError> {
    let mut module = XoModuleIR::empty("unnamed-qx", XoModuleDialect::QuantumultX);
    let mut section = String::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed
                .get(1..trimmed.len() - 1)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            continue;
        }

        match section.as_str() {
            "mitm" => parse_mitm_line(trimmed, line_no, &mut module),
            "rewrite_local" | "rewrite_remote" => parse_qx_rewrite_line(trimmed, line_no, &mut module),
            "task_local" => parse_qx_task_line(trimmed, line_no, &mut module),
            other => module.degraded_items.push(XoDegradedItem {
                line: line_no,
                section: other.to_owned(),
                raw_key: trimmed.chars().take(48).collect(),
                reason: format!("unsupported qx section '[{other}]'"),
            }),
        }
    }

    Ok(module)
}

fn parse_qx_rewrite_line(line: &str, line_no: usize, module: &mut XoModuleIR) {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 {
        module.degraded_items.push(XoDegradedItem {
            line: line_no,
            section: "rewrite_local".into(),
            raw_key: line.chars().take(48).collect(),
            reason: "incomplete qx rewrite rule".into(),
        });
        return;
    }

    let pattern = parts.first().copied().unwrap_or("");
    let kw = parts.get(1).copied().unwrap_or("");
    let arg = parts.get(2).copied().unwrap_or("");
    let kw_lower = kw.to_ascii_lowercase();

    match kw_lower.as_str() {
        "url" => {
            let arg_lower = arg.to_ascii_lowercase();
            let action = match arg_lower.as_str() {
                "reject" => Some(XoUrlRewriteAction::Reject),
                "reject-200" => Some(XoUrlRewriteAction::Reject200),
                "reject-img" => Some(XoUrlRewriteAction::RejectImg),
                "reject-dict" => Some(XoUrlRewriteAction::RejectDict),
                "reject-array" => Some(XoUrlRewriteAction::RejectArray),
                "302" => parts.get(3).map(|t| XoUrlRewriteAction::Redirect302 {
                    target: (*t).to_owned(),
                }),
                "307" => parts.get(3).map(|t| XoUrlRewriteAction::Redirect307 {
                    target: (*t).to_owned(),
                }),
                _ => None,
            };
            if let Some(action) = action {
                module.url_rewrites.push(XoUrlRewriteRule {
                    pattern: pattern.to_owned(),
                    action,
                    source_line: line_no,
                });
            } else if matches!(
                arg_lower.as_str(),
                "script-request-header"
                    | "script-request-body"
                    | "script-response-header"
                    | "script-response-body"
                    | "script-echo-response"
                    | "script-analyze-echo"
            ) {
                let kind = if arg_lower.contains("echo") {
                    XoScriptKind::EchoResponse
                } else if arg_lower.contains("request") {
                    XoScriptKind::HttpRequest
                } else {
                    XoScriptKind::HttpResponse
                };
                let requires_body = arg_lower.contains("body") || arg_lower.contains("echo");
                let script_path = parts.get(3).map(|s| (*s).to_owned());
                module.scripts.push(XoScriptSpec {
                    name: format!("qx-{line_no}"),
                    dialect: XoModuleDialect::QuantumultX,
                    kind,
                    exec_host: XoScriptExecHost::DataPlane,
                    pattern: pattern.to_owned(),
                    requires_body,
                    binary_body_mode: false,
                    max_size_bytes: None,
                    timeout_ms: 1500,
                    script_path,
                    inline_source: None,
                    argument: None,
                    source_line: line_no,
                });
            }
        }
        "url-and-header" => {
            module.url_rewrites.push(XoUrlRewriteRule {
                pattern: pattern.to_owned(),
                action: XoUrlRewriteAction::Header {
                    target: arg.to_owned(),
                },
                source_line: line_no,
            });
        }
        "script-request-header"
        | "script-request-body"
        | "script-response-header"
        | "script-response-body"
        | "script-echo-response"
        | "script-analyze-echo" => {
            let kind = if kw_lower.contains("echo") {
                XoScriptKind::EchoResponse
            } else if kw_lower.contains("request") {
                XoScriptKind::HttpRequest
            } else {
                XoScriptKind::HttpResponse
            };
            let requires_body = kw_lower.contains("body") || kw_lower.contains("echo");
            module.scripts.push(XoScriptSpec {
                name: format!("qx-{line_no}"),
                dialect: XoModuleDialect::QuantumultX,
                kind,
                exec_host: XoScriptExecHost::DataPlane,
                pattern: pattern.to_owned(),
                requires_body,
                binary_body_mode: false,
                max_size_bytes: None,
                timeout_ms: 1500,
                script_path: Some(arg.to_owned()),
                inline_source: None,
                argument: None,
                source_line: line_no,
            });
        }
        _ => module.degraded_items.push(XoDegradedItem {
            line: line_no,
            section: "rewrite_local".into(),
            raw_key: kw.to_owned(),
            reason: "unrecognized qx rewrite keyword".into(),
        }),
    }
}

fn parse_qx_task_line(line: &str, line_no: usize, module: &mut XoModuleIR) {
    // Everything in `[task_local]` is strictly `HostAppOnly` (never sent to iOS extension).
    let path = line
        .split_whitespace()
        .find(|tok| tok.ends_with(".js") || tok.starts_with("http://") || tok.starts_with("https://"))
        .map(str::to_owned);
    module.scripts.push(XoScriptSpec {
        name: format!("qx-task-{line_no}"),
        dialect: XoModuleDialect::QuantumultX,
        kind: XoScriptKind::Cron,
        exec_host: XoScriptExecHost::HostAppOnly,
        pattern: String::new(),
        requires_body: false,
        binary_body_mode: false,
        max_size_bytes: None,
        timeout_ms: 3000,
        script_path: path,
        inline_source: None,
        argument: None,
        source_line: line_no,
    });
}
