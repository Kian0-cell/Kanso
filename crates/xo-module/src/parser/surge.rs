//! Surge `.sgmodule` parser normalizing metadata, `[MITM]`, `[URL Rewrite]`,
//! `[Header Rewrite]`, `[Body Rewrite]`, `[Map Local]`, `[Script]`, and `[Rule]`.

use xo_core::XoError;

use crate::args::{parse_arguments_header, substitute_arguments};
use crate::ir::{
    XoBodyRegexRule, XoDegradedItem, XoHeaderOp, XoHeaderRewriteRule, XoHttpPhase, XoJqFilterRule,
    XoMapLocalRule, XoModuleDialect, XoModuleIR, XoScriptExecHost, XoScriptKind, XoScriptSpec,
    XoUrlRewriteAction, XoUrlRewriteRule,
};
use crate::mitm_merge::parse_mitm_hostname_value;
use crate::parser::{is_forbidden_mitm_key, validate_jq_syntax};

/// Parse a Surge `.sgmodule` text into unified `XoModuleIR`.
pub fn parse_surge(content: &str) -> Result<XoModuleIR, XoError> {
    let mut module = XoModuleIR::empty("unnamed-surge", XoModuleDialect::Surge);
    let mut section = String::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(meta) = trimmed.strip_prefix("#!") {
            parse_metadata_line(meta, &mut module);
            continue;
        }
        if trimmed.starts_with('#') || trimmed.starts_with(';') || trimmed.starts_with("//") {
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

        let line = substitute_arguments(trimmed, &module.arguments)?;
        match section.as_str() {
            "mitm" => parse_mitm_line(&line, line_no, &mut module),
            "url rewrite" => parse_url_rewrite_line(&line, line_no, &mut module),
            "header rewrite" => parse_header_rewrite_line(&line, line_no, &mut module),
            "body rewrite" => parse_body_rewrite_line(&line, line_no, &mut module),
            "map local" => parse_map_local_line(&line, line_no, &mut module),
            "script" => parse_script_line(&line, line_no, XoModuleDialect::Surge, &mut module),
            "rule" => module.rules.push(line),
            other => module.degraded_items.push(XoDegradedItem {
                line: line_no,
                section: other.to_owned(),
                raw_key: line.chars().take(48).collect(),
                reason: format!("unsupported surge section '[{other}]'"),
            }),
        }
    }

    Ok(module)
}

pub(crate) fn parse_metadata_line(meta: &str, module: &mut XoModuleIR) {
    if let Some((k, v)) = meta.split_once('=') {
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "name" => module.name = val.to_owned(),
            "desc" => module.description = Some(val.to_owned()),
            "arguments" => {
                module.arguments = parse_arguments_header(val);
            }
            _ => {}
        }
    }
}

pub(crate) fn parse_mitm_line(line: &str, line_no: usize, module: &mut XoModuleIR) {
    let Some((k, v)) = line.split_once('=') else {
        return;
    };
    let key = k.trim().to_ascii_lowercase();
    let val = v.trim();
    if is_forbidden_mitm_key(&key) {
        module
            .rejected_directives
            .push(format!("line {line_no}: forbidden [MITM] directive '{key}'"));
        return;
    }
    if key == "hostname" {
        module.mitm = parse_mitm_hostname_value(val);
    } else if key == "skip-server-cert-verify" && val.eq_ignore_ascii_case("true") {
        module
            .rejected_directives
            .push(format!("line {line_no}: global skip-server-cert-verify blocked"));
    } else {
        module.degraded_items.push(XoDegradedItem {
            line: line_no,
            section: "mitm".into(),
            raw_key: key,
            reason: "mitm directive ignored for safety".into(),
        });
    }
}

pub(crate) fn parse_url_rewrite_line(line: &str, line_no: usize, module: &mut XoModuleIR) {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let Some(&pattern) = parts.first() else {
        return;
    };
    let action = match parts.as_slice() {
        [_, "_", act] | [_, act] => match act.to_ascii_lowercase().as_str() {
            "reject" => Some(XoUrlRewriteAction::Reject),
            "reject-drop" => Some(XoUrlRewriteAction::RejectDrop),
            "reject-200" => Some(XoUrlRewriteAction::Reject200),
            "reject-img" => Some(XoUrlRewriteAction::RejectImg),
            "reject-dict" => Some(XoUrlRewriteAction::RejectDict),
            "reject-array" => Some(XoUrlRewriteAction::RejectArray),
            _ => None,
        },
        [_, target, act] => match act.to_ascii_lowercase().as_str() {
            "302" => Some(XoUrlRewriteAction::Redirect302 {
                target: (*target).to_owned(),
            }),
            "307" => Some(XoUrlRewriteAction::Redirect307 {
                target: (*target).to_owned(),
            }),
            "header" => Some(XoUrlRewriteAction::Header {
                target: (*target).to_owned(),
            }),
            "reject" => Some(XoUrlRewriteAction::Reject),
            "reject-200" => Some(XoUrlRewriteAction::Reject200),
            "reject-img" => Some(XoUrlRewriteAction::RejectImg),
            "reject-dict" => Some(XoUrlRewriteAction::RejectDict),
            "reject-array" => Some(XoUrlRewriteAction::RejectArray),
            _ => None,
        },
        _ => None,
    };
    if let Some(action) = action {
        module.url_rewrites.push(XoUrlRewriteRule {
            pattern: pattern.to_owned(),
            action,
            source_line: line_no,
        });
    } else {
        module.degraded_items.push(XoDegradedItem {
            line: line_no,
            section: "url rewrite".into(),
            raw_key: pattern.to_owned(),
            reason: "unrecognized url rewrite syntax".into(),
        });
    }
}

pub(crate) fn parse_header_rewrite_line(line: &str, line_no: usize, module: &mut XoModuleIR) {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let Some((&first, rest)) = parts.split_first() else {
        return;
    };
    let (phase, tail) = match first.to_ascii_lowercase().as_str() {
        "http-request" => (XoHttpPhase::Request, rest),
        "http-response" => (XoHttpPhase::Response, rest),
        _ => (XoHttpPhase::Request, parts.as_slice()),
    };
    let Some((&url_pat, args)) = tail.split_first() else {
        return;
    };
    let op = match args {
        [op_name, name] if op_name.eq_ignore_ascii_case("header-del") => Some(XoHeaderOp::Del {
            name: (*name).to_owned(),
        }),
        [op_name, name, val @ ..] if op_name.eq_ignore_ascii_case("header-add") => {
            Some(XoHeaderOp::Add {
                name: (*name).to_owned(),
                value: val.join(" "),
            })
        }
        [op_name, name, val @ ..] if op_name.eq_ignore_ascii_case("header-replace") => {
            Some(XoHeaderOp::Replace {
                name: (*name).to_owned(),
                value: val.join(" "),
            })
        }
        [op_name, name, pat, rep] if op_name.eq_ignore_ascii_case("header-replace-regex") => {
            Some(XoHeaderOp::ReplaceRegex {
                name: (*name).to_owned(),
                pattern: (*pat).to_owned(),
                replacement: (*rep).to_owned(),
            })
        }
        _ => None,
    };
    if let Some(op) = op {
        module.header_rewrites.push(XoHeaderRewriteRule {
            phase,
            url_pattern: url_pat.to_owned(),
            op,
            source_line: line_no,
        });
    } else {
        module.degraded_items.push(XoDegradedItem {
            line: line_no,
            section: "header rewrite".into(),
            raw_key: url_pat.to_owned(),
            reason: "unrecognized header rewrite directive".into(),
        });
    }
}

pub(crate) fn parse_body_rewrite_line(line: &str, line_no: usize, module: &mut XoModuleIR) {
    let mut iter = line.splitn(3, char::is_whitespace);
    let kind = iter.next().unwrap_or("").trim().to_ascii_lowercase();
    let url_pat = iter.next().unwrap_or("").trim();
    let rest = iter.next().unwrap_or("").trim();
    if url_pat.is_empty() || rest.is_empty() {
        module.degraded_items.push(XoDegradedItem {
            line: line_no,
            section: "body rewrite".into(),
            raw_key: kind,
            reason: "incomplete body rewrite line".into(),
        });
        return;
    }

    match kind.as_str() {
        "http-request-jq" | "http-response-jq" => {
            let phase = if kind.starts_with("http-request") {
                XoHttpPhase::Request
            } else {
                XoHttpPhase::Response
            };
            let expr = unquote(rest);
            if let Err(err) = validate_jq_syntax(&expr) {
                module.degraded_items.push(XoDegradedItem {
                    line: line_no,
                    section: "body rewrite".into(),
                    raw_key: kind,
                    reason: format!("invalid jq skipped: {err}"),
                });
                return;
            }
            module.jq_filters.push(XoJqFilterRule {
                phase,
                url_pattern: url_pat.to_owned(),
                expr,
                source_line: line_no,
            });
        }
        "http-request" | "http-response" => {
            let phase = if kind == "http-request" {
                XoHttpPhase::Request
            } else {
                XoHttpPhase::Response
            };
            let Some((pat, rep)) = rest.split_once(' ') else {
                module.degraded_items.push(XoDegradedItem {
                    line: line_no,
                    section: "body rewrite".into(),
                    raw_key: kind,
                    reason: "missing replacement in regex body rewrite".into(),
                });
                return;
            };
            module.body_regex_rewrites.push(XoBodyRegexRule {
                phase,
                url_pattern: url_pat.to_owned(),
                pattern: pat.trim().to_owned(),
                replacement: rep.trim().to_owned(),
                source_line: line_no,
            });
        }
        _ => module.degraded_items.push(XoDegradedItem {
            line: line_no,
            section: "body rewrite".into(),
            raw_key: kind,
            reason: "unsupported body rewrite directive".into(),
        }),
    }
}

pub(crate) fn parse_map_local_line(line: &str, line_no: usize, module: &mut XoModuleIR) {
    let mut parts = line.splitn(2, char::is_whitespace);
    let url_pat = parts.next().unwrap_or("").trim();
    let opts = parts.next().unwrap_or("").trim();
    if url_pat.is_empty() || opts.is_empty() {
        return;
    }
    let mut data_type = "text".to_owned();
    let mut payload = String::new();
    let mut status_code = 200u16;
    let mut remote_url = None;

    for kv in opts.split(',') {
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = unquote(v.trim());
        match key.as_str() {
            "data-type" => data_type = val.to_ascii_lowercase(),
            "data" => {
                if val.starts_with("http://") || val.starts_with("https://") {
                    remote_url = Some(val.clone());
                } else if val.starts_with("file://") || val.starts_with('/') {
                    module.rejected_directives.push(format!(
                        "line {line_no}: map-local arbitrary filesystem path rejected"
                    ));
                    return;
                }
                payload = val;
            }
            "status-code" => {
                status_code = val.parse::<u16>().unwrap_or(200);
            }
            _ => {}
        }
    }

    module.map_locals.push(XoMapLocalRule {
        url_pattern: url_pat.to_owned(),
        data_type,
        payload,
        status_code,
        remote_url,
        source_line: line_no,
    });
}

pub(crate) fn parse_script_line(
    line: &str,
    line_no: usize,
    dialect: XoModuleDialect,
    module: &mut XoModuleIR,
) {
    let Some((name_raw, params_raw)) = line.split_once('=') else {
        return;
    };
    let name = name_raw.trim().to_owned();
    let mut kind = XoScriptKind::Generic;
    let mut pattern = String::new();
    let mut requires_body = false;
    let mut binary_body_mode = false;
    let mut max_size_bytes = None;
    let mut timeout_ms = 1000u64;
    let mut script_path = None;
    let mut argument = None;

    for kv in params_raw.split(',') {
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = unquote(v.trim());
        match key.as_str() {
            "type" => {
                kind = match val.to_ascii_lowercase().as_str() {
                    "http-request" => XoScriptKind::HttpRequest,
                    "http-response" => XoScriptKind::HttpResponse,
                    "cron" => XoScriptKind::Cron,
                    "event" => XoScriptKind::Event,
                    _ => XoScriptKind::Generic,
                };
            }
            "pattern" => pattern = val,
            "requires-body" => requires_body = val == "1" || val.eq_ignore_ascii_case("true"),
            "binary-body-mode" => {
                binary_body_mode = val == "1" || val.eq_ignore_ascii_case("true");
            }
            "max-size" => max_size_bytes = val.parse::<usize>().ok(),
            "timeout" => {
                if let Ok(secs) = val.parse::<u64>() {
                    timeout_ms = secs.saturating_mul(1000).clamp(100, 5000);
                }
            }
            "script-path" => script_path = Some(val),
            "argument" => argument = Some(val),
            _ => {}
        }
    }

    let exec_host = match kind {
        XoScriptKind::HttpRequest | XoScriptKind::HttpResponse | XoScriptKind::EchoResponse => {
            XoScriptExecHost::DataPlane
        }
        XoScriptKind::Cron | XoScriptKind::Event | XoScriptKind::Generic => {
            XoScriptExecHost::HostAppOnly
        }
    };

    module.scripts.push(XoScriptSpec {
        name,
        dialect,
        kind,
        exec_host,
        pattern,
        requires_body,
        binary_body_mode,
        max_size_bytes,
        timeout_ms,
        script_path,
        inline_source: None,
        argument,
        source_line: line_no,
    });
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t.get(1..t.len() - 1).unwrap_or(t).to_owned()
    } else {
        t.to_owned()
    }
}
