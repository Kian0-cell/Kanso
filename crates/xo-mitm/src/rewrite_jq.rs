//! `jaq-core 3.1.2` JSON rewrite engine with:
//! - JSON nesting depth pre-scan (`<= max_nesting`),
//! - bounded isolated worker execution with hard timeout,
//! - single-output collection and byte cap,
//! - strict RFC 8259 `XJON` firewall (rejects `NaN` / `Infinity` / non-string object keys).

use std::sync::mpsc;
use std::time::Duration;

use jaq_core::load::{Arena, File, Loader};
use jaq_core::{Compiler, Ctx, Vars, data, unwrap_valr};
use jaq_json::{Map, Num, Rc as JqRc, Val};
use regex_lite::Regex;
use xo_core::XoError;

use crate::store::{XoStoredJqRule, XoStoredPhase};

/// Scan raw JSON bytes to reject deeply nested payloads before invoking `jaq`.
pub fn check_json_nesting(raw: &[u8], max_nesting: usize) -> Result<(), XoError> {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for &b in raw {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth = depth
                    .checked_add(1)
                    .ok_or_else(|| XoError::MitmJqError("json depth overflow".into()))?;
                if depth > max_nesting {
                    return Err(XoError::MitmJqError(format!(
                        "json nesting {depth} exceeds limit {max_nesting}"
                    )));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Reject dangerous jq expressions (recursive `def`, unbounded loop builtins,
/// extreme expression nesting) before `jaq` can overflow the stack or spin forever.
pub fn validate_jq_safety(expr: &str) -> Result<(), XoError> {
    if expr.len() > 4096 {
        return Err(XoError::MitmJqError("jq expression exceeds 4096 bytes".into()));
    }
    let mut depth = 0usize;
    for ch in expr.chars() {
        match ch {
            '(' | '[' | '{' => {
                depth = depth.saturating_add(1);
                if depth > 32 {
                    return Err(XoError::MitmJqError("jq expression nesting too deep".into()));
                }
            }
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }

    let lower = expr.to_ascii_lowercase();
    // Block unbounded loop / recursion constructs that cannot be pre-empted inside jaq.
    if lower.contains("def ") {
        // Parse every `def <name>` and reject if `<name>` appears anywhere in its body.
        let mut rest = expr;
        let mut def_count = 0usize;
        while let Some(pos) = rest.find("def ") {
            def_count += 1;
            if def_count > 4 {
                return Err(XoError::MitmJqError("too many jq def blocks".into()));
            }
            let after_def = rest.get(pos + 4..).unwrap_or("").trim_start();
            let name_end = after_def
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after_def.len());
            let name = after_def.get(..name_end).unwrap_or("");
            let body_start = after_def
                .find(':')
                .map(|i| i + 1)
                .unwrap_or(name_end);
            let after_colon = after_def.get(body_start..).unwrap_or("");
            let body_end = after_colon.find(';').unwrap_or(after_colon.len());
            let body = after_colon.get(..body_end).unwrap_or("");
            if !name.is_empty() && contains_ident_word(body, name) {
                return Err(XoError::MitmJqError(format!(
                    "recursive jq function '{name}' blocked"
                )));
            }
            rest = after_colon.get(body_end..).unwrap_or("");
        }
    }
    for kw in ["recurse", "while(", "until(", "repeat("] {
        if lower.contains(kw) {
            return Err(XoError::MitmJqError(format!(
                "unbounded jq builtin '{kw}' blocked"
            )));
        }
    }
    Ok(())
}

fn contains_ident_word(haystack: &str, ident: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = haystack.get(start..).and_then(|s| s.find(ident)) {
        let abs = start + rel;
        let end = abs + ident.len();
        let prev_ok = abs == 0
            || haystack
                .get(..abs)
                .and_then(|s| s.chars().next_back())
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        let next_ok = haystack
            .get(end..)
            .and_then(|s| s.chars().next())
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        if prev_ok && next_ok {
            return true;
        }
        start = end;
    }
    false
}

/// Apply all matching `jaq` filter rules sequentially with timeout and `XJON` validation.
pub fn apply_jq_rewrites(
    url: &str,
    phase: XoStoredPhase,
    body: &[u8],
    rules: &[XoStoredJqRule],
    max_bytes: usize,
    max_nesting: usize,
    timeout_ms: u64,
) -> Result<(Vec<u8>, bool), XoError> {
    let matched: Vec<String> = rules
        .iter()
        .filter(|r| r.phase == phase)
        .filter(|r| Regex::new(&r.url_pattern).is_ok_and(|re| re.is_match(url)))
        .map(|r| r.expr.clone())
        .collect();
    if matched.is_empty() {
        return Ok((body.to_vec(), false));
    }

    // Must be valid strict RFC 8259 JSON before entering `jaq`.
    check_json_nesting(body, max_nesting)?;
    let mut current: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| XoError::MitmJqError(format!("body is not strict json: {e}")))?;
    let mut changed = false;

    for expr in matched {
        validate_jq_safety(&expr)?;
        let input_clone = current.clone();
        let (tx, rx) = mpsc::channel();
        let spawn_res = std::thread::Builder::new()
            .name("xo-jq".into())
            .stack_size(1024 * 1024)
            .spawn(move || {
                let res = run_single_jq(&expr, input_clone);
                let _ = tx.send(res);
            });
        if let Err(e) = spawn_res {
            return Err(XoError::MitmJqError(format!("jq worker spawn failed: {e}")));
        }

        let next_opt = rx
            .recv_timeout(Duration::from_millis(timeout_ms))
            .map_err(|_| XoError::MitmJqError(format!("jq timed out after {timeout_ms}ms")))??;

        if let Some(next_val) = next_opt {
            let encoded = serde_json::to_vec(&next_val)
                .map_err(|e| XoError::MitmJqError(format!("strict json serialize failed: {e}")))?;
            if encoded.len() > max_bytes {
                return Err(XoError::MitmBodyTooLarge {
                    limit: max_bytes,
                    actual: Some(encoded.len()),
                });
            }
            if next_val != current {
                current = next_val;
                changed = true;
            }
        }
    }

    if changed {
        let out = serde_json::to_vec(&current)
            .map_err(|e| XoError::MitmJqError(format!("json encode failed: {e}")))?;
        Ok((out, true))
    } else {
        Ok((body.to_vec(), false))
    }
}

fn run_single_jq(expr: &str, input: serde_json::Value) -> Result<Option<serde_json::Value>, XoError> {
    if expr.len() > 4096 {
        return Err(XoError::MitmJqError("jq expression too long".into()));
    }
    let arena = Arena::default();
    let defs = jaq_core::defs()
        .chain(jaq_std::defs())
        .chain(jaq_json::defs());
    let funs = jaq_core::funs()
        .chain(jaq_std::funs())
        .chain(jaq_json::funs());
    let loader = Loader::new(defs);
    let modules = loader
        .load(
            &arena,
            File {
                code: expr,
                path: (),
            },
        )
        .map_err(|errs| XoError::MitmJqError(format!("jq parse error ({} issue(s))", errs.len())))?;
    let filter: jaq_core::Filter<data::JustLut<Val>> = Compiler::default()
        .with_funs(funs)
        .compile(modules)
        .map_err(|errs| {
            XoError::MitmJqError(format!("jq compile error ({} issue(s))", errs.len()))
        })?;

    let jq_in = json_to_jq_val(input)?;
    let ctx = Ctx::<data::JustLut<Val>>::new(&filter.lut, Vars::new([]));
    let mut out = filter.id.run((ctx, jq_in)).map(unwrap_valr);
    let Some(first) = out.next() else {
        return Ok(None);
    };
    let val = first.map_err(|e| XoError::MitmJqError(format!("jq runtime error: {e}")))?;
    // Strict XJON firewall: reject NaN/Infinity/non-string keys before serializing back.
    let strict = jq_val_to_strict_json(val)?;
    Ok(Some(strict))
}

fn json_to_jq_val(val: serde_json::Value) -> Result<Val, XoError> {
    Ok(match val {
        serde_json::Value::Null => Val::Null,
        serde_json::Value::Bool(b) => Val::Bool(b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Val::Num(Num::from_integral(i))
            } else if let Some(u) = n.as_u64() {
                Val::Num(Num::from_integral(u))
            } else if let Some(f) = n.as_f64() {
                Val::Num(Num::Float(f))
            } else {
                return Err(XoError::MitmJqError("invalid json number".into()));
            }
        }
        serde_json::Value::String(s) => Val::utf8_str(s),
        serde_json::Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(json_to_jq_val(item)?);
            }
            Val::Arr(JqRc::new(out))
        }
        serde_json::Value::Object(obj) => {
            let mut map = Map::default();
            for (k, v) in obj {
                map.insert(Val::utf8_str(k), json_to_jq_val(v)?);
            }
            Val::obj(map)
        }
    })
}

fn jq_val_to_strict_json(val: Val) -> Result<serde_json::Value, XoError> {
    match val {
        Val::Null => Ok(serde_json::Value::Null),
        Val::Bool(b) => Ok(serde_json::Value::Bool(b)),
        Val::Num(n) => match n {
            Num::Int(i) => Ok(serde_json::json!(i)),
            Num::BigInt(bi) => bi
                .to_string()
                .parse::<serde_json::Value>()
                .map_err(|_| XoError::MitmJqError("bigint out of JSON range (XJON)".into())),
            Num::Float(f) => serde_json::Number::from_f64(f)
                .map(serde_json::Value::Number)
                .ok_or_else(|| XoError::MitmJqError("NaN/Infinity blocked (XJON)".into())),
            Num::Dec(s) => {
                if let Ok(i) = s.parse::<i64>() {
                    Ok(serde_json::json!(i))
                } else if let Ok(f) = s.parse::<f64>() {
                    serde_json::Number::from_f64(f)
                        .map(serde_json::Value::Number)
                        .ok_or_else(|| XoError::MitmJqError("non-finite decimal blocked (XJON)".into()))
                } else {
                    Err(XoError::MitmJqError("invalid decimal token (XJON)".into()))
                }
            }
        },
        Val::TStr(s) | Val::BStr(s) => {
            let text = std::str::from_utf8(&s)
                .map_err(|_| XoError::MitmJqError("non-UTF8 byte string blocked (XJON)".into()))?;
            Ok(serde_json::Value::String(text.to_owned()))
        }
        Val::Arr(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr.iter() {
                out.push(jq_val_to_strict_json(item.clone())?);
            }
            Ok(serde_json::Value::Array(out))
        }
        Val::Obj(obj) => {
            let mut map = serde_json::Map::with_capacity(obj.len());
            for (k, v) in obj.iter() {
                let key = match k {
                    Val::TStr(s) | Val::BStr(s) => std::str::from_utf8(s)
                        .map_err(|_| XoError::MitmJqError("non-UTF8 object key blocked (XJON)".into()))?
                        .to_owned(),
                    _ => {
                        return Err(XoError::MitmJqError(
                            "non-string object key blocked (XJON)".into(),
                        ));
                    }
                };
                map.insert(key, jq_val_to_strict_json(v.clone())?);
            }
            Ok(serde_json::Value::Object(map))
        }
    }
}
