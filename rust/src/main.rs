#![forbid(unsafe_code)]
//! Pure Safe Rust worker for witness-parity.

mod canonical;
mod ddmin;
mod observability;

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use canonical::{parse_json, sha256_hex, to_canonical_json, JsonVal};
use ddmin::generate_shrink_candidates;
use observability::{classify_oracle_flags, compute_msa_metrics};

const MAX_STDIN_BYTES: usize = 4_194_304;

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.len() > MAX_STDIN_BYTES {
            let err = err_json("SECURITY_ERR", "payload exceeds 4 MiB limit");
            let _ = writeln!(out, "{err}");
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = handle_line(trimmed);
        if writeln!(out, "{resp}").is_err() {
            break;
        }
        let _ = out.flush();
    }
}

fn handle_line(line: &str) -> String {
    let parsed = match parse_json(line) {
        Ok(JsonVal::Obj(map)) => map,
        Ok(_) => return err_json("PARSE_ERR", "request must be a JSON object"),
        Err(msg) => return err_json("PARSE_ERR", &msg),
    };
    let op = match parsed.get("op") {
        Some(JsonVal::Str(s)) => s.as_str(),
        _ => return err_json("PARSE_ERR", "missing string field 'op'"),
    };
    dispatch_op(op, &parsed)
}

fn dispatch_op(op: &str, req: &BTreeMap<String, JsonVal>) -> String {
    match op {
        "ping" => "{\"ok\":true,\"pong\":true,\"version\":\"0.1.0\"}".to_string(),
        "canonical_sha256" => handle_canonical_sha256(req),
        "delta_shrink_step" => handle_delta_shrink_step(req),
        "classify_oracles_ast" => handle_classify_oracles(req),
        "compute_msa_score" => handle_compute_msa(req),
        _ => err_json("PARSE_ERR", "unknown op"),
    }
}

fn handle_canonical_sha256(req: &BTreeMap<String, JsonVal>) -> String {
    let val = match req.get("value") {
        Some(v) => v,
        None => return err_json("PARSE_ERR", "missing field 'value'"),
    };
    let cjson = to_canonical_json(val);
    let digest = sha256_hex(cjson.as_bytes());
    let mut resp = BTreeMap::new();
    resp.insert("ok".to_string(), JsonVal::Bool(true));
    resp.insert("canonical_json".to_string(), JsonVal::Str(cjson));
    resp.insert("sha256".to_string(), JsonVal::Str(digest));
    to_canonical_json(&JsonVal::Obj(resp))
}

fn handle_delta_shrink_step(req: &BTreeMap<String, JsonVal>) -> String {
    let val = match req.get("value") {
        Some(v) => v,
        None => return err_json("PARSE_ERR", "missing field 'value'"),
    };
    let max_cand = match req.get("max_candidates") {
        Some(JsonVal::Int(n)) if *n > 0 => (*n as usize).min(256),
        _ => 32,
    };
    let cands = generate_shrink_candidates(val, max_cand);
    let mut resp = BTreeMap::new();
    resp.insert("ok".to_string(), JsonVal::Bool(true));
    resp.insert("candidates".to_string(), JsonVal::Arr(cands));
    to_canonical_json(&JsonVal::Obj(resp))
}

fn handle_classify_oracles(req: &BTreeMap<String, JsonVal>) -> String {
    let flags = match req.get("flags") {
        Some(JsonVal::Obj(m)) => m,
        _ => return err_json("TYPE_ERR", "missing object field 'flags'"),
    };
    let (color, hits) = classify_oracle_flags(flags);
    let hit_vals: Vec<JsonVal> = hits.into_iter().map(|s| JsonVal::Str(s.to_string())).collect();
    let mut resp = BTreeMap::new();
    resp.insert("ok".to_string(), JsonVal::Bool(true));
    resp.insert("verdict".to_string(), JsonVal::Str(color.to_string()));
    resp.insert("patterns".to_string(), JsonVal::Arr(hit_vals));
    to_canonical_json(&JsonVal::Obj(resp))
}

fn handle_compute_msa(req: &BTreeMap<String, JsonVal>) -> String {
    let white = match req.get("white_count") {
        Some(JsonVal::Int(n)) => *n,
        _ => return err_json("TYPE_ERR", "missing int field 'white_count'"),
    };
    let black = match req.get("black_count") {
        Some(JsonVal::Int(n)) => *n,
        _ => return err_json("TYPE_ERR", "missing int field 'black_count'"),
    };
    let (ratio, grr_pct, ndc, verdict) = compute_msa_metrics(white, black);
    let mut resp = BTreeMap::new();
    resp.insert("ok".to_string(), JsonVal::Bool(true));
    resp.insert("sensitivity_ratio".to_string(), JsonVal::Float(ratio));
    resp.insert("grr_pct".to_string(), JsonVal::Float(grr_pct));
    resp.insert("ndc".to_string(), JsonVal::Int(ndc));
    resp.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    to_canonical_json(&JsonVal::Obj(resp))
}

fn err_json(err_class: &str, msg: &str) -> String {
    let mut resp = BTreeMap::new();
    resp.insert("ok".to_string(), JsonVal::Bool(false));
    resp.insert("err_class".to_string(), JsonVal::Str(err_class.to_string()));
    resp.insert("error".to_string(), JsonVal::Str(msg.to_string()));
    to_canonical_json(&JsonVal::Obj(resp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ping() {
        let out = handle_line("{\"op\":\"ping\"}");
        assert!(out.contains("\"pong\":true"));
    }

    #[test]
    fn test_neg_zero_tagged_distinct_from_pos_zero() {
        let neg = handle_line("{\"op\":\"canonical_sha256\",\"value\":-0.0}");
        let pos = handle_line("{\"op\":\"canonical_sha256\",\"value\":0.0}");
        assert!(neg.contains("__float__"));
        assert!(!pos.contains("__float__"));
        assert_ne!(neg, pos);
    }

    #[test]
    fn test_canonical_key_sorting() {
        let a = handle_line("{\"op\":\"canonical_sha256\",\"value\":{\"b\":1,\"a\":2}}");
        let b = handle_line("{\"op\":\"canonical_sha256\",\"value\":{\"a\":2,\"b\":1}}");
        assert_eq!(a, b);
    }

    #[test]
    fn test_ddmin_candidates_bounded() {
        let out = handle_line("{\"op\":\"delta_shrink_step\",\"value\":{\"a\":1,\"b\":2,\"c\":3}}");
        assert!(out.contains("\"ok\":true"));
        assert!(out.contains("\"candidates\":["));
    }

    #[test]
    fn test_classify_oracles_white_and_black() {
        let black = handle_line("{\"op\":\"classify_oracles_ast\",\"flags\":{\"tautology_bool\":true}}");
        let white = handle_line("{\"op\":\"classify_oracles_ast\",\"flags\":{}}");
        assert!(black.contains("\"verdict\":\"BLACK\""));
        assert!(black.contains("TAUTOLOGY_BOOL"));
        assert!(white.contains("\"verdict\":\"WHITE\""));
    }

    #[test]
    fn test_compute_msa_score() {
        let out = handle_line("{\"op\":\"compute_msa_score\",\"white_count\":9,\"black_count\":1}");
        assert!(out.contains("\"verdict\":\"BLACK\""));
        assert!(out.contains("\"sensitivity_ratio\":0.9"));
    }
}
