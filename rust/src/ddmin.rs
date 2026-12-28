//! Bounded structural JSON delta-shrinking (Zeller ddmin step generator).

use std::collections::BTreeMap;

use crate::canonical::JsonVal;

pub const MAX_DDMIN_STEPS: usize = 256;

pub fn generate_shrink_candidates(val: &JsonVal, max_candidates: usize) -> Vec<JsonVal> {
    let cap = max_candidates.min(MAX_DDMIN_STEPS);
    let mut out = Vec::new();
    match val {
        JsonVal::Obj(map) => collect_obj_candidates(map, cap, &mut out),
        JsonVal::Arr(items) => collect_arr_candidates(items, cap, &mut out),
        JsonVal::Str(s) => collect_str_candidates(s, cap, &mut out),
        _ => {}
    }
    out
}

fn collect_obj_candidates(
    map: &BTreeMap<String, JsonVal>,
    cap: usize,
    out: &mut Vec<JsonVal>,
) {
    if map.is_empty() {
        return;
    }
    let keys: Vec<String> = map.keys().cloned().collect();
    let mid = keys.len() / 2;
    if keys.len() > 1 {
        push_subset_obj(map, &keys[..mid], cap, out);
        push_subset_obj(map, &keys[mid..], cap, out);
    }
    for k in &keys {
        if out.len() >= cap {
            break;
        }
        let mut copy = map.clone();
        copy.remove(k);
        out.push(JsonVal::Obj(copy));
    }
}

fn push_subset_obj(
    map: &BTreeMap<String, JsonVal>,
    keep: &[String],
    cap: usize,
    out: &mut Vec<JsonVal>,
) {
    if out.len() >= cap {
        return;
    }
    let mut sub = BTreeMap::new();
    for k in keep {
        if let Some(v) = map.get(k) {
            sub.insert(k.clone(), v.clone());
        }
    }
    out.push(JsonVal::Obj(sub));
}

fn collect_arr_candidates(items: &[JsonVal], cap: usize, out: &mut Vec<JsonVal>) {
    if items.is_empty() {
        return;
    }
    let mid = items.len() / 2;
    if items.len() > 1 {
        out.push(JsonVal::Arr(items[..mid].to_vec()));
        if out.len() < cap {
            out.push(JsonVal::Arr(items[mid..].to_vec()));
        }
    }
    for idx in 0..items.len() {
        if out.len() >= cap {
            break;
        }
        let mut copy = items.to_vec();
        copy.remove(idx);
        out.push(JsonVal::Arr(copy));
    }
}

fn collect_str_candidates(s: &str, cap: usize, out: &mut Vec<JsonVal>) {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 1 {
        return;
    }
    let mid = chars.len() / 2;
    if out.len() < cap {
        out.push(JsonVal::Str(chars[..mid].iter().collect()));
    }
    if out.len() < cap {
        out.push(JsonVal::Str(chars[mid..].iter().collect()));
    }
}
