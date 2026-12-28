//! Minimal zero-dependency JSON parser, IEEE-754 canonicalizer, and FIPS 180-4 SHA-256.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

pub fn parse_json(input: &str) -> Result<JsonVal, String> {
    let bytes = input.as_bytes();
    let (val, idx) = parse_value(bytes, skip_ws(bytes, 0))?;
    let end = skip_ws(bytes, idx);
    if end != bytes.len() {
        return Err("trailing characters after JSON value".to_string());
    }
    Ok(val)
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    i
}

fn parse_value(b: &[u8], i: usize) -> Result<(JsonVal, usize), String> {
    if i >= b.len() {
        return Err("unexpected end of JSON".to_string());
    }
    match b[i] {
        b'n' => parse_literal(b, i, b"null", JsonVal::Null),
        b't' => parse_literal(b, i, b"true", JsonVal::Bool(true)),
        b'f' => parse_literal(b, i, b"false", JsonVal::Bool(false)),
        b'"' => parse_string(b, i).map(|(s, next)| (JsonVal::Str(s), next)),
        b'[' => parse_array(b, i),
        b'{' => parse_object(b, i),
        b'-' | b'0'..=b'9' => parse_number(b, i),
        _ => Err(format!("unexpected byte at offset {i}")),
    }
}

fn parse_literal(b: &[u8], i: usize, lit: &[u8], val: JsonVal) -> Result<(JsonVal, usize), String> {
    if b.len() >= i + lit.len() && &b[i..i + lit.len()] == lit {
        Ok((val, i + lit.len()))
    } else {
        Err(format!("invalid literal at offset {i}"))
    }
}

fn parse_string(b: &[u8], i: usize) -> Result<(String, usize), String> {
    let mut pos = i + 1;
    let mut out = String::new();
    while pos < b.len() {
        let ch = b[pos];
        if ch == b'"' {
            return Ok((out, pos + 1));
        }
        if ch == b'\\' {
            let (esc, next) = parse_escape(b, pos + 1)?;
            out.push(esc);
            pos = next;
        } else {
            let s = std::str::from_utf8(&b[pos..]).map_err(|_| "invalid UTF-8".to_string())?;
            let c = s.chars().next().ok_or_else(|| "unexpected EOF".to_string())?;
            out.push(c);
            pos += c.len_utf8();
        }
    }
    Err("unterminated string".to_string())
}

fn parse_escape(b: &[u8], i: usize) -> Result<(char, usize), String> {
    if i >= b.len() {
        return Err("unterminated escape".to_string());
    }
    let ch = match b[i] {
        b'"' => '"',
        b'\\' => '\\',
        b'/' => '/',
        b'b' => '\x08',
        b'f' => '\x0c',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'u' => return parse_unicode_escape(b, i + 1),
        _ => return Err(format!("invalid escape at offset {i}")),
    };
    Ok((ch, i + 1))
}

fn parse_unicode_escape(b: &[u8], i: usize) -> Result<(char, usize), String> {
    if i + 4 > b.len() {
        return Err("short unicode escape".to_string());
    }
    let hex = std::str::from_utf8(&b[i..i + 4]).map_err(|_| "bad utf8".to_string())?;
    let code = u16::from_str_radix(hex, 16).map_err(|_| "bad hex escape".to_string())?;
    if (0xD800..=0xDBFF).contains(&code) {
        return parse_surrogate_pair(b, i + 4, code);
    }
    let c = char::from_u32(u32::from(code)).ok_or_else(|| "invalid codepoint".to_string())?;
    Ok((c, i + 4))
}

fn parse_surrogate_pair(b: &[u8], i: usize, high: u16) -> Result<(char, usize), String> {
    if i + 6 > b.len() || b[i] != b'\\' || b[i + 1] != b'u' {
        return Err("unpaired high surrogate".to_string());
    }
    let hex = std::str::from_utf8(&b[i + 2..i + 6]).map_err(|_| "bad utf8".to_string())?;
    let low = u16::from_str_radix(hex, 16).map_err(|_| "bad hex escape".to_string())?;
    if !(0xDC00..=0xDFFF).contains(&low) {
        return Err("invalid low surrogate".to_string());
    }
    let cp = 0x10000 + ((u32::from(high) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
    let c = char::from_u32(cp).ok_or_else(|| "invalid surrogate".to_string())?;
    Ok((c, i + 6))
}

fn parse_array(b: &[u8], i: usize) -> Result<(JsonVal, usize), String> {
    let mut pos = skip_ws(b, i + 1);
    let mut items = Vec::new();
    if pos < b.len() && b[pos] == b']' {
        return Ok((JsonVal::Arr(items), pos + 1));
    }
    loop {
        let (v, next) = parse_value(b, pos)?;
        items.push(v);
        pos = skip_ws(b, next);
        if pos >= b.len() {
            return Err("unterminated array".to_string());
        }
        if b[pos] == b']' {
            return Ok((JsonVal::Arr(items), pos + 1));
        }
        if b[pos] != b',' {
            return Err(format!("expected ',' in array at {pos}"));
        }
        pos = skip_ws(b, pos + 1);
    }
}

fn parse_object(b: &[u8], i: usize) -> Result<(JsonVal, usize), String> {
    let mut pos = skip_ws(b, i + 1);
    let mut map = BTreeMap::new();
    if pos < b.len() && b[pos] == b'}' {
        return Ok((JsonVal::Obj(map), pos + 1));
    }
    loop {
        if pos >= b.len() || b[pos] != b'"' {
            return Err(format!("expected string key at {pos}"));
        }
        let (key, after_key) = parse_string(b, pos)?;
        pos = skip_ws(b, after_key);
        if pos >= b.len() || b[pos] != b':' {
            return Err(format!("expected ':' at {pos}"));
        }
        pos = skip_ws(b, pos + 1);
        let (val, after_val) = parse_value(b, pos)?;
        map.insert(key, val);
        pos = skip_ws(b, after_val);
        if pos >= b.len() {
            return Err("unterminated object".to_string());
        }
        if b[pos] == b'}' {
            return Ok((JsonVal::Obj(map), pos + 1));
        }
        if b[pos] != b',' {
            return Err(format!("expected ',' in object at {pos}"));
        }
        pos = skip_ws(b, pos + 1);
    }
}

fn parse_number(b: &[u8], i: usize) -> Result<(JsonVal, usize), String> {
    let mut pos = i;
    let mut is_float = false;
    while pos < b.len() && matches!(b[pos], b'-' | b'+' | b'0'..=b'9' | b'.' | b'e' | b'E') {
        if matches!(b[pos], b'.' | b'e' | b'E') {
            is_float = true;
        }
        pos += 1;
    }
    let slice = std::str::from_utf8(&b[i..pos]).map_err(|_| "bad number utf8".to_string())?;
    if is_float || slice == "-0" {
        let f: f64 = slice.parse().map_err(|_| format!("invalid float: {slice}"))?;
        return Ok((JsonVal::Float(f), pos));
    }
    if let Ok(iv) = slice.parse::<i128>() {
        Ok((JsonVal::Int(iv), pos))
    } else {
        let f: f64 = slice.parse().map_err(|_| format!("invalid number: {slice}"))?;
        Ok((JsonVal::Float(f), pos))
    }
}

pub fn canonicalize(val: &JsonVal) -> JsonVal {
    match val {
        JsonVal::Float(f) => canonicalize_float(*f),
        JsonVal::Arr(items) => JsonVal::Arr(items.iter().map(canonicalize).collect()),
        JsonVal::Obj(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), canonicalize(v));
            }
            JsonVal::Obj(out)
        }
        other => other.clone(),
    }
}

fn canonicalize_float(f: f64) -> JsonVal {
    if f.is_nan() {
        return tagged_float("NaN");
    }
    if f.is_infinite() {
        return tagged_float(if f.is_sign_positive() { "+Inf" } else { "-Inf" });
    }
    if f == 0.0 && f.is_sign_negative() {
        return tagged_float("-0.0");
    }
    JsonVal::Float(f)
}

fn tagged_float(tag: &str) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("__float__".to_string(), JsonVal::Str(tag.to_string()));
    JsonVal::Obj(m)
}

pub fn to_canonical_json(val: &JsonVal) -> String {
    let c = canonicalize(val);
    let mut out = String::new();
    write_json(&c, &mut out);
    out
}

fn write_json(val: &JsonVal, out: &mut String) {
    match val {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonVal::Int(i) => out.push_str(&i.to_string()),
        JsonVal::Float(f) => out.push_str(&format_float(*f)),
        JsonVal::Str(s) => write_escaped_str(s, out),
        JsonVal::Arr(items) => write_arr(items, out),
        JsonVal::Obj(map) => write_obj(map, out),
    }
}

fn format_float(f: f64) -> String {
    let s = f.to_string();
    if s.contains('.') || s.contains('e') || s.contains('E') {
        s
    } else {
        format!("{s}.0")
    }
}

fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_arr(items: &[JsonVal], out: &mut String) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json(item, out);
    }
    out.push(']');
}

fn write_obj(map: &BTreeMap<String, JsonVal>, out: &mut String) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_escaped_str(k, out);
        out.push(':');
        write_json(v, out);
    }
    out.push('}');
}

pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let padded = pad_sha256(data);
    let (chunks, _) = padded.as_chunks::<64>();
    for chunk in chunks {
        compress_block(&mut h, chunk, &K);
    }
    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}

fn pad_sha256(data: &[u8]) -> Vec<u8> {
    let bit_len = (data.len() as u64) * 8;
    let mut out = Vec::with_capacity(data.len() + 72);
    out.extend_from_slice(data);
    out.push(0x80);
    while (out.len() % 64) != 56 {
        out.push(0x00);
    }
    out.extend_from_slice(&bit_len.to_be_bytes());
    out
}

fn compress_block(h: &mut [u32; 8], chunk: &[u8], k: &[u32; 64]) {
    let mut w = [0u32; 64];
    for (i, slot) in w.iter_mut().enumerate().take(16) {
        let j = i * 4;
        *slot = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(k[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    let vals = [a, b, c, d, e, f, g, hh];
    for (idx, v) in vals.iter().enumerate() {
        h[idx] = h[idx].wrapping_add(*v);
    }
}
