//! RFC 8785 JSON Canonicalization Scheme.
//!
//! A response signature covers a hash of the request's content and a hash of the
//! answer. The phone, the chat bot, the server and the `steery` binary each hold their
//! own copy of those values and must hash identical bytes, so the serialisation is
//! fixed by specification rather than by whichever library each of them happens to use:
//! object members in UTF-16 code-unit order, no insignificant whitespace, the shortest
//! round-tripping form of each number as ECMAScript prints it, and the minimal string
//! escaping JSON allows.

use std::fmt::Write as _;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// The only way canonicalisation fails: a number JSON itself cannot express.
///
/// Parsed JSON never contains one — `serde_json` refuses to parse `NaN` and the
/// infinities — so this is reachable only from a `Value` built in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error;

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("value holds a number JSON cannot represent")
    }
}

impl std::error::Error for Error {}

/// The canonical serialisation of `value`.
pub fn to_string(value: &Value) -> Result<String, Error> {
    let mut out = String::new();
    write_value(&mut out, value)?;
    Ok(out)
}

/// Hex SHA-256 of the canonical serialisation — the form every hash in the signature
/// message takes.
pub fn sha256(value: &Value) -> Result<String, Error> {
    Ok(sha256_hex(to_string(value)?.as_bytes()))
}

/// Hex SHA-256 of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn write_value(out: &mut String, value: &Value) -> Result<(), Error> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => write_number(out, n)?,
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            // `serde_json`'s map orders by Rust string comparison (code points) or by
            // insertion; RFC 8785 orders by UTF-16 code units. The two disagree
            // whenever a key mixes astral characters with U+E000..U+FFFF, so the order
            // is recomputed here rather than inherited.
            let mut keys: Vec<&String> = members.keys().collect();
            keys.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_value(out, &members[key])?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// JSON's minimal escaping: the two mandatory escapes, the five short control escapes,
/// `\u00xx` for the remaining control characters, and every other character literally.
/// UTF-8 output, so no `\u` escape is ever emitted for a non-control character.
fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{9}' => out.push_str("\\t"),
            '\u{a}' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\u{d}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// RFC 8785 defines JSON numbers as IEEE 754 doubles printed by ECMAScript's
/// `Number::toString`. Integers are therefore exact only to 2^53 — which is the
/// property every non-Rust signer has anyway, so converting here is what keeps the
/// hashes equal rather than what loses information.
fn write_number(out: &mut String, n: &serde_json::Number) -> Result<(), Error> {
    let value = n.as_f64().ok_or(Error)?;
    if !value.is_finite() {
        return Err(Error);
    }
    write_double(out, value);
    Ok(())
}

/// ECMA-262 `Number::toString` (radix 10) over the shortest round-tripping decimal.
fn write_double(out: &mut String, value: f64) {
    if value == 0.0 {
        // Covers -0.0: ECMAScript prints it as "0".
        out.push('0');
        return;
    }
    if value < 0.0 {
        out.push('-');
    }
    // ryu emits the shortest round-tripping decimal, either `ddd.ddd` or `d.ddde±dd`.
    // Splitting it back into digits and a decimal exponent is what the ECMAScript
    // rules are written in terms of.
    let mut buffer = ryu::Buffer::new();
    let printed = buffer.format_finite(value.abs());
    let (mantissa, exponent) = match printed.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().expect("ryu exponent is an integer")),
        None => (printed, 0),
    };
    let (int_part, frac_part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let mut digits: String = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);
    // `n` is the position of the decimal point relative to the first digit: the value
    // is 0.digits × 10^n.
    let mut n = int_part.len() as i32 + exponent;
    let trimmed = digits.trim_start_matches('0');
    n -= (digits.len() - trimmed.len()) as i32;
    let digits = trimmed.trim_end_matches('0');
    let k = digits.len() as i32;

    if k <= n && n <= 21 {
        out.push_str(digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..-n {
            out.push('0');
        }
        out.push_str(digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        let e = n - 1;
        out.push(if e < 0 { '-' } else { '+' });
        let _ = write!(out, "{}", e.abs());
    }
}
