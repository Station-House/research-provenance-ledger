//! RFC 8785 (JCS) canonical JSON, as the platform's commitment hashes it: object keys sorted by
//! their UTF-16 code units, no whitespace, strings escaped exactly as ECMAScript's
//! `JSON.stringify` escapes them, and integers as plain decimals.
//!
//! - **Strings.** `"` and `\` as `\"` and `\\`; U+0008, U+0009, U+000A, U+000C and U+000D as
//!   `\b`, `\t`, `\n`, `\f` and `\r`; every other control character below U+0020 as `\u00xx`
//!   with lowercase hex digits; everything else literally, as UTF-8: non-ASCII, U+007F, and
//!   U+2028 and U+2029 included (`JSON.stringify` doesn't escape them). A lone surrogate can't
//!   occur: a Rust `String` holds none, and `serde_json` refuses one in a `\u` escape (the
//!   platform refuses one in every committed text too).
//! - **Numbers.** Integers only, written as plain decimals, and only within ±(2^53 − 1), where
//!   an ECMAScript number is exact. A fraction, an exponent or `-0` (`serde_json` reads them
//!   as floats) and a larger integer are refused: the platform's payload has one number,
//!   `schema_version`, a small integer, and a value it couldn't have hashed is never guessed at.
//! - **Keys** are sorted by UTF-16 code units (RFC 8785 §3.2.3, ECMAScript's default sort).
//!   This is **not** code-point order: a key with a character above U+FFFF (a surrogate pair,
//!   starting `0xD800..=0xDBFF`) sorts **before** a key with a character in
//!   `U+E000..=U+FFFF` at the same position, while Python's `sort_keys=True` (code points)
//!   sorts it after. The commitment's keys are ASCII, where the two orders agree.

use std::{cmp::Ordering, fmt::Write as _};

use serde_json::Value;

/// The largest integer an ECMAScript number holds exactly: 2^53 − 1.
pub const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// Why a value has no canonical form here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonError {
    /// A number that isn't an integer (a fraction, an exponent, `-0`).
    NotAnInteger,
    /// An integer beyond ±(2^53 − 1).
    UnsafeInteger,
}

impl std::fmt::Display for CanonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAnInteger => f.write_str("a number that isn't an integer"),
            Self::UnsafeInteger => f.write_str("an integer beyond 2^53 - 1 in magnitude"),
        }
    }
}

impl std::error::Error for CanonError {}

/// `a` and `b` compared by their UTF-16 code units (RFC 8785 §3.2.3).
#[must_use]
pub fn utf16_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// `value`'s canonical JSON.
///
/// # Errors
///
/// [`CanonError`] for a number this canonical form refuses (see the module documentation).
pub fn canonical(value: &Value) -> Result<String, CanonError> {
    let mut out = String::new();
    write_value(&mut out, value)?;
    Ok(out)
}

fn write_value(out: &mut String, value: &Value) -> Result<(), CanonError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            let Some(i) = n.as_i64() else {
                return Err(if n.as_u64().is_some() {
                    CanonError::UnsafeInteger
                } else {
                    CanonError::NotAnInteger
                });
            };
            if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) {
                return Err(CanonError::UnsafeInteger);
            }
            out.push_str(&i.to_string());
        }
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
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| utf16_cmp(a, b));
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_value(out, &map[key])?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// `s` as `JSON.stringify` writes a string.
fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn escapes_as_json_stringify() {
        let s = "q\" b\\ \u{8}\u{c}\n\r\t \u{0}\u{1}\u{1f} \u{7f} \u{2028}\u{2029} é 日 🙂 /";
        assert_eq!(
            canonical(&json!(s)).unwrap(),
            "\"q\\\" b\\\\ \\b\\f\\n\\r\\t \\u0000\\u0001\\u001f \u{7f} \u{2028}\u{2029} é 日 🙂 /\""
        );
    }

    #[test]
    fn numbers() {
        assert_eq!(canonical(&json!(0)).unwrap(), "0");
        assert_eq!(canonical(&json!(-17)).unwrap(), "-17");
        assert_eq!(
            canonical(&json!(MAX_SAFE_INTEGER)).unwrap(),
            "9007199254740991"
        );
        assert_eq!(
            canonical(&json!(-MAX_SAFE_INTEGER)).unwrap(),
            "-9007199254740991"
        );
        assert_eq!(
            canonical(&json!(MAX_SAFE_INTEGER + 1)),
            Err(CanonError::UnsafeInteger)
        );
        assert_eq!(
            canonical(&json!(-MAX_SAFE_INTEGER - 1)),
            Err(CanonError::UnsafeInteger)
        );
        assert_eq!(canonical(&json!(u64::MAX)), Err(CanonError::UnsafeInteger));
        for text in ["1.0", "1e2", "-0", "0.5", "18446744073709551616"] {
            let v: Value = serde_json::from_str(text).unwrap();
            assert!(canonical(&v).is_err(), "{text}");
        }
        // Inside an object too.
        assert!(canonical(&json!({"a": [1, 2.5]})).is_err());
    }

    #[test]
    fn structure() {
        assert_eq!(
            canonical(&json!({"b": [true, false, null, {}], "a": {"y": [], "x": "1"}})).unwrap(),
            r#"{"a":{"x":"1","y":[]},"b":[true,false,null,{}]}"#
        );
    }

    /// RFC 8785 §3.2.3 orders keys by UTF-16 code units. U+1F600 is the surrogate pair
    /// D83D DE00, below U+FB01's single unit, so it sorts first; Python's `sort_keys=True`
    /// (code points: 0x1F600 > 0xFB01) would put it last. ASCII keys sort alike either way.
    #[test]
    fn keys_sort_by_utf16_code_units_not_code_points() {
        let v = json!({"\u{fb01}": 1, "\u{1f600}": 2, "z": 3, "\u{e9}": 4, "Z": 5});
        assert_eq!(
            canonical(&v).unwrap(),
            "{\"Z\":5,\"z\":3,\"\u{e9}\":4,\"\u{1f600}\":2,\"\u{fb01}\":1}"
        );
        assert_eq!(utf16_cmp("\u{1f600}", "\u{fb01}"), Ordering::Less);
        assert!('\u{1f600}' > '\u{fb01}');
        // A prefix sorts first.
        assert_eq!(utf16_cmp("ab", "abc"), Ordering::Less);
        // The RFC 8785 §3.2.3 example's key order.
        let rfc = json!({
            "\u{20ac}": "Euro Sign", "\r": "Carriage Return", "\u{fb33}": "Hebrew Letter Dalet With Dagesh",
            "1": "One", "\u{1f600}": "Emoji: Grinning Face", "\u{80}": "Control", "\u{f6}": "Latin Small Letter O With Diaeresis"
        });
        assert_eq!(
            canonical(&rfc).unwrap(),
            "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\
             \"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\
             \"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
        );
    }
}
