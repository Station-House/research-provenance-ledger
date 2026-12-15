//! RFC 3339 times as Unix milliseconds, and back.
//!
//! Parsing takes `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)` (`T`/`t`, `Z`/`z`), years 1970 to
//! 9999, and refuses a leap second (`:60`, which ECMAScript's `toISOString` never writes). A
//! fraction finer than a millisecond is **truncated** (floored): for a reveal time, the deadline
//! a commitment must precede, that rounds in the safe direction (an earlier deadline is harder to
//! meet). Formatting writes `YYYY-MM-DDTHH:MM:SS.mmmZ`, as `toISOString` does.

/// Unix milliseconds.
pub type UnixMillis = u64;

const MS_PER_DAY: i64 = 86_400_000;

/// Days from 1970-01-01 to `y-m-d` (proleptic Gregorian; H. Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of `days` since 1970-01-01 (the inverse of [`days_from_civil`]).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `n` ASCII digits at the start of `s`, as a number, and the rest.
fn digits(s: &[u8], n: usize) -> Option<(i64, &[u8])> {
    if s.len() < n || !s[..n].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let v = s[..n]
        .iter()
        .fold(0i64, |acc, &b| acc * 10 + i64::from(b - b'0'));
    Some((v, &s[n..]))
}

fn byte(s: &[u8], b: u8) -> Option<&[u8]> {
    s.split_first().filter(|(c, _)| **c == b).map(|(_, r)| r)
}

/// `text` (RFC 3339) as Unix milliseconds, or `None` if it isn't one this parser takes.
#[must_use]
pub fn parse_rfc3339(text: &str) -> Option<UnixMillis> {
    let s = text.as_bytes();
    let (year, s) = digits(s, 4)?;
    let (month, s) = digits(byte(s, b'-')?, 2)?;
    let (day, s) = digits(byte(s, b'-')?, 2)?;
    let s = byte(s, b'T').or_else(|| byte(s, b't'))?;
    let (hour, s) = digits(s, 2)?;
    let (minute, s) = digits(byte(s, b':')?, 2)?;
    let (second, mut s) = digits(byte(s, b':')?, 2)?;
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut ms = 0i64;
    if let Some(rest) = byte(s, b'.') {
        let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if n == 0 {
            return None;
        }
        // Milliseconds from the first three digits; finer digits are truncated.
        for (i, &b) in rest[..n].iter().take(3).enumerate() {
            ms += i64::from(b - b'0') * [100, 10, 1][i];
        }
        s = &rest[n..];
    }
    let offset_min = match s {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), rest @ ..] => {
            let (oh, r) = digits(rest, 2)?;
            let (om, r) = digits(byte(r, b':')?, 2)?;
            if !r.is_empty() || oh > 23 || om > 59 {
                return None;
            }
            let m = oh * 60 + om;
            if *sign == b'-' { -m } else { m }
        }
        _ => return None,
    };
    let total = days_from_civil(year, month, day) * MS_PER_DAY
        + ((hour * 60 + minute - offset_min) * 60 + second) * 1000
        + ms;
    UnixMillis::try_from(total).ok()
}

/// `ms` as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
#[must_use]
pub fn format_rfc3339(ms: UnixMillis) -> String {
    let ms = i64::try_from(ms).unwrap_or(i64::MAX);
    let (days, rem) = (ms.div_euclid(MS_PER_DAY), ms.rem_euclid(MS_PER_DAY));
    let (y, m, d) = civil_from_days(days);
    let (secs, milli) = (rem / 1000, rem % 1000);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{milli:03}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00.001Z"), Some(1));
        // 2026-12-10T00:00:00Z, the publisher fixtures' clock start.
        assert_eq!(
            parse_rfc3339("2026-12-10T00:00:00.000Z"),
            Some(1_796_860_800_000)
        );
        assert_eq!(
            format_rfc3339(1_796_860_800_000),
            "2026-12-10T00:00:00.000Z"
        );
        assert_eq!(
            parse_rfc3339("2026-12-10T01:30:00+01:30"),
            Some(1_796_860_800_000)
        );
        assert_eq!(
            parse_rfc3339("2026-12-09t22:00:00-02:00"),
            Some(1_796_860_800_000)
        );
        // Sub-millisecond digits are truncated, never rounded up.
        assert_eq!(parse_rfc3339("1970-01-01T00:00:01.9999z"), Some(1999));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:01.5Z"), Some(1500));
        // Leap day, and the round trip over a range of times.
        assert_eq!(
            format_rfc3339(parse_rfc3339("2028-02-29T23:59:59.999Z").unwrap()),
            "2028-02-29T23:59:59.999Z"
        );
        for ms in (0..4_102_444_800_000u64).step_by(7_777_777_777) {
            assert_eq!(parse_rfc3339(&format_rfc3339(ms)), Some(ms), "{ms}");
        }
    }

    #[test]
    fn refuses() {
        for bad in [
            "",
            "2026-12-10",
            "2026-12-10T00:00:00",
            "2026-12-10 00:00:00Z",
            "2026-13-10T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-12-32T00:00:00Z",
            "2026-12-10T24:00:00Z",
            "2026-12-10T00:60:00Z",
            "2026-12-10T00:00:60Z",
            "2026-12-10T00:00:00.Z",
            "2026-12-10T00:00:00+0100",
            "2026-12-10T00:00:00+01:00x",
            "2026-12-10T00:00:00ZZ",
            "1969-12-31T23:59:59Z",
            "+2026-12-10T00:00:00Z",
            "２026-12-10T00:00:00Z",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad:?}");
        }
    }
}
