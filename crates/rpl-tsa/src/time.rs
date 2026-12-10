//! `genTime`: RFC 3161 `GeneralizedTime` with optional fractional seconds, floored to whole
//! seconds (SPEC §7.2 Granularity).

use crate::error::TsaError;

/// A parsed `genTime`: whole seconds since the Unix epoch, and whether a non-zero fraction of a
/// second followed (which [`crate::TimeAttestation::gen_time_ms`] drops).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GenTime {
    /// Whole seconds since 1970-01-01T00:00:00Z (the floor of the attested instant).
    pub secs: u64,
    /// Whether the attested instant is strictly after `secs`.
    pub has_fraction: bool,
}

/// The longest `genTime` accepted, in bytes: 14 digits, a point, up to 9 fraction digits, `Z`.
/// Finer than nanoseconds carries no meaning for a floored time.
const MAX_LEN: usize = 14 + 1 + 9 + 1;

/// Parses the characters of a DER `GeneralizedTime` as RFC 3161 §2.4.2 profiles it:
/// `YYYYMMDDhhmmss[.s+]Z`, UTC, with no trailing zeros in the fraction and no bare point.
/// Leap seconds (`ss = 60`) and years before 1970 are rejected.
pub(crate) fn parse_generalized_time(raw: &[u8]) -> Result<GenTime, TsaError> {
    if raw.len() < 15 || raw.len() > MAX_LEN {
        return Err(TsaError::GenTime("wrong length"));
    }
    let (body, last) = raw.split_at(raw.len() - 1);
    if last != b"Z" {
        return Err(TsaError::GenTime("must end in Z (UTC)"));
    }
    let (whole, fraction) = body.split_at(14);
    let digits = |s: &[u8]| -> Result<u32, TsaError> {
        s.iter().try_fold(0u32, |acc, &c| {
            if c.is_ascii_digit() {
                Ok(acc * 10 + u32::from(c - b'0'))
            } else {
                Err(TsaError::GenTime("non-digit character"))
            }
        })
    };
    let year = digits(&whole[0..4])?;
    let month = digits(&whole[4..6])?;
    let day = digits(&whole[6..8])?;
    let hour = digits(&whole[8..10])?;
    let minute = digits(&whole[10..12])?;
    let second = digits(&whole[12..14])?;

    let has_fraction = match fraction {
        [] => false,
        [b'.', rest @ ..] => {
            if rest.is_empty() {
                return Err(TsaError::GenTime("decimal point without digits"));
            }
            digits(rest)?;
            if rest.last() == Some(&b'0') {
                return Err(TsaError::GenTime("trailing zero in fractional seconds"));
            }
            true
        }
        _ => return Err(TsaError::GenTime("unexpected characters after the seconds")),
    };

    if year < 1970 {
        return Err(TsaError::GenTime("before 1970"));
    }
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return Err(TsaError::GenTime("no such date"));
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(TsaError::GenTime("no such time of day"));
    }

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second);
    Ok(GenTime { secs, has_fraction })
}

/// Seconds to Unix milliseconds, a multiple of 1000.
pub(crate) fn secs_to_ms(secs: u64) -> Result<u64, TsaError> {
    secs.checked_mul(1000)
        .ok_or(TsaError::GenTime("does not fit in Unix milliseconds"))
}

fn is_leap(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap(year) => 29,
        _ => 28,
    }
}

/// Days from 1970-01-01 to the given date (proleptic Gregorian), for `year ≥ 1970`.
fn days_from_civil(year: u32, month: u32, day: u32) -> u64 {
    let mut days: u64 = 0;
    for y in 1970..year {
        days += if is_leap(y) { 366 } else { 365 };
    }
    for m in 1..month {
        days += u64::from(days_in_month(year, m));
    }
    days + u64::from(day - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(s: &str) -> u64 {
        parse_generalized_time(s.as_bytes()).unwrap().secs
    }

    #[test]
    fn known_instants() {
        assert_eq!(secs("19700101000000Z"), 0);
        assert_eq!(secs("20000229235959Z"), 951_868_799);
        assert_eq!(secs("20261210024152Z"), 1_796_870_512);
        assert_eq!(secs("99991231235959Z"), 253_402_300_799);
    }

    #[test]
    fn fractions_floor() {
        let t = parse_generalized_time(b"20261210024159.707Z").unwrap();
        assert_eq!(t.secs, secs("20261210024159Z"));
        assert!(t.has_fraction);
        let t = parse_generalized_time(b"20261210024159.999Z").unwrap();
        assert_eq!(t.secs, secs("20261210024159Z"));
        let t = parse_generalized_time(b"20261210024159.000000001Z").unwrap();
        assert_eq!(t.secs, secs("20261210024159Z"));
        assert!(
            !parse_generalized_time(b"20261210024159Z")
                .unwrap()
                .has_fraction
        );
    }

    #[test]
    fn rejects_non_der_forms() {
        for bad in [
            "20261210024159",             // no Z
            "20261210024159+0000",        // offset
            "20261210024159.Z",           // bare point
            "20261210024159.50Z",         // trailing zero
            "20261210024159,5Z",          // comma
            "202612100241Z",              // no seconds
            "2026121002415 Z",            // space
            "20261310024159Z",            // month 13
            "20250229000000Z",            // not a leap year
            "20261210246159Z",            // hour 24
            "20261210024160Z",            // leap second
            "19691231235959Z",            // before 1970
            "20261210024159.1234567890Z", // too long
        ] {
            assert!(parse_generalized_time(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
