//! The state objects a Worker host keeps between runs (`rpl-publisher-worker`'s state bucket),
//! **authenticated** with HMAC-SHA256 under a secret the Worker holds (`STATE_HMAC_KEY`). They
//! are here, host-agnostic, so that the native CLI's `bootstrap-worker-state` writes exactly the
//! objects the Worker reads.
//!
//! # Objects
//!
//! | Name | Payload |
//! |---|---|
//! | [`SCAN_STATE`] | the saved seal scan state (`rpl-seal-scan-state/v1`, [`crate::ScanStateStore`]) |
//! | [`AUDIT_STATE`] | the rolling audit's progress ([`crate::AuditState`]) |
//! | [`MIRROR_TIP`] | the mirror's verified commit and its head's size ([`MirrorTip`]) |
//!
//! Each is stored as one line, `rpl-publisher-state/v1 <tag>` (the tag in lowercase hex), then
//! the payload. The tag is HMAC-SHA256 over a domain-separation string, the object's full key in
//! the bucket (the prefix and the name, length-prefixed) and the payload, so a tag made for one
//! object (or one deployment's prefix) never verifies for another. Verification is in constant
//! time ([`open_object`]).
//!
//! # What the tag does and doesn't do
//!
//! It closes **forgery by whoever can write the bucket but doesn't hold the key** (a leaked R2
//! token, a misconfigured binding): such a writer can't make a state the Worker trusts, and an
//! object that fails its tag is evidence of tampering (the Worker's safety latch), never a reason
//! to discard it. It does not stop **replay** (putting back an older object with its valid tag)
//! or **deletion**: an older scan state, audit state or mirror commit is one the Worker itself
//! wrote, true of a prefix of the same log, so a replay costs extra work (a longer catch-up, a
//! resumed scan from further back, a restarted audit) and never a wrong verdict. And it does not
//! stop whoever holds the key (a Cloudflare account compromise, which holds every Worker secret,
//! SPEC §21).

use core::fmt;

use hmac::{Hmac, KeyInit, Mac};

use crate::audit::hex;
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

/// The saved seal scan state's name.
pub const SCAN_STATE: &str = "scan-state";
/// The rolling audit's progress's name.
pub const AUDIT_STATE: &str = "audit-scan-state";
/// The mirror's verified commit's name.
pub const MIRROR_TIP: &str = "mirror-tip";

/// The shortest key accepted, in bytes.
pub const MIN_STATE_KEY_LEN: usize = 32;

/// The first word of an authenticated object.
const OBJECT_MAGIC: &str = "rpl-publisher-state/v1";

/// The domain-separation string the tag starts with.
const DOMAIN: &[u8] = b"rpl-publisher-worker state object v1\0";

type HmacSha256 = Hmac<Sha256>;

/// The key material of a secret as stored (`STATE_HMAC_KEY`, in a Worker secret, an environment
/// variable or a key file): `raw` with **exactly one** trailing line ending, `\n` or `\r\n`,
/// removed if it ends with one; nothing else is trimmed. A file written with `echo` or
/// `openssl rand -hex 32 > file` and a secret pasted without the newline then give the same key;
/// both the Worker and `bootstrap-worker-state` apply this rule ([`StateKey::from_secret`]).
#[must_use]
pub fn key_material(raw: &[u8]) -> &[u8] {
    raw.strip_suffix(b"\r\n")
        .or_else(|| raw.strip_suffix(b"\n"))
        .unwrap_or(raw)
}

/// The state-authentication key (`STATE_HMAC_KEY`): at least [`MIN_STATE_KEY_LEN`] bytes, for
/// example `openssl rand -hex 32`. Its `Debug` output is redacted and its buffer is wiped on
/// drop.
pub struct StateKey(Zeroizing<Vec<u8>>);

impl StateKey {
    /// The key from a stored secret: [`key_material`] of `raw` (one trailing `\n` or `\r\n`
    /// removed), then [`StateKey::new`]. Every reader of `STATE_HMAC_KEY` uses this, so the
    /// Worker and `bootstrap-worker-state` derive the same key.
    ///
    /// # Errors
    ///
    /// [`StateMacError::KeyTooShort`] (after the trim).
    pub fn from_secret(raw: &[u8]) -> Result<Self, StateMacError> {
        Self::new(key_material(raw))
    }

    /// Wraps a key.
    ///
    /// # Errors
    ///
    /// [`StateMacError::KeyTooShort`].
    pub fn new(key: &[u8]) -> Result<Self, StateMacError> {
        if key.len() < MIN_STATE_KEY_LEN {
            return Err(StateMacError::KeyTooShort);
        }
        Ok(Self(Zeroizing::new(key.to_vec())))
    }

    fn mac(&self, key: &str, payload: &[u8]) -> HmacSha256 {
        // HMAC takes a key of any length.
        let mut mac = HmacSha256::new_from_slice(&self.0).unwrap_or_else(|_| unreachable!());
        mac.update(DOMAIN);
        mac.update(&(key.len() as u64).to_be_bytes());
        mac.update(key.as_bytes());
        mac.update(payload);
        mac
    }
}

impl fmt::Debug for StateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StateKey(<redacted>)")
    }
}

/// Why an object or the key was refused. Never carries the key.
#[non_exhaustive]
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum StateMacError {
    /// The key is shorter than [`MIN_STATE_KEY_LEN`] bytes.
    #[error("the state key is shorter than {MIN_STATE_KEY_LEN} bytes")]
    KeyTooShort,
    /// The object has no well-formed tag line.
    #[error("the object has no well-formed authentication line")]
    Malformed,
    /// The tag doesn't verify: the object wasn't written with this key for this name.
    #[error("the object's authentication tag doesn't verify")]
    BadTag,
}

fn unhex(s: &[u8]) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks(2)
        .map(|p| {
            let d = |c: u8| match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                _ => None,
            };
            Some(d(p[0])? << 4 | d(p[1])?)
        })
        .collect()
}

/// The object stored at `key` (the full key in the bucket: prefix and name) for `payload`.
#[must_use]
pub fn seal_object(state_key: &StateKey, key: &str, payload: &[u8]) -> Vec<u8> {
    let tag = state_key.mac(key, payload).finalize().into_bytes();
    let mut out = format!("{OBJECT_MAGIC} {}\n", hex(&tag)).into_bytes();
    out.extend_from_slice(payload);
    out
}

/// The payload of the object `bytes` read at `key`, if its tag verifies (in constant time).
///
/// # Errors
///
/// [`StateMacError::Malformed`] or [`StateMacError::BadTag`]: either way, not an object this
/// key wrote for this name.
pub fn open_object<'b>(
    state_key: &StateKey,
    key: &str,
    bytes: &'b [u8],
) -> Result<&'b [u8], StateMacError> {
    let nl = bytes
        .iter()
        .take(OBJECT_MAGIC.len() + 1 + 64 + 1)
        .position(|&b| b == b'\n')
        .ok_or(StateMacError::Malformed)?;
    let (line, payload) = (&bytes[..nl], &bytes[nl + 1..]);
    let tag = line
        .strip_prefix(OBJECT_MAGIC.as_bytes())
        .and_then(|r| r.strip_prefix(b" "))
        .filter(|t| t.len() == 64)
        .and_then(unhex)
        .ok_or(StateMacError::Malformed)?;
    state_key
        .mac(key, payload)
        .verify_slice(&tag)
        .map_err(|_| StateMacError::BadTag)?;
    Ok(payload)
}

/// The mirror's **verified commit**: a commit of the mirror branch at which the Worker checked
/// the mirror (the head copy is the largest entry, `head_size`, or the mirror is empty), from
/// which the next run proves the branch's history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorTip {
    /// The commit (40 or 64 lowercase hex digits).
    pub commit: String,
    /// The size of the largest mirrored entry at that commit (`None`: the mirror is empty there).
    pub head_size: Option<u64>,
}

/// The first line of an encoded [`MirrorTip`].
const MIRROR_TIP_MAGIC: &str = "rpl-publisher-mirror-tip/v1";

/// Whether `s` is a Git object name as GitHub writes it: 40 (SHA-1) or 64 (SHA-256) lowercase
/// hex digits.
#[must_use]
pub fn is_object_name(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl MirrorTip {
    /// `rpl-publisher-mirror-tip/v1`, the commit, and the head's size in decimal (or `-`), one
    /// line each.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        format!(
            "{MIRROR_TIP_MAGIC}\n{}\n{}\n",
            self.commit,
            self.head_size
                .map_or_else(|| "-".to_owned(), |s| s.to_string())
        )
        .into_bytes()
    }

    /// Decodes [`MirrorTip::to_bytes`]'s encoding, strictly.
    ///
    /// # Errors
    ///
    /// A message saying what is malformed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let text = core::str::from_utf8(bytes).map_err(|_| "not UTF-8".to_owned())?;
        let lines: Vec<&str> = text
            .strip_suffix('\n')
            .ok_or("no final newline")?
            .split('\n')
            .collect();
        let [magic, commit, size] = lines.as_slice() else {
            return Err("not three lines".into());
        };
        if *magic != MIRROR_TIP_MAGIC {
            return Err("magic".into());
        }
        if !is_object_name(commit) {
            return Err("not a commit name".into());
        }
        let head_size = match *size {
            "-" => None,
            s => Some(crate::audit::parse_u64(s).ok_or("head size")?),
        };
        Ok(Self {
            commit: (*commit).to_owned(),
            head_size,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> StateKey {
        StateKey::new(b"TEST-ONLY state key, 32+ bytes long").unwrap()
    }

    #[test]
    fn objects_verify_only_for_their_key_name_and_bytes() {
        let k = key();
        let sealed = seal_object(&k, "p/scan-state", b"payload\nwith lines");
        assert_eq!(
            open_object(&k, "p/scan-state", &sealed).unwrap(),
            b"payload\nwith lines"
        );
        // Another name (another kind, or another prefix): refused.
        for other in ["p/audit-scan-state", "q/scan-state", "p/scan-stat"] {
            assert_eq!(
                open_object(&k, other, &sealed),
                Err(StateMacError::BadTag),
                "{other}"
            );
        }
        // Another key.
        let k2 = StateKey::new(b"TEST-ONLY another key, 32+ bytes!!").unwrap();
        assert_eq!(
            open_object(&k2, "p/scan-state", &sealed),
            Err(StateMacError::BadTag)
        );
        // One changed payload byte, one changed tag digit.
        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(
            open_object(&k, "p/scan-state", &changed),
            Err(StateMacError::BadTag)
        );
        let mut changed = sealed.clone();
        changed[OBJECT_MAGIC.len() + 1] = if changed[OBJECT_MAGIC.len() + 1] == b'0' {
            b'1'
        } else {
            b'0'
        };
        assert_eq!(
            open_object(&k, "p/scan-state", &changed),
            Err(StateMacError::BadTag)
        );
        // Unauthenticated bytes, or a damaged tag line.
        for bad in [
            &b"rpl-seal-scan-state/v1\n..."[..],
            b"",
            b"rpl-publisher-state/v1 abc\npayload",
            b"rpl-publisher-state/v1",
        ] {
            assert_eq!(
                open_object(&k, "p/scan-state", bad),
                Err(StateMacError::Malformed)
            );
        }
        let upper = String::from_utf8(sealed.clone()).unwrap().to_uppercase();
        assert!(open_object(&k, "p/scan-state", upper.as_bytes()).is_err());
    }

    #[test]
    fn keys_are_long_and_redacted() {
        assert_eq!(
            StateKey::new(&[7; 31]).unwrap_err(),
            StateMacError::KeyTooShort
        );
        assert_eq!(format!("{:?}", key()), "StateKey(<redacted>)");
    }

    /// F2: exactly one trailing `\n` or `\r\n` is removed from a stored secret, nothing else,
    /// so a key file written with a newline and a secret pasted without one agree.
    #[test]
    fn a_stored_secret_loses_exactly_one_line_ending() {
        let raw = b"TEST-ONLY state key, 32+ bytes long";
        assert_eq!(key_material(raw), raw);
        for stored in [
            &b"TEST-ONLY state key, 32+ bytes long\n"[..],
            b"TEST-ONLY state key, 32+ bytes long\r\n",
        ] {
            assert_eq!(key_material(stored), raw);
            let k = StateKey::from_secret(stored).unwrap();
            let sealed = seal_object(&k, "p/scan-state", b"x");
            assert_eq!(open_object(&key(), "p/scan-state", &sealed).unwrap(), b"x");
        }
        // One only, and only a line ending.
        assert_eq!(
            key_material(b"TEST-ONLY state key, 32+ bytes long\n\n"),
            b"TEST-ONLY state key, 32+ bytes long\n"
        );
        for kept in [
            &b"TEST-ONLY state key, 32+ bytes long\r"[..],
            b"TEST-ONLY state key, 32+ bytes long ",
            b" TEST-ONLY state key, 32+ bytes long",
        ] {
            assert_eq!(key_material(kept), kept);
        }
        // The length is checked after the trim.
        let mut short = vec![b'k'; MIN_STATE_KEY_LEN - 1];
        short.push(b'\n');
        assert_eq!(
            StateKey::from_secret(&short).unwrap_err(),
            StateMacError::KeyTooShort
        );
    }

    #[test]
    fn mirror_tips_round_trip_strictly() {
        let c = "0123456789abcdef0123456789abcdef01234567";
        for tip in [
            MirrorTip {
                commit: c.into(),
                head_size: Some(1234),
            },
            MirrorTip {
                commit: c.into(),
                head_size: None,
            },
        ] {
            assert_eq!(MirrorTip::from_bytes(&tip.to_bytes()).unwrap(), tip);
        }
        for bad in [
            format!("{MIRROR_TIP_MAGIC}\n{c}\n12"),
            format!("{MIRROR_TIP_MAGIC}\n{c}\n012\n"),
            format!("{MIRROR_TIP_MAGIC}\n{c}\n\n"),
            format!("{MIRROR_TIP_MAGIC}\n{}\n1\n", c.to_uppercase()),
            format!("{MIRROR_TIP_MAGIC}\nabc\n1\n"),
            format!("other\n{c}\n1\n"),
            format!("{MIRROR_TIP_MAGIC}\n{c}\n1\nextra\n"),
        ] {
            assert!(MirrorTip::from_bytes(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }
}
