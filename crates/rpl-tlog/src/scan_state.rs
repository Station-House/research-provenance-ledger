//! A seal scan's saved progress (`rpl-seal-scan-state/v1`): what [`SealScanner::resume`](crate::SealScanner::resume) needs
//! to continue a scan from a checkpoint it completed, reading only the entries after it.
//!
//! # Why this is enough
//!
//! The scan's verdict on an entry at `i ≥ 1` ([`SealScanner`](crate::SealScanner)) reads only the policy, the log's
//! root at a record's size (proven against the trusted checkpoint, and the same in every
//! checkpoint that extends the one the scan completed), the scan's **floor** (the largest size
//! of a valid record so far) and **which sizes counted, at which leaf** (for the
//! [`crate::SealAlarm::DuplicateSize`] alarm). Alarmed and ignored records change neither the
//! floor nor the counted sizes. So `(binding, head, floor, counted sizes)` determines every later
//! verdict, and a scan resumed from it is exactly as strict as a scan from leaf 0, provided that
//!
//! - the newer checkpoint extends the saved head (a consistency proof, checked by
//!   [`SealScanner::resume`](crate::SealScanner::resume); a fork or a rollback is [`SealError::ResumeInconsistent`]);
//! - the scan that saved it raised no alarm ([`SealScanner::state`](crate::SealScanner::state) refuses otherwise: alarms are
//!   evidence, and a log with one is scanned in full every time);
//! - the verifier is the same: a stricter `rpl-tsa` can turn a record that counted into one that
//!   doesn't, which a scan from leaf 0 would see. The state records the verifier
//!   ([`scan_state_verifier`]: this crate's and `rpl-tsa`'s versions) and
//!   [`SealScanner::resume`](crate::SealScanner::resume) refuses another's ([`SealError::ScanStateMismatch`]);
//! - the policy is the same: another set of log keys, timestamp authorities or pins (a pin
//!   distrusted locally, say), another pin kind (issuing CAs or signing certificates), or another
//!   `k_tsa` can change a verdict just as well. The state
//!   records [`WitnessPolicy::policy_digest`](crate::WitnessPolicy::policy_digest) and
//!   [`SealScanner::resume`](crate::SealScanner::resume) refuses a policy with another
//!   ([`SealError::ScanStatePolicyMismatch`]).
//!
//! The state carries no attestation and nothing secret. It is **trusted input**, like the
//! verifier's configuration: whoever can rewrite it can make a resumed scan count what a full
//! scan wouldn't (drop a counted size, and a later duplicate counts). Keep it where only the
//! scanning party writes it; an audit scans from leaf 0.
//!
//! # The encoding
//!
//! ```text
//! rpl-seal-scan-state/v1
//! <verifier>
//! <base64 policy digest>
//! <base64 context prefix>
//! <base64 key-ID domain>
//! <origin>
//! <base64 genesis pin>
//! <head size>
//! <base64 head root>
//! <floor>
//! <n>
//! <size> <leaf index>
//! …
//! ```
//!
//! Every line ends with a newline, and nothing follows the last. The verifier is 1 to
//! [`MAX_VERIFIER_LEN`] printable ASCII characters (`0x20` to `0x7e`), neither starting nor
//! ending with a space. Line 3 is the policy's digest
//! ([`WitnessPolicy::policy_digest`](crate::WitnessPolicy::policy_digest)) in canonical base64 of
//! 32 bytes. Lines 4 to 7 are the [`LogBinding`] (the context prefix and key-ID
//! domain in standard base64 with padding, canonical, at most [`MAX_BINDING_FIELD_LEN`] bytes
//! each; the origin as is, at most [`MAX_BINDING_FIELD_LEN`] bytes; the pin in canonical base64 of 32 bytes), which must be a valid
//! binding ([`LogBinding::new`]). The head is the checkpoint the scan completed: its origin is
//! the binding's, then its size and root (an empty tree's root is [`tlog_core::EMPTY_HASH`]).
//! Numbers are unsigned decimal without leading zeros. Then `n` lines, one per counted seal in
//! log order: its size and its record's leaf index, one space apart.
//!
//! [`SealScanState::from_bytes`] accepts only the canonical encoding
//! ([`SealScanState::to_bytes`] of what it returns is the input, byte for byte) and refuses a
//! state that isn't internally consistent: counted sizes and leaf indices strictly increasing,
//! each with `1 ≤ size ≤ leaf index < head size`, and the floor the last counted size (0 with
//! none).

use std::collections::BTreeMap;

use base64::{Engine, prelude::BASE64_STANDARD};
use tlog_core::{EMPTY_HASH, Hash, LeafIndex};

use crate::{
    checkpoint::Checkpoint,
    composite::LogBinding,
    seal::{Lines, SealError, parse_b64_32, parse_decimal},
};

/// The first line of a saved scan state, with its newline.
pub const SCAN_STATE_MAGIC: &[u8] = b"rpl-seal-scan-state/v1\n";

/// The longest verifier line.
pub const MAX_VERIFIER_LEN: usize = 128;

/// The longest context prefix, key-ID domain or origin a state carries (a context string is at
/// most 255 bytes, [`LogBinding::new`]). [`SealScanner::state`](crate::SealScanner::state)
/// refuses a binding with a longer field ([`SealError::UnencodableScanState`]), so every state it
/// exports decodes.
pub const MAX_BINDING_FIELD_LEN: usize = 255;

/// The shortest counted-seal line: `"1 1\n"`.
const MIN_COUNTED_LINE: usize = 4;

/// The verifier a saved state records, and the only one [`SealScanner::resume`](crate::SealScanner::resume) accepts:
/// `rpl-tlog/<version> rpl-tsa/<version>`. A token's verdict can change between versions (a
/// stricter check), so verdicts reached by one are never reused by another.
#[must_use]
pub fn scan_state_verifier() -> String {
    format!(
        "rpl-tlog/{} rpl-tsa/{}",
        env!("CARGO_PKG_VERSION"),
        rpl_tsa::VERSION
    )
}

/// A seal scan's saved progress: see the [module documentation](self). Made only by
/// [`SealScanner::state`](crate::SealScanner::state) (a complete scan with no alarm) or [`SealScanState::from_bytes`]
/// (strictly parsed and checked for consistency).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealScanState {
    pub(crate) binding: LogBinding,
    pub(crate) verifier: String,
    pub(crate) policy: [u8; 32],
    pub(crate) head: Checkpoint,
    pub(crate) floor: u64,
    pub(crate) counted_at: BTreeMap<u64, LeafIndex>,
}

impl SealScanState {
    /// The binding of the log the scan read.
    #[must_use]
    pub fn binding(&self) -> &LogBinding {
        &self.binding
    }

    /// The verifier that reached the scan's verdicts ([`scan_state_verifier`] when it was
    /// saved).
    #[must_use]
    pub fn verifier(&self) -> &str {
        &self.verifier
    }

    /// The digest of the policy the scan ran under
    /// ([`WitnessPolicy::policy_digest`](crate::WitnessPolicy::policy_digest)).
    #[must_use]
    pub fn policy(&self) -> Hash {
        Hash(self.policy)
    }

    /// The checkpoint the scan completed: every entry of its tree was read.
    #[must_use]
    pub fn head(&self) -> &Checkpoint {
        &self.head
    }

    /// The largest size of a valid record in the head's tree (0 before any).
    #[must_use]
    pub fn floor(&self) -> u64 {
        self.floor
    }

    /// Every counted seal's size and its record's leaf index.
    #[must_use]
    pub fn counted_at(&self) -> &BTreeMap<u64, LeafIndex> {
        &self.counted_at
    }

    /// The canonical encoding (see the [module documentation](self)).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = SCAN_STATE_MAGIC.to_vec();
        let mut line = |s: &str| {
            out.extend_from_slice(s.as_bytes());
            out.push(b'\n');
        };
        line(&self.verifier);
        line(&BASE64_STANDARD.encode(self.policy));
        line(&BASE64_STANDARD.encode(self.binding.ctx_prefix()));
        line(&BASE64_STANDARD.encode(self.binding.key_id_domain()));
        line(self.binding.origin());
        line(&BASE64_STANDARD.encode(self.binding.genesis_pin().0));
        line(&self.head.size.to_string());
        line(&BASE64_STANDARD.encode(self.head.root.0));
        line(&self.floor.to_string());
        line(&self.counted_at.len().to_string());
        for (size, leaf) in &self.counted_at {
            line(&format!("{size} {leaf}"));
        }
        out
    }

    /// Parses a saved state, strictly: only the canonical encoding of an internally consistent
    /// state (see the [module documentation](self)). Nothing is allocated in proportion to a
    /// count before the input is shown to be long enough for it.
    ///
    /// # Errors
    ///
    /// [`SealError::MalformedScanState`], naming what is wrong.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealError> {
        let bad = SealError::MalformedScanState;
        let body = bytes.strip_prefix(SCAN_STATE_MAGIC).ok_or(bad("magic"))?;
        let mut lines = Lines { rest: body };

        let verifier = line(&mut lines, "verifier")?;
        if verifier.is_empty()
            || verifier.len() > MAX_VERIFIER_LEN
            || !verifier.iter().all(|b| (0x20..=0x7e).contains(b))
            || verifier.starts_with(b" ")
            || verifier.ends_with(b" ")
        {
            return Err(bad("verifier"));
        }
        // Printable ASCII, so UTF-8.
        let verifier = String::from_utf8(verifier.to_vec()).map_err(|_| bad("verifier"))?;
        let policy =
            parse_b64_32(line(&mut lines, "policy digest")?).ok_or(bad("policy digest"))?;

        let ctx_prefix =
            parse_b64_field(line(&mut lines, "context prefix")?).ok_or(bad("context prefix"))?;
        let key_id_domain =
            parse_b64_field(line(&mut lines, "key-ID domain")?).ok_or(bad("key-ID domain"))?;
        let origin = line(&mut lines, "origin")?;
        // Capped before `LogBinding::new` copies it.
        if origin.len() > MAX_BINDING_FIELD_LEN {
            return Err(bad("origin"));
        }
        let origin = std::str::from_utf8(origin).map_err(|_| bad("origin"))?;
        let pin = parse_b64_32(line(&mut lines, "genesis pin")?).ok_or(bad("genesis pin"))?;
        let binding = LogBinding::new(&ctx_prefix, &key_id_domain, origin, Hash(pin))
            .map_err(|_| bad("binding"))?;

        let size = decimal(&mut lines, "head size")?;
        let root = Hash(parse_b64_32(line(&mut lines, "head root")?).ok_or(bad("head root"))?);
        if size == 0 && root != EMPTY_HASH {
            return Err(bad("an empty head with a root other than the empty tree's"));
        }
        let head = Checkpoint {
            origin: origin.to_owned(),
            size,
            root,
        };
        let floor = decimal(&mut lines, "floor")?;

        let n = decimal(&mut lines, "count")?;
        // Each counted line is at least MIN_COUNTED_LINE bytes: a count the rest can't hold is
        // refused before anything is allocated for it.
        let n = usize::try_from(n)
            .ok()
            .filter(|&n| n <= lines.rest.len() / MIN_COUNTED_LINE)
            .ok_or(bad("count"))?;
        let mut counted_at = BTreeMap::new();
        let mut last: Option<(u64, LeafIndex)> = None;
        for _ in 0..n {
            let entry = line(&mut lines, "counted seal")?;
            let mut parts = entry.splitn(2, |&b| b == b' ');
            let (Some(s), Some(i)) = (parts.next(), parts.next()) else {
                return Err(bad("counted seal"));
            };
            let (s, i) = parse_decimal(s)
                .zip(parse_decimal(i))
                .ok_or(bad("counted seal"))?;
            if s == 0 || s > i || i >= size {
                return Err(bad(
                    "a counted seal outside 1 <= size <= leaf index < head size",
                ));
            }
            if let Some((ps, pi)) = last {
                if s <= ps {
                    return Err(bad("counted sizes not strictly increasing"));
                }
                if i <= pi {
                    return Err(bad("counted leaf indices not strictly increasing"));
                }
            }
            counted_at.insert(s, i);
            last = Some((s, i));
        }
        if floor != last.map_or(0, |(s, _)| s) {
            return Err(bad("the floor isn't the largest counted size"));
        }
        if !lines.rest.is_empty() {
            return Err(bad("trailing bytes"));
        }
        Ok(Self {
            binding,
            verifier,
            policy,
            head,
            floor,
            counted_at,
        })
    }
}

/// The next line, or [`SealError::MalformedScanState`] naming `what`.
fn line<'a>(lines: &mut Lines<'a>, what: &'static str) -> Result<&'a [u8], SealError> {
    lines
        .next(what)
        .map_err(|_| SealError::MalformedScanState(what))
}

/// The next line as unsigned decimal without leading zeros.
fn decimal(lines: &mut Lines<'_>, what: &'static str) -> Result<u64, SealError> {
    parse_decimal(line(lines, what)?).ok_or(SealError::MalformedScanState(what))
}

/// Canonical standard base64 with padding of 1 to [`MAX_BINDING_FIELD_LEN`] bytes.
fn parse_b64_field(line: &[u8]) -> Option<Vec<u8>> {
    if line.is_empty() || line.len() > MAX_BINDING_FIELD_LEN.div_ceil(3) * 4 {
        return None;
    }
    let bytes = BASE64_STANDARD.decode(line).ok()?;
    (bytes.len() <= MAX_BINDING_FIELD_LEN && BASE64_STANDARD.encode(&bytes).as_bytes() == line)
        .then_some(bytes)
}
