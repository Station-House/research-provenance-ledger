//! The genesis entry: entry 0 of every RPL log, pinning the log's keys and policies (SPEC §7.1,
//! §7.2, §7.4, D51).
//!
//! A [`Genesis`] names the log (`origin`), lists the log's composite signing keys, the witness
//! policy (`k` of `n` named witness keys) and the timestamp-authority policy (`k_tsa` of a list of
//! authorities), and says which bootstrap phase the log starts in. Its canonical encoding
//! ([`Genesis::to_bytes`]) is the log's entry 0, and its **pin** ([`Genesis::pin`]) is that
//! entry's `tlog-tiles` leaf hash, `record_hash(bytes) = SHA-256(0x00 ‖ bytes)`. Every log
//! signature binds the pin through its context string ([`crate::composite`], with RPL's
//! [`crate::LogBinding::rpl`]), so a signature made under one genesis never verifies under
//! another, even with the same key and origin. A log whose leaf 0 is some other genesis record
//! skips this module and configures its verifier with [`crate::WitnessPolicy::from_parts`].
//!
//! Parameter changes after genesis (`ParamChange`, SPEC §7.5, including the cutover from the
//! timestamp-authority phase) are out of scope for this module and this release: a verifier is
//! configured from the genesis alone.
//!
//! # Encoding (format 3, and format 2)
//!
//! Formats 2 and 3 have the same layout and differ only in the format byte and in what a
//! timestamp authority's certificate hashes are of: in **format 3** (`0x03`,
//! [`GENESIS_FORMAT_CA_PINS`], what [`Genesis::new`] encodes) each is the SHA-256 of a
//! certificate of a CA that issues the authority's signing certificates (`rpl-tsa`'s
//! [`rpl_tsa::PinKind::IssuingCa`]); in **format 2** (`0x02`, [`GENESIS_FORMAT`], D56) each is the
//! SHA-256 of a signing certificate ([`rpl_tsa::PinKind::SigningCertificate`]). Format 2 still
//! decodes, with its own meaning ([`Genesis::tsa_pin_kind`]), so an existing format-2 genesis
//! keeps its pin and its verdicts. All integers are big-endian. `str8` is a `u8` length followed by that many bytes; `bytes16` is
//! a `u16` length followed by that many bytes. The fields come in this order, with nothing
//! before, between or after them:
//!
//! ```text
//! u8       format                    = 0x03 (0x02 for format 2)
//! str8     origin                    1..=128 bytes
//! u16      log key count             >= 1
//!   per log key:
//!     u16      algorithm code        rpl-sig code: 1, 2 or 3
//!     bytes16  public key            exactly the code's public-key length
//! u16      witness count  n
//!   per witness:
//!     str8     name                  a signed-note key name
//!     u16      witness algorithm     1 = subtree/v1 (ML-DSA-44), 2 = composite (reserved)
//!     u16      algorithm parameter   0 for subtree/v1; the rpl-sig code for composite
//!     bytes16  verifier key          1312 bytes for subtree/v1 (FIPS 204 pkEncode); the
//!                                    code's public-key length for composite
//! u16      k
//! u16      timestamp-authority count
//!   per authority:
//!     str8     name
//!     u8       pin count             1..=4
//!     u8[32]   certificate hash      × pin count: SHA-256 (DER) of each issuing CA's
//!                                    certificate (format 3) or signing certificate (format 2)
//! u16      k_tsa
//! u8       bootstrap phase           1 = timestamp authority, 2 = witnessed
//! ```
//!
//! Lists keep the order they are given in; the order is part of the encoding (and so of the pin).
//! **Format 1** (one certificate hash per authority, no pin count) was retired before any
//! deployment (SPEC §7.8, D56): its format byte `0x01` is rejected as
//! [`GenesisError::UnsupportedFormat`].
//! Decoding is strict: an input longer than one log entry (checked right after the format byte,
//! before anything is allocated), a wrong format byte, a truncated field, an unknown code, a length that
//! doesn't match its algorithm, or any trailing byte is an error, and a decoded genesis must also
//! pass the validation below.
//!
//! # Validation
//!
//! - `origin` is 1 to 128 bytes of printable ASCII (`0x21..=0x7e`) other than `+`, and doesn't
//!   start with `/`. It is the checkpoint origin line and also the log key's signed-note key name,
//!   which can contain no space or `+` (C2SP `signed-note`); the `/` rule is the binding's
//!   ([`crate::LogBinding`]).
//! - At least one log key; no two with the same public-key bytes (whatever their codes); no two
//!   with the same signed-note key ID (so each signature line names exactly one key).
//! - Witness names are valid signed-note key names (non-empty, at most 255 bytes, no whitespace,
//!   no `+`) without control characters, pairwise distinct and different from `origin`; witness
//!   keys are pairwise distinct too (one key under two names would fill two slots). With `n`
//!   witnesses, `k ≤ n`, and `2k > n` when `n > 0` (so `k = 0` exactly when `n = 0`; SPEC §7.4).
//! - Timestamp-authority names are 1 to 255 bytes of UTF-8 with no control characters, pairwise
//!   distinct. Each authority has **one to four** pins ([`MAX_TSA_PINS`], D56), and no certificate
//!   hash appears twice anywhere in the list, within one authority or across two, in either
//!   format. A token counts for an authority if any of its pins is the token's issuing CA
//!   (format 3: the CA, carried in the token, directly issued the signing certificate, as
//!   `rpl-tsa` checks) or its signing certificate (format 2), and the authority counts once, by
//!   name; a token whose valid issuers are pinned by two authorities counts for neither. At most
//!   [`MAX_TSAS`] authorities (the most `rpl-tsa` verifies against). With
//!   `m` authorities, `k_tsa = 0` when `m = 0`, and `3 ≤ k_tsa ≤ m` otherwise (`P_k_tsa ≥ 3` is a
//!   SPEC hard bound, §7.5).
//! - Each authority must be run by a different organisation (SPEC §7.2, D55). Code can't check
//!   ownership: the genesis documentation records each entry's legal operator and URL, and the
//!   review of a genesis or `ParamChange` enforces it.
//! - The bootstrap phase is consistent: the timestamp-authority phase needs a non-empty authority
//!   list (so `3 ≤ k_tsa ≤ m`) and no witnesses (`k = 0`, SPEC §7.4: witnesses come with the
//!   cutover), and the witnessed phase needs `k ≥ 1`. The unattested phase
//!   ([`BootstrapPhase::Unattested`]) isn't allowed in an RPL genesis.
//! - The encoding fits in one log entry: at most [`crate::api::MAX_ENTRY_LEN`] bytes.

use std::collections::BTreeSet;

use rpl_sig::{Algorithm, PublicKey};
use rpl_tsa::PinKind;
use signed_note::KeyName;
use thiserror::Error;
use tlog_core::{Hash, record_hash, verify_inclusion_proof};

use crate::{api::MAX_ENTRY_LEN, checkpoint::Checkpoint, composite};

/// The format byte of **format 2** (D56): timestamp authorities pinned by signing certificate.
/// Still decoded, with that meaning; [`Genesis::new`] encodes [`GENESIS_FORMAT_CA_PINS`]
/// instead. (Its value is unchanged since 0.4.0, so code comparing a format byte with it keeps
/// its meaning; format 1 is retired and rejected.)
pub const GENESIS_FORMAT: u8 = 2;

/// The format byte of **format 3**: timestamp authorities pinned by issuing CA, the format
/// [`Genesis::new`] encodes.
pub const GENESIS_FORMAT_CA_PINS: u8 = 3;

/// The most certificate pins a timestamp authority can have (D56): `rpl-tsa`'s own limit.
pub const MAX_TSA_PINS: usize = rpl_tsa::limits::MAX_PINS_PER_AUTHORITY;

/// The most timestamp authorities a genesis can list: `rpl-tsa`'s own limit on an authority list.
pub const MAX_TSAS: usize = rpl_tsa::limits::MAX_AUTHORITIES;

/// The longest origin, in bytes.
pub const MAX_ORIGIN_LEN: usize = 128;

/// The SPEC hard bound on `k_tsa` when the timestamp-authority list is non-empty (`P_k_tsa ≥ 3`).
pub const MIN_K_TSA: u16 = 3;

/// The length of an ML-DSA-44 public key (FIPS 204 `pkEncode`), a `subtree/v1` verifier key.
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;

/// A witness's cosignature algorithm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WitnessAlg {
    /// C2SP `subtree/v1` checkpoint cosignatures with ML-DSA-44 (wire code 1, parameter 0).
    SubtreeV1MlDsa44,
    /// Composite cosignatures under an `rpl-sig` key (wire code 2, parameter the `rpl-sig` code).
    /// **Reserved:** a genesis may list one, but [`crate::WitnessPolicy::from_genesis`] rejects it
    /// as unsupported in this release.
    Composite(Algorithm),
}

impl WitnessAlg {
    /// The wire code: 1 for `subtree/v1`, 2 for composite.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::SubtreeV1MlDsa44 => 1,
            Self::Composite(_) => 2,
        }
    }

    /// The wire parameter: 0 for `subtree/v1`, the `rpl-sig` code for composite.
    #[must_use]
    pub const fn parameter(self) -> u16 {
        match self {
            Self::SubtreeV1MlDsa44 => 0,
            Self::Composite(alg) => alg.code(),
        }
    }

    /// The verifier key's length.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::SubtreeV1MlDsa44 => ML_DSA_44_PUBLIC_KEY_LEN,
            Self::Composite(alg) => alg.public_key_len(),
        }
    }

    /// The algorithm a wire `(code, parameter)` pair names.
    ///
    /// # Errors
    ///
    /// [`GenesisError::Malformed`] for an unknown code, or a parameter the code doesn't allow.
    pub fn from_wire(code: u16, parameter: u16) -> Result<Self, GenesisError> {
        match (code, parameter) {
            (1, 0) => Ok(Self::SubtreeV1MlDsa44),
            (2, p) => Algorithm::try_from(p)
                .map(Self::Composite)
                .map_err(|_| GenesisError::Malformed("unknown composite witness algorithm")),
            _ => Err(GenesisError::Malformed("unknown witness algorithm")),
        }
    }
}

/// A witness as the genesis lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisWitness {
    /// The witness's signed-note key name.
    pub name: String,
    /// Its cosignature algorithm.
    pub alg: WitnessAlg,
    /// Its verifier key: the raw public key, without any signed-note type byte.
    pub key: Vec<u8>,
}

/// A timestamp authority as the genesis lists it (SPEC §7.2, §7.8, `P_tsa_list`): a name and one
/// to four certificate pins (D56), of the kind the genesis's format says
/// ([`Genesis::tsa_pin_kind`]). It implements [`rpl_tsa::PinnedAuthority`], so `rpl-tsa`
/// verifies tokens against it directly, and a seal record's tokens are counted against the
/// genesis's list ([`crate::seal`], D57).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimestampAuthority {
    /// The authority's name; the authority counts once by name.
    pub name: String,
    /// SHA-256 (DER) of each of the authority's issuing CA certificates (format 3) or signing
    /// certificates (format 2), one to [`MAX_TSA_PINS`].
    pub pins: Vec<[u8; 32]>,
}

impl TimestampAuthority {
    /// An authority with one pin.
    #[must_use]
    pub fn single(name: impl Into<String>, pin: [u8; 32]) -> Self {
        Self {
            name: name.into(),
            pins: vec![pin],
        }
    }
}

impl rpl_tsa::PinnedAuthority for TimestampAuthority {
    fn name(&self) -> &str {
        &self.name
    }

    fn cert_sha256s(&self) -> &[[u8; 32]] {
        &self.pins
    }
}

/// The bootstrap phase a log starts in (SPEC §7.4).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BootstrapPhase {
    /// Phase 1: checkpoint time comes from RFC 3161 timestamp authorities (wire value 1). Needs a
    /// non-empty authority list with `3 ≤ k_tsa ≤` its length, and no witnesses (`k = 0`).
    TimestampAuthority,
    /// Phases 2 and 3: checkpoint time comes from witness cosignatures (wire value 2). Needs
    /// `k ≥ 1` (with `2k > n`).
    Witnessed,
    /// No witnesses and no timestamp authorities: time evidence comes only from the client's
    /// checkpoint cache and the mirror. Needs `k = 0` and no authorities. **Not allowed in an RPL
    /// genesis** (SPEC §7.2 and §7.4 start RPL in the timestamp-authority phase), so it has no
    /// genesis wire value; only [`crate::WitnessPolicy::from_parts`] accepts it.
    Unattested,
}

impl BootstrapPhase {
    /// The genesis wire value, or `None` for [`BootstrapPhase::Unattested`].
    #[must_use]
    pub const fn code(self) -> Option<u8> {
        match self {
            Self::TimestampAuthority => Some(1),
            Self::Witnessed => Some(2),
            Self::Unattested => None,
        }
    }
}

/// The contents of a genesis entry, before validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisParams {
    /// The log's origin line, which is also its key name.
    pub origin: String,
    /// The log's composite signing keys (at least one).
    pub log_keys: Vec<PublicKey>,
    /// The witnesses (`n` is their number).
    pub witnesses: Vec<GenesisWitness>,
    /// The number of witness cosignatures a checkpoint needs.
    pub k: u16,
    /// The timestamp authorities.
    pub timestamp_authorities: Vec<TimestampAuthority>,
    /// The number of distinct timestamp authorities a checkpoint's time needs.
    pub k_tsa: u16,
    /// The bootstrap phase.
    pub bootstrap: BootstrapPhase,
}

/// Why a genesis entry failed to decode or validate.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum GenesisError {
    /// The bytes end before the encoding does.
    #[error("truncated genesis")]
    Truncated,
    /// Bytes follow the encoding.
    #[error("trailing bytes after the genesis")]
    TrailingBytes,
    /// The format byte is neither [`GENESIS_FORMAT_CA_PINS`] nor [`GENESIS_FORMAT`].
    #[error("unsupported genesis format {0}")]
    UnsupportedFormat(u8),
    /// A field doesn't decode (an unknown code, a wrong length, invalid UTF-8, …).
    #[error("malformed genesis: {0}")]
    Malformed(&'static str),
    /// The genesis decodes but breaks a policy rule.
    #[error("invalid genesis policy: {0}")]
    InvalidPolicy(&'static str),
}

/// A validated genesis entry, with its canonical encoding and pin.
#[derive(Clone, Debug, PartialEq)]
pub struct Genesis {
    params: GenesisParams,
    tsa_pin_kind: PinKind,
    bytes: Vec<u8>,
    pin: Hash,
}

// `tlog_core::Hash` is a byte array with derived `PartialEq`, so equality is total.
impl Eq for Genesis {}

/// A signed-note key name (non-empty, at most 255 bytes, no whitespace or `+`) with no control
/// character: a signed note can't contain one, so such a name could never sign.
pub(crate) fn valid_key_name(name: &str) -> bool {
    KeyName::new(name.to_owned()).is_ok() && !name.chars().any(char::is_control)
}

fn valid_origin(origin: &str) -> bool {
    (1..=MAX_ORIGIN_LEN).contains(&origin.len())
        && !origin.starts_with('/')
        && origin
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'+')
}

/// The most hashes an RFC 6962 inclusion proof can have, for any `u64` tree size.
pub(crate) const MAX_PROOF_LEN: usize = 64;

fn valid_tsa_name(name: &str) -> bool {
    (1..=255).contains(&name.len()) && !name.chars().any(char::is_control)
}

fn validate(p: &GenesisParams) -> Result<(), GenesisError> {
    if !valid_origin(&p.origin) {
        return Err(GenesisError::InvalidPolicy(
            "origin must be 1 to 128 bytes of printable ASCII other than '+', not starting with '/'",
        ));
    }
    if p.bootstrap == BootstrapPhase::Unattested {
        return Err(GenesisError::InvalidPolicy(
            "an RPL genesis can't start unattested",
        ));
    }
    validate_policy(p).map_err(GenesisError::InvalidPolicy)
}

/// The policy rules a genesis and [`crate::WitnessPolicy::from_parts`] share: everything but the
/// genesis's own origin rule, its ban on [`BootstrapPhase::Unattested`] and its size limit.
pub(crate) fn validate_policy(p: &GenesisParams) -> Result<(), &'static str> {
    if p.log_keys.is_empty() {
        return Err("at least one log key is required");
    }
    let log_name = KeyName::new(p.origin.clone()).map_err(|_| "the origin isn't a key name")?;
    let mut key_bytes = BTreeSet::new();
    let mut note_ids = BTreeSet::new();
    for key in &p.log_keys {
        if !key_bytes.insert(key.as_bytes()) {
            return Err("duplicate log key");
        }
        if !note_ids.insert(composite::note_key_id(&log_name, key)) {
            return Err("two log keys share a signed-note key ID");
        }
    }
    let mut names = BTreeSet::new();
    let mut witness_keys = BTreeSet::new();
    for w in &p.witnesses {
        if !valid_key_name(&w.name) {
            return Err("a witness name isn't a valid key name");
        }
        if w.name == p.origin {
            return Err("a witness can't share the log's name");
        }
        if !names.insert(w.name.as_str()) {
            return Err("duplicate witness name");
        }
        // One key under two names would let its holder fill two of the k slots.
        if !witness_keys.insert(w.key.as_slice()) {
            return Err("duplicate witness key");
        }
        if w.key.len() != w.alg.public_key_len() {
            return Err("a witness key has the wrong length for its algorithm");
        }
    }
    let n = p.witnesses.len();
    let k = usize::from(p.k);
    if k > n {
        return Err("k exceeds the number of witnesses");
    }
    if n > 0 && 2 * k <= n {
        return Err("2k > n is required");
    }
    if p.timestamp_authorities.len() > MAX_TSAS {
        return Err("more than 64 timestamp authorities");
    }
    let mut tsa_names = BTreeSet::new();
    let mut tsa_certs = BTreeSet::new();
    for tsa in &p.timestamp_authorities {
        if !valid_tsa_name(&tsa.name) {
            return Err(
                "a timestamp-authority name must be 1 to 255 bytes without control characters",
            );
        }
        if !tsa_names.insert(tsa.name.as_str()) {
            return Err("duplicate timestamp-authority name");
        }
        if tsa.pins.is_empty() || tsa.pins.len() > MAX_TSA_PINS {
            return Err("a timestamp authority needs one to four certificate pins");
        }
        for pin in &tsa.pins {
            if !tsa_certs.insert(*pin) {
                return Err("duplicate timestamp-authority certificate pin");
            }
        }
    }
    let m = p.timestamp_authorities.len();
    let k_tsa = usize::from(p.k_tsa);
    if m == 0 {
        if k_tsa != 0 {
            return Err("k_tsa must be 0 with no timestamp authorities");
        }
    } else if p.k_tsa < MIN_K_TSA || k_tsa > m {
        return Err("3 <= k_tsa <= the number of timestamp authorities is required");
    }
    match p.bootstrap {
        BootstrapPhase::TimestampAuthority if m == 0 => {
            Err("the timestamp-authority phase needs timestamp authorities")
        }
        BootstrapPhase::TimestampAuthority if n != 0 => {
            Err("the timestamp-authority phase has no witnesses (SPEC §7.4)")
        }
        BootstrapPhase::Witnessed if k == 0 => Err("the witnessed phase needs k >= 1"),
        BootstrapPhase::Unattested if k != 0 || m != 0 => {
            Err("the unattested phase needs no witnesses and no timestamp authorities")
        }
        _ => Ok(()),
    }
}

fn put_str8(out: &mut Vec<u8>, s: &str) -> Result<(), GenesisError> {
    let len = u8::try_from(s.len()).map_err(|_| GenesisError::InvalidPolicy("name too long"))?;
    out.push(len);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_bytes16(out: &mut Vec<u8>, b: &[u8]) -> Result<(), GenesisError> {
    let len = u16::try_from(b.len()).map_err(|_| GenesisError::InvalidPolicy("field too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn put_count(out: &mut Vec<u8>, n: usize) -> Result<(), GenesisError> {
    let n = u16::try_from(n).map_err(|_| GenesisError::InvalidPolicy("list too long"))?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

/// The format byte for a pin kind.
fn format_byte(kind: PinKind) -> Result<u8, GenesisError> {
    match kind {
        PinKind::IssuingCa => Ok(GENESIS_FORMAT_CA_PINS),
        PinKind::SigningCertificate => Ok(GENESIS_FORMAT),
        _ => Err(GenesisError::InvalidPolicy(
            "no genesis format for this timestamp-authority pin kind",
        )),
    }
}

fn encode(p: &GenesisParams, kind: PinKind) -> Result<Vec<u8>, GenesisError> {
    let mut out = vec![format_byte(kind)?];
    put_str8(&mut out, &p.origin)?;
    put_count(&mut out, p.log_keys.len())?;
    for key in &p.log_keys {
        out.extend_from_slice(&key.algorithm().code().to_be_bytes());
        put_bytes16(&mut out, key.as_bytes())?;
    }
    put_count(&mut out, p.witnesses.len())?;
    for w in &p.witnesses {
        put_str8(&mut out, &w.name)?;
        out.extend_from_slice(&w.alg.code().to_be_bytes());
        out.extend_from_slice(&w.alg.parameter().to_be_bytes());
        put_bytes16(&mut out, &w.key)?;
    }
    out.extend_from_slice(&p.k.to_be_bytes());
    put_count(&mut out, p.timestamp_authorities.len())?;
    for tsa in &p.timestamp_authorities {
        put_str8(&mut out, &tsa.name)?;
        let count = u8::try_from(tsa.pins.len())
            .map_err(|_| GenesisError::InvalidPolicy("too many pins"))?;
        out.push(count);
        for pin in &tsa.pins {
            out.extend_from_slice(pin);
        }
    }
    out.extend_from_slice(&p.k_tsa.to_be_bytes());
    out.push(p.bootstrap.code().ok_or(GenesisError::InvalidPolicy(
        "an RPL genesis can't start unattested",
    ))?);
    if out.len() > MAX_ENTRY_LEN {
        return Err(GenesisError::InvalidPolicy(
            "the genesis doesn't fit in one log entry",
        ));
    }
    Ok(out)
}

// The fewest bytes one list element takes on the wire, to bound pre-allocation by the input.
/// A log key: code, length, and the shortest composite public key (2624 bytes).
const MIN_LOG_KEY_WIRE: usize = 2 + 2 + 2624;
/// A witness: a 1-byte name with its length, code, parameter, length, and an ML-DSA-44 key.
const MIN_WITNESS_WIRE: usize = 1 + 1 + 2 + 2 + 2 + ML_DSA_44_PUBLIC_KEY_LEN;
/// A timestamp authority: a 1-byte name with its length, the pin count, and one pin.
const MIN_TSA_WIRE: usize = 1 + 1 + 1 + 32;

/// A strict reader over the encoding.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], GenesisError> {
        if self.rest.len() < n {
            return Err(GenesisError::Truncated);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, GenesisError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, GenesisError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn str8(&mut self) -> Result<String, GenesisError> {
        let len = usize::from(self.u8()?);
        let b = self.take(len)?;
        String::from_utf8(b.to_vec()).map_err(|_| GenesisError::Malformed("a name isn't UTF-8"))
    }

    fn bytes16(&mut self) -> Result<&'a [u8], GenesisError> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    fn array32(&mut self) -> Result<[u8; 32], GenesisError> {
        let b = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }
}

impl Genesis {
    /// Validates `params` and encodes them in **format 3**: the timestamp authorities' pins are
    /// their issuing CAs ([`PinKind::IssuingCa`]).
    ///
    /// # Errors
    ///
    /// [`GenesisError::InvalidPolicy`] if any rule in the [module documentation](self) fails.
    pub fn new(params: GenesisParams) -> Result<Self, GenesisError> {
        Self::with_kind(params, PinKind::IssuingCa)
    }

    fn with_kind(params: GenesisParams, tsa_pin_kind: PinKind) -> Result<Self, GenesisError> {
        validate(&params)?;
        let bytes = encode(&params, tsa_pin_kind)?;
        let pin = record_hash(&bytes);
        Ok(Self {
            params,
            tsa_pin_kind,
            bytes,
            pin,
        })
    }

    /// Decodes and validates a genesis entry, in format 3 or format 2.
    ///
    /// # Errors
    ///
    /// [`GenesisError::UnsupportedFormat`], [`GenesisError::Truncated`],
    /// [`GenesisError::TrailingBytes`] or [`GenesisError::Malformed`] if the bytes aren't a format-3
    /// or format-2 encoding (format 1 is retired: [`GenesisError::UnsupportedFormat`]), or
    /// [`GenesisError::InvalidPolicy`] if the genesis they encode is invalid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GenesisError> {
        let mut r = Reader { rest: bytes };
        let format = r.u8()?;
        let tsa_pin_kind = match format {
            GENESIS_FORMAT_CA_PINS => PinKind::IssuingCa,
            GENESIS_FORMAT => PinKind::SigningCertificate,
            other => return Err(GenesisError::UnsupportedFormat(other)),
        };
        if bytes.len() > MAX_ENTRY_LEN {
            return Err(GenesisError::InvalidPolicy(
                "the genesis doesn't fit in one log entry",
            ));
        }
        let origin = r.str8()?;
        let n_log = r.u16()?;
        let mut log_keys =
            Vec::with_capacity(usize::from(n_log).min(r.rest.len() / MIN_LOG_KEY_WIRE));
        for _ in 0..n_log {
            let alg = Algorithm::try_from(r.u16()?)
                .map_err(|_| GenesisError::Malformed("unknown log key algorithm"))?;
            let pk = PublicKey::from_bytes(alg, r.bytes16()?)
                .map_err(|_| GenesisError::Malformed("a log key has the wrong length"))?;
            log_keys.push(pk);
        }
        let n_wit = r.u16()?;
        let mut witnesses =
            Vec::with_capacity(usize::from(n_wit).min(r.rest.len() / MIN_WITNESS_WIRE));
        for _ in 0..n_wit {
            let name = r.str8()?;
            let code = r.u16()?;
            let parameter = r.u16()?;
            let alg = WitnessAlg::from_wire(code, parameter)?;
            let key = r.bytes16()?.to_vec();
            if key.len() != alg.public_key_len() {
                return Err(GenesisError::Malformed(
                    "a witness key has the wrong length for its algorithm",
                ));
            }
            witnesses.push(GenesisWitness { name, alg, key });
        }
        let k = r.u16()?;
        let n_tsa = r.u16()?;
        let mut timestamp_authorities =
            Vec::with_capacity(usize::from(n_tsa).min(r.rest.len() / MIN_TSA_WIRE));
        for _ in 0..n_tsa {
            let name = r.str8()?;
            let count = usize::from(r.u8()?);
            if count == 0 || count > MAX_TSA_PINS {
                return Err(GenesisError::Malformed(
                    "a timestamp authority's pin count must be 1 to 4",
                ));
            }
            let pins = (0..count)
                .map(|_| r.array32())
                .collect::<Result<Vec<_>, _>>()?;
            timestamp_authorities.push(TimestampAuthority { name, pins });
        }
        let k_tsa = r.u16()?;
        let bootstrap = match r.u8()? {
            1 => BootstrapPhase::TimestampAuthority,
            2 => BootstrapPhase::Witnessed,
            _ => return Err(GenesisError::Malformed("unknown bootstrap phase")),
        };
        if !r.rest.is_empty() {
            return Err(GenesisError::TrailingBytes);
        }
        let genesis = Self::with_kind(
            GenesisParams {
                origin,
                log_keys,
                witnesses,
                k,
                timestamp_authorities,
                k_tsa,
                bootstrap,
            },
            tsa_pin_kind,
        )?;
        // The encoding is canonical: decoding and re-encoding gives back the same bytes.
        if genesis.bytes != bytes {
            return Err(GenesisError::Malformed("non-canonical encoding"));
        }
        Ok(genesis)
    }

    /// The canonical encoding: the log's entry 0.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// The canonical encoding, borrowed.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The format byte: [`GENESIS_FORMAT_CA_PINS`] (3) or [`GENESIS_FORMAT`] (2).
    #[must_use]
    pub fn format(&self) -> u8 {
        self.bytes[0]
    }

    /// What the timestamp authorities' pins are hashes of: issuing CAs
    /// ([`PinKind::IssuingCa`], format 3) or signing certificates
    /// ([`PinKind::SigningCertificate`], format 2). [`crate::WitnessPolicy::from_genesis`] and so
    /// seal-record verification use it.
    #[must_use]
    pub fn tsa_pin_kind(&self) -> PinKind {
        self.tsa_pin_kind
    }

    /// The genesis pin: entry 0's `tlog-tiles` leaf hash, `SHA-256(0x00 ‖ to_bytes())`.
    #[must_use]
    pub fn pin(&self) -> Hash {
        self.pin
    }

    /// The validated contents.
    #[must_use]
    pub fn params(&self) -> &GenesisParams {
        &self.params
    }

    /// The log's origin line.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.params.origin
    }

    /// The log's composite signing keys.
    #[must_use]
    pub fn log_keys(&self) -> &[PublicKey] {
        &self.params.log_keys
    }

    /// The witnesses.
    #[must_use]
    pub fn witnesses(&self) -> &[GenesisWitness] {
        &self.params.witnesses
    }

    /// The number of witness cosignatures a checkpoint needs.
    #[must_use]
    pub fn k(&self) -> u16 {
        self.params.k
    }

    /// The timestamp authorities.
    #[must_use]
    pub fn timestamp_authorities(&self) -> &[TimestampAuthority] {
        &self.params.timestamp_authorities
    }

    /// The number of distinct timestamp authorities a checkpoint's time needs.
    #[must_use]
    pub fn k_tsa(&self) -> u16 {
        self.params.k_tsa
    }

    /// The bootstrap phase.
    #[must_use]
    pub fn bootstrap(&self) -> BootstrapPhase {
        self.params.bootstrap
    }

    /// Whether `proof` shows that this genesis is entry 0 of `cp`'s tree: `cp` names this log, is
    /// non-empty, and the inclusion proof of leaf 0 with leaf hash [`Genesis::pin`] verifies.
    #[must_use]
    pub fn is_entry_zero_of(&self, cp: &Checkpoint, proof: &[Hash]) -> bool {
        is_leaf_zero(&self.params.origin, &self.pin, cp, proof)
    }
}

/// Whether `proof` shows that `pin` is leaf 0 of `cp`'s tree, for the log `origin`.
pub(crate) fn is_leaf_zero(origin: &str, pin: &Hash, cp: &Checkpoint, proof: &[Hash]) -> bool {
    cp.origin == origin
        && cp.size > 0
        && proof.len() <= MAX_PROOF_LEN
        && verify_inclusion_proof(&proof.to_vec(), cp.size, cp.root, 0, *pin).is_ok()
}
