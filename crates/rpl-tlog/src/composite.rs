//! The log's composite post-quantum signatures (D51), and how they are carried in C2SP signed
//! notes.
//!
//! The log signs with an [`rpl_sig`] composite key: ML-DSA-87 and SLH-DSA, both of which must
//! verify. Code 1 (ML-DSA-87 + SLH-DSA-SHA2-128s) is the log's key; codes 2 and 3 verify only when
//! a genesis (or [`crate::WitnessPolicy::from_parts`]) lists such a key. Every signature binds the
//! algorithm, the purpose (`kind`), the exact key, and the log's [`LogBinding`] (context prefix,
//! origin and genesis pin), so it can't be replayed across purposes, keys, logs, geneses, or
//! tenants that use different prefixes.
//!
//! This page is the normative description, precise enough for an independent implementation;
//! `crates/rpl-tlog/tests/vectors/composite-v1.txt` holds full test vectors (and `genesis-v2.txt`
//! a genesis encoding with its pin).
//!
//! # The binding
//!
//! A log's signatures are bound by four parameters ([`LogBinding`]):
//!
//! | Parameter | RPL ([`LogBinding::rpl`]) | Requirement |
//! |---|---|---|
//! | `ctx_prefix` | `"stationhouse/rpl/1/"` | ends with `/` |
//! | `key_id_domain` | `"stationhouse/rpl-key/1"` | non-empty, no `0x00` byte |
//! | `origin` | the genesis origin | a signed-note key name without control characters, not starting with `/`; it is the log key's name in notes |
//! | `genesis_pin` | [`crate::Genesis::pin`] | 32 bytes: the tlog-tiles leaf hash of leaf 0 |
//!
//! with `len(ctx_prefix) + len(origin) + 32 ≤ 255`. Another tenant running a log on this crate
//! (whose leaf 0 is its own genesis record) uses its own values; a consensus engine that depends on
//! this crate uses `ctx_prefix = "stationhouse/engine-tlog/1/"` and `key_id_domain =
//! "stationhouse/key/1"`. Distinct prefixes keep the tenants' signature spaces apart even with
//! the same key, origin and pin.
//!
//! # Key ID
//!
//! A 32-byte identifier of a composite public key `pk` of algorithm code `alg`:
//!
//! ```text
//! key_id = SHA-256(key_id_domain ‖ 0x00 ‖ u16be(alg) ‖ u16be(len(pk)) ‖ pk)
//! ```
//!
//! # Signed message and context
//!
//! A signature of kind `kind` over `body` (at most 65 535 bytes) is the `rpl-sig` signature of
//! message `M` under context string `ctx`:
//!
//! ```text
//! M   = u8(1) ‖ u16be(alg) ‖ u16be(kind) ‖ key_id[32] ‖ u16be(len(body)) ‖ body
//! ctx = ctx_prefix ‖ origin ‖ genesis_pin[32]
//! ```
//!
//! - `kind` is [`SignatureKind`]: **1** for checkpoint note text, **2** for receipt-batch note
//!   text (`rpl-receipt-batch/v1`, [`crate::receipt`]), **3** for seal-record note text
//!   (`rpl-seal/v1`, [`crate::seal`], D57). All use the same `ctx`. Only the log's keys sign any
//!   kind; in particular only the log key can sign a seal record.
//! - `body` is the signed note's text: every byte up to and including the text's final newline,
//!   without the blank line that separates it from the signatures.
//! - No length prefix separates `ctx`'s parts (the construction agreed between the tenants).
//!   Within one tenant the prefix is fixed and `genesis_pin` has a fixed length, so `origin` is
//!   determined. Across tenants, `ctx` alone could coincide if one prefix were a prefix of the
//!   other (prefix `"a/"` with origin `"1/x"` against prefix `"a/1/"` with origin `"x"`), so
//!   **tenants must choose prefixes neither of which is a prefix of the other** (RPL's and the
//!   engine's diverge at byte 13); prefixes end with `/`, and origins don't start with one. Even
//!   then, a coincidence needs equal genesis pins, and the pin is the hash of the log's own leaf
//!   0: two tenants' `ctx` can only match if they share the same genesis bytes, or on a SHA-256
//!   collision. The key-ID domain, inside `M`, separates tenants a second time. RPL's `ctx` is
//!   at most 19 + 128 + 32 = 179 bytes.
//! - Signing is `rpl_sig::SigningKey::sign(M, ctx, rng)` (hedged); verification is
//!   `rpl_sig::verify(alg, pk, M, ctx, sig)`.
//!
//! # Signed-note embedding
//!
//! The signature type is C2SP `signed-note`'s reserved **`0xff`**, followed by a long identifier
//! and a newline:
//!
//! ```text
//! identifier  = "stationhouse.ai/rpl/composite-v1/" ‖ decimal(alg)      (no leading zeros)
//! type        = 0xff ‖ identifier ‖ 0x0a
//! note_key_id = first 4 bytes of SHA-256(name ‖ 0x0a ‖ type ‖ pk), read as u32be
//! vkey        = name ‖ "+" ‖ hex8(note_key_id) ‖ "+" ‖ base64(type ‖ pk)
//! line        = "— " ‖ name ‖ " " ‖ base64(u32be(note_key_id) ‖ composite_sig) ‖ "\n"
//! ```
//!
//! `name` is the log's origin, `hex8` is 8 lowercase hexadecimal digits (parsers accept either
//! case, as Azul's do), and `base64` is the standard alphabet with padding (RFC 4648 §4). The key ID follows C2SP's recommended
//! `SHA-256(name ‖ "\n" ‖ type ‖ public key)[:4]` with the whole `type` string. A verifier finds
//! the key by `(name, note_key_id)`, then verifies the line's signature bytes (everything after
//! the 4-byte key ID) as above, with the note's text as `body`.
//!
//! # Test vectors
//!
//! Code 1, keys from the seeds `ξ = 00 01 … 1f`, `SK.seed = 20 21 … 2f`, `SK.prf = 30 31 … 3f`,
//! `PK.seed = 40 41 … 4f`; origin `example.org/rpl-vector-log`; `genesis_pin` = 32 bytes of
//! `0xa5`; kind 1; body the checkpoint text `"example.org/rpl-vector-log\n1\n" ‖
//! base64(32 × 0x00) ‖ "\n"`. `sign_deterministic` (FIPS 204 `rnd = 0`, FIPS 205
//! `opt_rand = PK.seed`) gives:
//!
//! ```text
//! SHA-256(pk)  = 464c6aabeaa82161f534ac37eca522f34970b03a7a37f1e96da95ec37d625c4e
//! key_id       = b594edf84cf305a94911c19ddfc472f30d27b2f46aeef3bb73cf3493c292dc29
//! note_key_id  = 46d51348
//! ctx          = 73746174696f6e686f7573652f72706c2f312f6578616d706c652e6f72672f72706c2d766563
//!                746f722d6c6f67a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5
//! SHA-256(M)   = 3d0b3c077b57bd0d4f83aff872ae32f8088383557d3e609d7743029711d31f9d
//! SHA-256(sig) = 1a44db33c75b47c3ed88e1e8759407f818525fc52779cc8c1e4e84231d10888c
//! ```
//!
//! These are RPL's binding. The vector file has every value in full (the public key, `M`, the
//! signature, the verifier key and the signed note), a second vector for code 3 and kind 2, and a
//! third for code 1 and kind 1 under the engine binding (`ctx_prefix =
//! "stationhouse/engine-tlog/1/"`, `key_id_domain = "stationhouse/key/1"`). Both halves of each signature
//! also verify under OpenSSL's ML-DSA-87 and SLH-DSA with the same `M` and `ctx`.

use std::{fmt, sync::Mutex};

use base64::{Engine, prelude::BASE64_STANDARD};
use rpl_sig::{Algorithm, PublicKey, SigningKey, rand_core::CryptoRng};
use sha2::{Digest, Sha256};
use signed_note::{KeyName, Note, NoteError, NoteSignature, NoteSigner, NoteVerifier};
use thiserror::Error;
use tlog_checkpoint::CheckpointText;
use tlog_core::Hash;

use crate::{checkpoint::Checkpoint, genesis::Genesis};

/// RPL's key-ID domain (its [`LogBinding`]'s `key_id_domain`).
pub const RPL_KEY_ID_DOMAIN: &[u8] = b"stationhouse/rpl-key/1";

/// The signed message's version byte.
pub const MESSAGE_VERSION: u8 = 1;

/// RPL's context-string prefix (its [`LogBinding`]'s `ctx_prefix`).
pub const RPL_CONTEXT_PREFIX: &[u8] = b"stationhouse/rpl/1/";

/// The signed-note signature type byte for long identifiers (C2SP `signed-note`).
pub const SIGNATURE_TYPE_LONG: u8 = 0xff;

/// The signed-note identifier's prefix; the algorithm's decimal code follows.
pub const NOTE_IDENTIFIER_PREFIX: &str = "stationhouse.ai/rpl/composite-v1/";

/// The longest signed body.
pub const MAX_BODY_LEN: usize = 65_535;

/// What a log signature is for: the `kind` field of the signed message.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureKind {
    /// Kind 1: a checkpoint note's text.
    Checkpoint,
    /// Kind 2: a receipt-batch note's text (`rpl-receipt-batch/v1`).
    ReceiptBatch,
    /// Kind 3: a seal record's note text (`rpl-seal/v1`, [`crate::seal`], SPEC §7.2, D57).
    SealRecord,
}

impl SignatureKind {
    /// The kind's `u16` code.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Checkpoint => 1,
            Self::ReceiptBatch => 2,
            Self::SealRecord => 3,
        }
    }
}

/// Why a composite signing, verifier-key or signer operation failed.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum CompositeError {
    /// The body is longer than [`MAX_BODY_LEN`].
    #[error("signed body longer than 65535 bytes")]
    BodyTooLong,
    /// The composite primitive failed.
    #[error("composite signature: {0}")]
    Signature(rpl_sig::Error),
    /// A verifier key string is malformed.
    #[error("malformed composite verifier key: {0}")]
    MalformedVerifierKey(&'static str),
    /// A verifier key's key ID doesn't match its name and key.
    #[error("verifier key ID mismatch")]
    KeyIdMismatch,
    /// The signing key isn't one of the genesis's log keys.
    #[error("the signing key isn't listed in the genesis")]
    KeyNotInGenesis,
    /// The checkpoint names another log.
    #[error("origin mismatch: expected {expected}, got {got}")]
    OriginMismatch {
        /// The signer's origin.
        expected: String,
        /// The checkpoint's origin.
        got: String,
    },
    /// The checkpoint isn't a valid checkpoint text.
    #[error("malformed checkpoint")]
    MalformedCheckpoint,
    /// A [`LogBinding`] is invalid.
    #[error("invalid log binding: {0}")]
    InvalidBinding(&'static str),
    /// A verifier key's name isn't the binding's origin (the log key's name in notes).
    #[error("verifier key name {got} isn't the log's origin {expected}")]
    NameMismatch {
        /// The binding's origin.
        expected: String,
        /// The verifier key's name.
        got: String,
    },
    /// Building the signed note failed.
    #[error("signed note: {0}")]
    Note(#[from] NoteError),
}

impl From<rpl_sig::Error> for CompositeError {
    fn from(e: rpl_sig::Error) -> Self {
        Self::Signature(e)
    }
}

/// The 32-byte key ID of `key` in the key-ID domain `domain`: `SHA-256(domain ‖ 0x00 ‖
/// u16be(alg) ‖ u16be(len(pk)) ‖ pk)`.
///
/// `domain` must be non-empty and contain no `0x00` byte, or the encoding is ambiguous;
/// [`LogBinding::new`] enforces this, and this function doesn't check it.
///
/// # Panics
///
/// Never: composite public keys are at most 2640 bytes.
#[must_use]
pub fn key_id(domain: &[u8], key: &PublicKey) -> [u8; 32] {
    let pk = key.as_bytes();
    let len = u16::try_from(pk.len()).expect("composite public keys are shorter than 64 KiB");
    let mut h = Sha256::new();
    h.update(domain);
    h.update([0u8]);
    h.update(key.algorithm().code().to_be_bytes());
    h.update(len.to_be_bytes());
    h.update(pk);
    h.finalize().into()
}

/// The RPL key ID of `key`: [`key_id`] in the domain [`RPL_KEY_ID_DOMAIN`].
#[must_use]
pub fn rpl_key_id(key: &PublicKey) -> [u8; 32] {
    key_id(RPL_KEY_ID_DOMAIN, key)
}

/// The signed message `M = u8(1) ‖ u16be(alg) ‖ u16be(kind) ‖ key_id[32] ‖ u16be(len(body)) ‖
/// body`.
///
/// # Errors
///
/// [`CompositeError::BodyTooLong`] if `body` is longer than [`MAX_BODY_LEN`].
pub fn signed_message(
    alg: Algorithm,
    kind: SignatureKind,
    key_id: &[u8; 32],
    body: &[u8],
) -> Result<Vec<u8>, CompositeError> {
    let len = u16::try_from(body.len()).map_err(|_| CompositeError::BodyTooLong)?;
    let mut m = Vec::with_capacity(1 + 2 + 2 + 32 + 2 + body.len());
    m.push(MESSAGE_VERSION);
    m.extend_from_slice(&alg.code().to_be_bytes());
    m.extend_from_slice(&kind.code().to_be_bytes());
    m.extend_from_slice(key_id);
    m.extend_from_slice(&len.to_be_bytes());
    m.extend_from_slice(body);
    Ok(m)
}

/// The context string `ctx = ctx_prefix ‖ origin ‖ genesis_pin[32]`.
#[must_use]
pub fn context(ctx_prefix: &[u8], origin: &str, genesis_pin: &Hash) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(ctx_prefix.len() + origin.len() + 32);
    ctx.extend_from_slice(ctx_prefix);
    ctx.extend_from_slice(origin.as_bytes());
    ctx.extend_from_slice(&genesis_pin.0);
    ctx
}

/// What every signature of one log is bound to: the context-string prefix, the log's origin and
/// its genesis pin (together `ctx = ctx_prefix ‖ origin ‖ genesis_pin`), and the key-ID domain
/// that derives each log key's 32-byte key ID.
///
/// RPL's binding is [`LogBinding::rpl`]; another tenant running a log on this crate (with its own
/// genesis record as leaf 0) supplies its own prefix, domain and pin through [`LogBinding::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogBinding {
    ctx_prefix: Vec<u8>,
    key_id_domain: Vec<u8>,
    origin: String,
    genesis_pin: [u8; 32],
}

impl LogBinding {
    /// A binding with the context prefix `ctx_prefix`, key-ID domain `key_id_domain`, origin
    /// `origin` and genesis pin `genesis_pin` (the tlog-tiles leaf hash of the log's leaf 0,
    /// taken as given).
    ///
    /// # Errors
    ///
    /// [`CompositeError::InvalidBinding`] if `ctx_prefix` doesn't end with `/` (so it is
    /// non-empty); `key_id_domain` is empty or contains a `0x00` byte (it is followed by one in the
    /// key ID); `origin` isn't a valid signed-note key name (non-empty, no whitespace or `+`),
    /// contains a control character, or starts with `/`; or `ctx` would exceed 255 bytes
    /// (`len(ctx_prefix) + len(origin) + 32 > 255`, the FIPS 204 and FIPS 205 context limit).
    ///
    /// Distinct tenants must choose prefixes neither of which is a prefix of the other (see the
    /// [module documentation](self)).
    pub fn new(
        ctx_prefix: &[u8],
        key_id_domain: &[u8],
        origin: &str,
        genesis_pin: Hash,
    ) -> Result<Self, CompositeError> {
        let bad = CompositeError::InvalidBinding;
        if ctx_prefix.last() != Some(&b'/') {
            return Err(bad("the context prefix must end with '/'"));
        }
        if key_id_domain.is_empty() || key_id_domain.contains(&0) {
            return Err(bad(
                "the key-ID domain must be non-empty and contain no 0x00 byte",
            ));
        }
        if !crate::genesis::valid_key_name(origin) || origin.starts_with('/') {
            return Err(bad(
                "the origin must be a valid signed-note key name not starting with '/'",
            ));
        }
        if ctx_prefix.len() + origin.len() + 32 > rpl_sig::MAX_CONTEXT_LEN {
            return Err(bad("the context string would exceed 255 bytes"));
        }
        Ok(Self {
            ctx_prefix: ctx_prefix.to_vec(),
            key_id_domain: key_id_domain.to_vec(),
            origin: origin.to_owned(),
            genesis_pin: genesis_pin.0,
        })
    }

    /// RPL's binding for `origin` and `genesis_pin`: prefix [`RPL_CONTEXT_PREFIX`], key-ID domain
    /// [`RPL_KEY_ID_DOMAIN`].
    ///
    /// # Errors
    ///
    /// As [`LogBinding::new`].
    pub fn rpl(origin: &str, genesis_pin: Hash) -> Result<Self, CompositeError> {
        Self::new(RPL_CONTEXT_PREFIX, RPL_KEY_ID_DOMAIN, origin, genesis_pin)
    }

    /// The context-string prefix.
    #[must_use]
    pub fn ctx_prefix(&self) -> &[u8] {
        &self.ctx_prefix
    }

    /// The key-ID domain.
    #[must_use]
    pub fn key_id_domain(&self) -> &[u8] {
        &self.key_id_domain
    }

    /// The log's origin, which is also its key name in notes.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The genesis pin.
    #[must_use]
    pub fn genesis_pin(&self) -> Hash {
        Hash(self.genesis_pin)
    }

    /// The context string `ctx_prefix ‖ origin ‖ genesis_pin`.
    #[must_use]
    pub fn context(&self) -> Vec<u8> {
        context(&self.ctx_prefix, &self.origin, &self.genesis_pin())
    }

    /// The 32-byte key ID of `key` in this binding's domain.
    #[must_use]
    pub fn key_id(&self, key: &PublicKey) -> [u8; 32] {
        key_id(&self.key_id_domain, key)
    }

    /// Whether `proof` shows that this binding's genesis pin is leaf 0 of `cp`'s tree, for the
    /// log named by this binding's origin: the tenant-agnostic form of
    /// [`crate::Genesis::is_entry_zero_of`].
    #[must_use]
    pub fn is_entry_zero_of(&self, cp: &Checkpoint, proof: &[Hash]) -> bool {
        crate::genesis::is_leaf_zero(&self.origin, &self.genesis_pin(), cp, proof)
    }

    /// The log's key name in notes.
    ///
    /// # Panics
    ///
    /// Never: [`LogBinding::new`] checked the origin is a valid key name.
    #[must_use]
    pub fn key_name(&self) -> KeyName {
        KeyName::new(self.origin.clone()).expect("checked in LogBinding::new")
    }
}

/// The signed-note identifier of `alg`: `"stationhouse.ai/rpl/composite-v1/" ‖ decimal(code)`.
#[must_use]
pub fn note_identifier(alg: Algorithm) -> String {
    format!("{NOTE_IDENTIFIER_PREFIX}{}", alg.code())
}

/// The signed-note signature type of `alg`: `0xff ‖ identifier ‖ 0x0a`.
#[must_use]
pub fn note_signature_type(alg: Algorithm) -> Vec<u8> {
    let mut t = vec![SIGNATURE_TYPE_LONG];
    t.extend_from_slice(note_identifier(alg).as_bytes());
    t.push(b'\n');
    t
}

/// The signed-note key ID of `key` under `name`: `SHA-256(name ‖ 0x0a ‖ 0xff ‖ identifier ‖ 0x0a
/// ‖ pk)[:4]`, big-endian.
#[must_use]
pub fn note_key_id(name: &KeyName, key: &PublicKey) -> u32 {
    signed_note::compute_key_id(name, &note_signature_type(key.algorithm()), key.as_bytes())
}

/// The signed-note verifier key `name+<8 hex>+base64(0xff ‖ identifier ‖ 0x0a ‖ pk)`.
#[must_use]
pub fn encode_vkey(name: &KeyName, key: &PublicKey) -> String {
    let mut raw = note_signature_type(key.algorithm());
    raw.extend_from_slice(key.as_bytes());
    format!(
        "{name}+{:08x}+{}",
        note_key_id(name, key),
        BASE64_STANDARD.encode(raw)
    )
}

fn parse_code(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Parses a verifier key made by [`encode_vkey`], checking its key ID.
///
/// # Errors
///
/// [`CompositeError::MalformedVerifierKey`] if the string or its key data is malformed (including
/// an identifier that isn't this construction's or an unknown algorithm code, or a public key of
/// the wrong length), or [`CompositeError::KeyIdMismatch`].
pub fn parse_vkey(vkey: &str) -> Result<(KeyName, PublicKey), CompositeError> {
    let malformed = CompositeError::MalformedVerifierKey;
    let (name, rest) = vkey.split_once('+').ok_or(malformed("no name"))?;
    if !crate::genesis::valid_key_name(name) {
        return Err(malformed("invalid key name"));
    }
    let name = KeyName::new(name.to_owned()).map_err(|_| malformed("invalid key name"))?;
    let (id16, key64) = rest.split_once('+').ok_or(malformed("no key ID"))?;
    if id16.len() != 8 || !id16.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(malformed("the key ID isn't 8 hex digits"));
    }
    let id = u32::from_str_radix(id16, 16).map_err(|_| malformed("bad key ID"))?;
    let raw = BASE64_STANDARD
        .decode(key64)
        .map_err(|_| malformed("bad base64"))?;
    let (&ty, rest) = raw.split_first().ok_or(malformed("empty key data"))?;
    if ty != SIGNATURE_TYPE_LONG {
        return Err(malformed("not a long-identifier signature type"));
    }
    let nl = rest
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(malformed("no identifier terminator"))?;
    let identifier = std::str::from_utf8(&rest[..nl]).map_err(|_| malformed("bad identifier"))?;
    let code = identifier
        .strip_prefix(NOTE_IDENTIFIER_PREFIX)
        .and_then(parse_code)
        .ok_or(malformed("not a composite-v1 identifier"))?;
    let alg = Algorithm::try_from(code).map_err(|_| malformed("unknown algorithm code"))?;
    let key = PublicKey::from_bytes(alg, &rest[nl + 1..])
        .map_err(|_| malformed("wrong public-key length"))?;
    if note_key_id(&name, &key) != id {
        return Err(CompositeError::KeyIdMismatch);
    }
    Ok((name, key))
}

/// Verifies the log's composite signatures of one [`SignatureKind`] in signed notes, under one
/// [`LogBinding`].
#[derive(Clone)]
pub struct CompositeNoteVerifier {
    name: KeyName,
    key: PublicKey,
    kind: SignatureKind,
    ctx: Vec<u8>,
    log_key_id: [u8; 32],
    note_key_id: u32,
}

impl fmt::Debug for CompositeNoteVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeNoteVerifier")
            .field("name", &self.name.as_str())
            .field("key_id", &format_args!("{:08x}", self.note_key_id))
            .field("alg", &self.key.algorithm())
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl CompositeNoteVerifier {
    /// A verifier for `key`'s signatures of `kind`, named `name` in notes, under `binding`.
    #[must_use]
    pub fn new(name: KeyName, key: PublicKey, kind: SignatureKind, binding: &LogBinding) -> Self {
        let note_key_id = note_key_id(&name, &key);
        Self {
            log_key_id: binding.key_id(&key),
            ctx: binding.context(),
            name,
            key,
            kind,
            note_key_id,
        }
    }

    /// A verifier for a log key from its verifier key string ([`encode_vkey`]), whose name must
    /// be the binding's origin (the log key's name in notes).
    ///
    /// # Errors
    ///
    /// As [`parse_vkey`], or [`CompositeError::NameMismatch`].
    pub fn from_vkey(
        vkey: &str,
        kind: SignatureKind,
        binding: &LogBinding,
    ) -> Result<Self, CompositeError> {
        let (name, key) = parse_vkey(vkey)?;
        if name.as_str() != binding.origin() {
            return Err(CompositeError::NameMismatch {
                expected: binding.origin().to_owned(),
                got: name.as_str().to_owned(),
            });
        }
        Ok(Self::new(name, key, kind, binding))
    }

    /// The key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.key
    }

    /// The key's algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }

    /// The signature kind this verifier accepts.
    #[must_use]
    pub fn kind(&self) -> SignatureKind {
        self.kind
    }

    /// The key's 32-byte key ID in the binding's domain.
    #[must_use]
    pub fn log_key_id(&self) -> &[u8; 32] {
        &self.log_key_id
    }

    /// Whether `sig` is a valid composite signature of `kind` over `body`.
    #[must_use]
    pub fn verify_body(&self, body: &[u8], sig: &[u8]) -> bool {
        let Ok(m) = signed_message(self.key.algorithm(), self.kind, &self.log_key_id, body) else {
            return false;
        };
        self.key.verify(&m, &self.ctx, sig).is_ok()
    }
}

impl NoteVerifier for CompositeNoteVerifier {
    fn name(&self) -> &KeyName {
        &self.name
    }

    fn key_id(&self) -> u32 {
        self.note_key_id
    }

    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        self.verify_body(msg, sig)
    }

    /// Log signatures carry no timestamp.
    fn extract_timestamp_millis(&self, _sig: &[u8]) -> Result<Option<u64>, NoteError> {
        Ok(None)
    }
}

/// The log's signer: one composite key, under one [`LogBinding`].
///
/// Signing is hedged, with randomness from `R` (held behind a mutex, since
/// [`NoteSigner::sign`] takes `&self`). Construct it once: building an `rpl_sig::SigningKey`
/// costs both key generations.
pub struct LogSigner<R> {
    key: SigningKey,
    name: KeyName,
    binding: LogBinding,
    ctx: Vec<u8>,
    log_key_id: [u8; 32],
    note_key_id: u32,
    rng: Mutex<R>,
}

impl<R> fmt::Debug for LogSigner<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogSigner")
            .field("name", &self.name.as_str())
            .field("key_id", &format_args!("{:08x}", self.note_key_id))
            .field("alg", &self.key.algorithm())
            .finish_non_exhaustive()
    }
}

impl<R: CryptoRng> LogSigner<R> {
    /// A signer for `genesis`'s log (RPL's binding) with `key`, which must be one of the
    /// genesis's log keys.
    ///
    /// # Errors
    ///
    /// [`CompositeError::KeyNotInGenesis`].
    pub fn new(genesis: &Genesis, key: SigningKey, rng: R) -> Result<Self, CompositeError> {
        if !genesis.log_keys().contains(key.public_key()) {
            return Err(CompositeError::KeyNotInGenesis);
        }
        Ok(Self::with_binding(
            LogBinding::rpl(genesis.origin(), genesis.pin())?,
            key,
            rng,
        ))
    }

    /// A signer under any `binding` (for a log configured with
    /// [`crate::WitnessPolicy::from_parts`]). The caller makes sure `key` is one of the log's
    /// keys; a signature by any other key simply won't verify.
    #[must_use]
    pub fn with_binding(binding: LogBinding, key: SigningKey, rng: R) -> Self {
        let name = binding.key_name();
        Self {
            note_key_id: note_key_id(&name, key.public_key()),
            log_key_id: binding.key_id(key.public_key()),
            ctx: binding.context(),
            name,
            binding,
            key,
            rng: Mutex::new(rng),
        }
    }

    /// The key name in notes: the log's origin.
    #[must_use]
    pub fn name(&self) -> &KeyName {
        &self.name
    }

    /// The signed-note key ID.
    #[must_use]
    pub fn key_id(&self) -> u32 {
        self.note_key_id
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        self.key.public_key()
    }

    /// The binding the signer signs under.
    #[must_use]
    pub fn binding(&self) -> &LogBinding {
        &self.binding
    }

    /// The genesis pin the signer binds.
    #[must_use]
    pub fn genesis_pin(&self) -> Hash {
        self.binding.genesis_pin()
    }

    /// The verifier for this signer's signatures of `kind`.
    #[must_use]
    pub fn verifier(&self, kind: SignatureKind) -> CompositeNoteVerifier {
        CompositeNoteVerifier::new(
            self.name.clone(),
            self.key.public_key().clone(),
            kind,
            &self.binding,
        )
    }

    /// The raw composite signature of `kind` over `body`.
    ///
    /// # Errors
    ///
    /// [`CompositeError::BodyTooLong`], or [`CompositeError::Signature`] if signing fails.
    pub fn sign_body(&self, kind: SignatureKind, body: &[u8]) -> Result<Vec<u8>, CompositeError> {
        let m = signed_message(self.key.algorithm(), kind, &self.log_key_id, body)?;
        let mut rng = self
            .rng
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self.key.sign(&m, &self.ctx, &mut *rng)?)
    }

    /// The signature line of `kind` over a note's `text`.
    ///
    /// # Errors
    ///
    /// As [`LogSigner::sign_body`].
    pub fn sign_line(
        &self,
        kind: SignatureKind,
        text: &[u8],
    ) -> Result<NoteSignature, CompositeError> {
        Ok(NoteSignature::new(
            self.name.clone(),
            self.note_key_id,
            self.sign_body(kind, text)?,
        ))
    }

    /// The signed checkpoint note for `cp` (kind 1), with the log's signature only. Witnesses'
    /// cosignature lines are appended to it.
    ///
    /// # Errors
    ///
    /// [`CompositeError::OriginMismatch`], [`CompositeError::MalformedCheckpoint`] (including an
    /// empty tree whose root isn't the empty hash), or a signing error.
    pub fn sign_checkpoint(&self, cp: &Checkpoint) -> Result<Vec<u8>, CompositeError> {
        if cp.origin != self.binding.origin() {
            return Err(CompositeError::OriginMismatch {
                expected: self.binding.origin().to_owned(),
                got: cp.origin.clone(),
            });
        }
        if cp.size == 0 && cp.root != tlog_core::EMPTY_HASH {
            return Err(CompositeError::MalformedCheckpoint);
        }
        let text = CheckpointText::new(&cp.origin, cp.size, cp.root, &[])
            .map_err(|_| CompositeError::MalformedCheckpoint)?
            .to_bytes();
        let line = self.sign_line(SignatureKind::Checkpoint, &text)?;
        Ok(Note::new(&text, &[line])?.to_bytes())
    }

    /// A [`NoteSigner`] for signatures of `kind`, for use with [`Note::add_sigs`].
    #[must_use]
    pub fn note_signer(&self, kind: SignatureKind) -> KindSigner<'_, R> {
        KindSigner { signer: self, kind }
    }
}

/// A [`LogSigner`] fixed to one [`SignatureKind`], as a [`NoteSigner`].
pub struct KindSigner<'a, R> {
    signer: &'a LogSigner<R>,
    kind: SignatureKind,
}

impl<R: CryptoRng> NoteSigner for KindSigner<'_, R> {
    fn name(&self) -> &KeyName {
        &self.signer.name
    }

    fn key_id(&self) -> u32 {
        self.signer.note_key_id
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, signature::Error> {
        self.signer
            .sign_body(self.kind, msg)
            .map_err(|_| signature::Error::new())
    }
}
