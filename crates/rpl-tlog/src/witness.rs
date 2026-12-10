//! Opening a checkpoint signed by the log and cosigned by `k` of `n` witnesses (SPEC §7.4, D51).
//!
//! The policy comes from the log's [`Genesis`] ([`WitnessPolicy::from_genesis`]), or, for a log
//! whose leaf 0 is another genesis record, from its parts and a caller-supplied [`LogBinding`]
//! ([`WitnessPolicy::from_parts`]): the log's composite keys (kind-1 signatures for checkpoints,
//! kind-2 for receipt batches, [`crate::composite`]) and the witnesses' C2SP `subtree/v1`
//! (ML-DSA-44) keys. Azul's `tlog_checkpoint::open_checkpoint` requires a signature
//! from *every* verifier it is given and aborts on any invalid signature line; a witnessed log
//! needs `k`-of-`n` fault tolerance, so this module verifies each signature line individually,
//! skipping invalid lines.
//!
//! Each signature line falls in exactly one class:
//!
//! - a **listed key** (the line's `(name, key ID)` is a genesis key): verified; if it fails, or a
//!   witness's timestamp doesn't convert to milliseconds, the name goes in
//!   [`CosignedCheckpoint::invalid_signers`];
//! - an **unlisted key under a listed name** (the log's origin or a witness name): ignored, and
//!   the name goes in [`CosignedCheckpoint::ignored_signers`]. Ed25519 log signatures and
//!   `cosignature/v1` cosignatures land here: **they count for nothing** (D51), neither toward
//!   `k` nor toward any time;
//! - anything else (an unknown name): ignored silently.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use base64::{Engine, prelude::BASE64_STANDARD};
use rpl_sig::Algorithm;
use rpl_tsa::PinKind;
use signed_note::{KeyName, Note, NoteError, NoteVerifier, SignatureType, compute_key_id};
use thiserror::Error;
use tlog_checkpoint::CheckpointText;
use tlog_core::{EMPTY_HASH, Hash};
use tlog_cosignature::SubtreeV1NoteVerifier;

use crate::{
    UnixMillis,
    checkpoint::Checkpoint,
    composite::{CompositeError, CompositeNoteVerifier, LogBinding, MAX_BODY_LEN, SignatureKind},
    genesis::{
        BootstrapPhase, Genesis, GenesisParams, GenesisWitness, TimestampAuthority, WitnessAlg,
        validate_policy,
    },
};

/// Length of a C2SP `subtree/v1` checkpoint cosignature: an 8-byte big-endian Unix timestamp in
/// seconds followed by a 2420-byte ML-DSA-44 signature.
const SUBTREE_V1_COSIGNATURE_LEN: usize = 8 + 2420;

/// Why a checkpoint note was rejected, or a policy couldn't be built.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum WitnessError {
    /// The note didn't parse, or a verifier key was invalid.
    #[error("signed note: {0}")]
    Note(#[from] NoteError),
    /// The note's text isn't a valid checkpoint (including an empty tree with a non-empty root).
    #[error("malformed checkpoint text")]
    MalformedCheckpoint,
    /// The checkpoint names another log.
    #[error("origin mismatch: expected {expected}, got {got}")]
    OriginMismatch {
        /// The origin the policy is for.
        expected: String,
        /// The origin the checkpoint states.
        got: String,
    },
    /// No valid signature from any of the log's composite keys is present.
    #[error("missing the log's signature")]
    MissingLogSignature,
    /// Fewer than `k` distinct witnesses produced valid, timed cosignatures.
    #[error("{have} of the {need} cosignatures required")]
    InsufficientCosignatures {
        /// Distinct witnesses whose cosignature verified.
        have: usize,
        /// The policy's `k`.
        need: usize,
    },
    /// The genesis lists a witness whose cosignature algorithm this release doesn't support (the
    /// reserved composite witness cosignature).
    #[error("unsupported cosignature algorithm for witness {0}")]
    UnsupportedWitnessAlgorithm(String),
    /// The policy itself is invalid.
    #[error("invalid witness policy: {0}")]
    InvalidPolicy(&'static str),
    /// The log binding is invalid.
    #[error("log binding: {0}")]
    Binding(#[from] CompositeError),
}

type VerifierKey = (KeyName, u32);

/// Which keys a checkpoint must carry: at least one of the log's composite keys, and `k` of the
/// `n` witnesses' `subtree/v1` keys, as the log's genesis pins them.
///
/// Witnesses are identified by key name and counted at most once.
pub struct WitnessPolicy {
    binding: LogBinding,
    timestamp_authorities: Vec<TimestampAuthority>,
    tsa_pin_kind: PinKind,
    k_tsa: u16,
    origin: String,
    genesis_pin: Hash,
    bootstrap: BootstrapPhase,
    log_checkpoint: BTreeMap<VerifierKey, CompositeNoteVerifier>,
    log_receipt: BTreeMap<VerifierKey, CompositeNoteVerifier>,
    log_seal: BTreeMap<VerifierKey, CompositeNoteVerifier>,
    witness_verifiers: BTreeMap<VerifierKey, SubtreeV1NoteVerifier>,
    witness_names: BTreeSet<String>,
    k: usize,
}

impl fmt::Debug for WitnessPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let log_keys: Vec<String> = self
            .log_checkpoint
            .iter()
            .map(|((name, id), v)| format!("{name}+{id:08x} ({:?})", v.algorithm()))
            .collect();
        let witness_keys: Vec<String> = self
            .witness_verifiers
            .keys()
            .map(|(name, id)| format!("{name}+{id:08x}"))
            .collect();
        f.debug_struct("WitnessPolicy")
            .field("origin", &self.origin)
            .field("genesis_pin", &self.genesis_pin)
            .field("bootstrap", &self.bootstrap)
            .field("log_keys", &log_keys)
            .field("witness_keys", &witness_keys)
            .field("k", &self.k)
            .field("n", &self.witness_names.len())
            .finish_non_exhaustive()
    }
}

/// The pin kind's code in [`WitnessPolicy::policy_digest`]: 1 signing certificate, 2 issuing
/// CA, and 0 for a kind this release doesn't know (`PinKind` is non-exhaustive; no policy can
/// hold one, since `rpl-tsa` defines every kind it verifies under).
fn pin_kind_code(kind: PinKind) -> u8 {
    match kind {
        PinKind::SigningCertificate => 1,
        PinKind::IssuingCa => 2,
        _ => 0,
    }
}

/// A `subtree/v1` verifier for a raw ML-DSA-44 public key, through Azul's own verifier-key parser.
fn subtree_verifier(name: &KeyName, key: &[u8]) -> Result<SubtreeV1NoteVerifier, WitnessError> {
    let ty = [SignatureType::MlDsa44 as u8];
    let id = compute_key_id(name, &ty, key);
    let mut raw = ty.to_vec();
    raw.extend_from_slice(key);
    let vkey = format!("{name}+{id:08x}+{}", BASE64_STANDARD.encode(raw));
    Ok(SubtreeV1NoteVerifier::new_from_encoded_key(&vkey)?)
}

/// The Unix-millisecond timestamp of an already-verified `subtree/v1` checkpoint cosignature: its
/// 8-byte big-endian seconds prefix times 1000, in checked arithmetic. `None` on a wrong length or
/// overflow, and the caller then treats the cosignature as invalid.
fn subtree_timestamp_millis(sig: &[u8]) -> Option<UnixMillis> {
    if sig.len() != SUBTREE_V1_COSIGNATURE_LEN {
        return None;
    }
    let mut secs = [0u8; 8];
    secs.copy_from_slice(&sig[..8]);
    u64::from_be_bytes(secs).checked_mul(1000)
}

impl WitnessPolicy {
    /// The policy a log's RPL genesis pins: its composite log keys, its witnesses and `k`, all
    /// bound to its origin and genesis pin under RPL's [`LogBinding::rpl`], and its timestamp
    /// authorities with the pin kind of its format ([`Genesis::tsa_pin_kind`]: issuing CAs for
    /// format 3, signing certificates for format 2).
    ///
    /// A thin wrapper over [`WitnessPolicy::from_parts`] and
    /// [`WitnessPolicy::with_tsa_pin_kind`].
    ///
    /// # Errors
    ///
    /// As [`WitnessPolicy::from_parts`].
    pub fn from_genesis(genesis: &Genesis) -> Result<Self, WitnessError> {
        let p = genesis.params();
        Ok(Self::from_parts(
            LogBinding::rpl(genesis.origin(), genesis.pin())?,
            &p.log_keys,
            &p.witnesses,
            p.k,
            &p.timestamp_authorities,
            p.k_tsa,
            p.bootstrap,
        )?
        .with_tsa_pin_kind(genesis.tsa_pin_kind()))
    }

    /// A policy for any log run on this crate, whatever its leaf 0: the caller supplies the
    /// [`LogBinding`] (context prefix, key-ID domain, origin, and the genesis pin it computed),
    /// the log's composite keys, the witnesses and `k`, the timestamp authorities and `k_tsa`,
    /// and the bootstrap phase.
    ///
    /// The rules are a genesis's ([`crate::genesis`]) except its origin rule (here any valid key
    /// name within the binding's 255-byte context limit) and size limit, and
    /// [`BootstrapPhase::Unattested`] is allowed:
    ///
    /// - at least one log key, no duplicate key bytes, no shared signed-note key ID;
    /// - witness names valid (no control characters), distinct and not the origin, keys of the
    ///   right length; `k ≤ n`, and `2k > n` when `n > 0`;
    /// - timestamp-authority names valid and distinct, each with one to four pins, at most 64
    ///   authorities; `k_tsa = 0` with none, `3 ≤ k_tsa ≤ m` otherwise;
    /// - the phase: `TimestampAuthority` needs authorities and no witnesses (`k = 0`),
    ///   `Witnessed` needs `k ≥ 1`, and `Unattested` needs `k = 0` and no authorities;
    /// - witness keys are pairwise distinct across names, and no authority certificate pin
    ///   appears twice anywhere in the list.
    ///
    /// The timestamp authorities' pins are **signing certificates**
    /// ([`PinKind::SigningCertificate`], as before v0.6.0); for issuing-CA pins (a format-3
    /// genesis's kind) follow with [`WitnessPolicy::with_tsa_pin_kind`]. The signature is
    /// unchanged since v0.3; an engine passing `&[]` for the authorities compiles as before.
    ///
    /// # Errors
    ///
    /// [`WitnessError::InvalidPolicy`] if a rule fails,
    /// [`WitnessError::UnsupportedWitnessAlgorithm`] for a composite witness (reserved), or
    /// [`WitnessError::Note`] if a witness key can't be loaded.
    pub fn from_parts(
        binding: LogBinding,
        log_keys: &[rpl_sig::PublicKey],
        witnesses: &[GenesisWitness],
        k: u16,
        timestamp_authorities: &[TimestampAuthority],
        k_tsa: u16,
        bootstrap: BootstrapPhase,
    ) -> Result<Self, WitnessError> {
        validate_policy(&GenesisParams {
            origin: binding.origin().to_owned(),
            log_keys: log_keys.to_vec(),
            witnesses: witnesses.to_vec(),
            k,
            timestamp_authorities: timestamp_authorities.to_vec(),
            k_tsa,
            bootstrap,
        })
        .map_err(WitnessError::InvalidPolicy)?;
        let origin = binding.origin().to_owned();
        let log_name = binding.key_name();
        let mut log_checkpoint = BTreeMap::new();
        let mut log_receipt = BTreeMap::new();
        let mut log_seal = BTreeMap::new();
        for key in log_keys {
            let cp = CompositeNoteVerifier::new(
                log_name.clone(),
                key.clone(),
                SignatureKind::Checkpoint,
                &binding,
            );
            let rc = CompositeNoteVerifier::new(
                log_name.clone(),
                key.clone(),
                SignatureKind::ReceiptBatch,
                &binding,
            );
            let sl = CompositeNoteVerifier::new(
                log_name.clone(),
                key.clone(),
                SignatureKind::SealRecord,
                &binding,
            );
            let id = (log_name.clone(), cp.key_id());
            log_checkpoint.insert(id.clone(), cp);
            log_receipt.insert(id.clone(), rc);
            log_seal.insert(id, sl);
        }
        let mut witness_verifiers = BTreeMap::new();
        let mut witness_names = BTreeSet::new();
        for w in witnesses {
            let name = KeyName::new(w.name.clone())?;
            match w.alg {
                WitnessAlg::SubtreeV1MlDsa44 => {
                    let v = subtree_verifier(&name, &w.key)?;
                    witness_verifiers.insert((name, v.key_id()), v);
                }
                WitnessAlg::Composite(_) => {
                    return Err(WitnessError::UnsupportedWitnessAlgorithm(w.name.clone()));
                }
            }
            witness_names.insert(w.name.clone());
        }
        Ok(Self {
            genesis_pin: binding.genesis_pin(),
            binding,
            timestamp_authorities: timestamp_authorities.to_vec(),
            tsa_pin_kind: PinKind::SigningCertificate,
            k_tsa,
            origin,
            bootstrap,
            log_checkpoint,
            log_receipt,
            log_seal,
            witness_verifiers,
            witness_names,
            k: usize::from(k),
        })
    }

    /// The timestamp authorities, each with one to four certificate pins: the authorities a seal
    /// record's tokens are counted against ([`crate::seal`], D57).
    #[must_use]
    pub fn timestamp_authorities(&self) -> &[TimestampAuthority] {
        &self.timestamp_authorities
    }

    /// The number of distinct timestamp authorities a checkpoint's time needs.
    #[must_use]
    pub fn k_tsa(&self) -> u16 {
        self.k_tsa
    }

    /// What the timestamp authorities' pins are hashes of: issuing CAs
    /// ([`PinKind::IssuingCa`]) or signing certificates ([`PinKind::SigningCertificate`]).
    /// Seal records' tokens are verified under it.
    #[must_use]
    pub fn tsa_pin_kind(&self) -> PinKind {
        self.tsa_pin_kind
    }

    /// This policy with its timestamp authorities' pins read as `kind`. The pin rules (one to
    /// four per authority, none repeated within or across authorities) are the same for every
    /// kind. [`WitnessPolicy::from_genesis`] sets the genesis's kind;
    /// [`WitnessPolicy::from_parts`] starts with [`PinKind::SigningCertificate`].
    #[must_use]
    pub fn with_tsa_pin_kind(mut self, kind: PinKind) -> Self {
        self.tsa_pin_kind = kind;
        self
    }

    /// The binding every log signature is verified under.
    #[must_use]
    pub fn binding(&self) -> &LogBinding {
        &self.binding
    }

    /// The log origin this policy is for.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The genesis pin every log signature binds.
    #[must_use]
    pub fn genesis_pin(&self) -> &Hash {
        &self.genesis_pin
    }

    /// The bootstrap phase.
    #[must_use]
    pub fn bootstrap(&self) -> BootstrapPhase {
        self.bootstrap
    }

    /// The number of cosignatures a checkpoint needs.
    #[must_use]
    pub fn k(&self) -> usize {
        self.k
    }

    /// The number of distinct witness names.
    #[must_use]
    pub fn n(&self) -> usize {
        self.witness_names.len()
    }

    /// SHA-256 of every parameter of this policy that a verdict reads (opening a checkpoint,
    /// and judging and attesting a seal record): a saved seal scan state records it, and a scan
    /// is resumed only under a policy with the same digest
    /// ([`crate::SealScanner::resume`]).
    ///
    /// The hashed bytes, with `u16`, `u32` and `u64` big-endian and `field(x)` the `u64` length
    /// of `x` followed by `x`:
    ///
    /// ```text
    /// "rpl-witness-policy-digest/v2\n"
    /// field(context prefix) field(key-ID domain) field(origin) genesis pin (32 bytes)
    /// u8 bootstrap phase (0 unattested, 1 timestamp authority, 2 witnessed)
    /// u64 log keys, then per log key in signed-note key-ID order:
    ///     u16 algorithm code, field(public key)
    /// u64 witnesses, then per witness in (name, key ID) order: field(name), u32 key ID
    /// u64 k
    /// u64 timestamp authorities, then per authority in the policy's order:
    ///     field(name), u64 pins, each pin (32 bytes) in order
    /// u16 k_tsa
    /// u8 timestamp-authority pin kind (1 signing certificate, 2 issuing CA)
    /// ```
    ///
    /// (v2, since v0.6.0, adds the pin kind, so a scan saved under one kind never resumes under
    /// the other; v1 had no pin kind.)
    ///
    /// A witness is hashed by its name and signed-note key ID, not its key bytes, which the
    /// policy doesn't keep. A policy in the timestamp-authority phase, the only one a seal scan
    /// runs under, has no witnesses (`k = 0`).
    #[must_use]
    pub fn policy_digest(&self) -> Hash {
        use sha2::{Digest, Sha256};
        fn field(h: &mut Sha256, x: &[u8]) {
            h.update((x.len() as u64).to_be_bytes());
            h.update(x);
        }
        let mut h = Sha256::new();
        h.update(b"rpl-witness-policy-digest/v2\n");
        field(&mut h, self.binding.ctx_prefix());
        field(&mut h, self.binding.key_id_domain());
        field(&mut h, self.binding.origin().as_bytes());
        h.update(self.binding.genesis_pin().0);
        h.update([match self.bootstrap {
            BootstrapPhase::Unattested => 0u8,
            BootstrapPhase::TimestampAuthority => 1,
            BootstrapPhase::Witnessed => 2,
        }]);
        h.update((self.log_checkpoint.len() as u64).to_be_bytes());
        for v in self.log_checkpoint.values() {
            h.update(v.public_key().algorithm().code().to_be_bytes());
            field(&mut h, v.public_key().as_bytes());
        }
        h.update((self.witness_verifiers.len() as u64).to_be_bytes());
        for (name, id) in self.witness_verifiers.keys() {
            field(&mut h, name.as_str().as_bytes());
            h.update(id.to_be_bytes());
        }
        h.update((self.k as u64).to_be_bytes());
        h.update((self.timestamp_authorities.len() as u64).to_be_bytes());
        for a in &self.timestamp_authorities {
            field(&mut h, a.name.as_bytes());
            h.update((a.pins.len() as u64).to_be_bytes());
            for pin in &a.pins {
                h.update(pin);
            }
        }
        h.update(self.k_tsa.to_be_bytes());
        h.update([pin_kind_code(self.tsa_pin_kind)]);
        Hash(h.finalize().into())
    }

    fn is_listed_name(&self, name: &KeyName) -> bool {
        name.as_str() == self.origin || self.witness_names.contains(name.as_str())
    }

    /// Returns whether `note` carries at least one valid log signature of `kind`. Lines of other
    /// keys and invalid lines are skipped.
    pub(crate) fn verify_log_note(&self, note: &Note, kind: SignatureKind) -> bool {
        let verifiers = match kind {
            SignatureKind::Checkpoint => &self.log_checkpoint,
            SignatureKind::ReceiptBatch => &self.log_receipt,
            SignatureKind::SealRecord => &self.log_seal,
        };
        note.signatures().iter().any(|sig| {
            verifiers
                .get(&(sig.name().clone(), sig.id()))
                .is_some_and(|v| v.verify(note.text(), sig.signature()))
        })
    }

    /// Opens a signed checkpoint note: at least one valid kind-1 log signature, and valid
    /// `subtree/v1` cosignatures from at least `k` distinct witnesses.
    ///
    /// Each signature line is verified individually, so a single corrupted or poisoned witness
    /// line can't reject an otherwise valid `k`-of-`n` checkpoint; see the
    /// [module documentation](self) for how lines are classed. A witness's time is taken only from
    /// a cosignature that verified; with several valid lines from one witness, the latest counts.
    ///
    /// # Errors
    ///
    /// Any [`WitnessError`] but `UnsupportedWitnessAlgorithm` and `InvalidPolicy`.
    pub fn open(&self, note_bytes: &[u8]) -> Result<CosignedCheckpoint, WitnessError> {
        let note = Note::from_bytes(note_bytes)?;
        // A composite signature covers at most 65 535 bytes of text: a longer note can't carry
        // the log's signature, so reject it before parsing or verifying anything.
        if note.text().len() > MAX_BODY_LEN {
            return Err(WitnessError::MalformedCheckpoint);
        }
        let text = CheckpointText::from_bytes(note.text())
            .map_err(|_| WitnessError::MalformedCheckpoint)?;
        if text.size() == 0 && *text.hash() != EMPTY_HASH {
            return Err(WitnessError::MalformedCheckpoint);
        }
        if text.origin() != self.origin {
            return Err(WitnessError::OriginMismatch {
                expected: self.origin.clone(),
                got: text.origin().to_owned(),
            });
        }
        let mut log_algorithms: BTreeSet<u16> = BTreeSet::new();
        let mut cosign_times: BTreeMap<String, UnixMillis> = BTreeMap::new();
        let mut invalid_set: BTreeSet<String> = BTreeSet::new();
        let mut ignored_set: BTreeSet<String> = BTreeSet::new();
        let mut verified_log_keys: BTreeSet<VerifierKey> = BTreeSet::new();
        for sig in note.signatures() {
            let key = (sig.name().clone(), sig.id());
            let name = sig.name().as_str();
            if let Some(verifier) = self.log_checkpoint.get(&key) {
                // Once a log key has verified on this note, its further lines change nothing:
                // skip them rather than verify again. (Invalid lines before a valid one are still
                // tolerated, so poisoning can't block a valid signature.)
                if verified_log_keys.contains(&key) {
                    continue;
                }
                if verifier.verify(note.text(), sig.signature()) {
                    log_algorithms.insert(verifier.algorithm().code());
                    verified_log_keys.insert(key);
                } else {
                    invalid_set.insert(name.to_owned());
                }
            } else if let Some(verifier) = self.witness_verifiers.get(&key) {
                let time = if verifier.verify(note.text(), sig.signature()) {
                    subtree_timestamp_millis(sig.signature())
                } else {
                    None
                };
                if let Some(t) = time {
                    cosign_times
                        .entry(name.to_owned())
                        .and_modify(|cur| *cur = (*cur).max(t))
                        .or_insert(t);
                } else {
                    invalid_set.insert(name.to_owned());
                }
            } else if self.is_listed_name(sig.name()) {
                ignored_set.insert(name.to_owned());
            }
        }
        if log_algorithms.is_empty() {
            return Err(WitnessError::MissingLogSignature);
        }
        if cosign_times.len() < self.k {
            return Err(WitnessError::InsufficientCosignatures {
                have: cosign_times.len(),
                need: self.k,
            });
        }
        let witness_algorithms = cosign_times
            .keys()
            .map(|name| (name.clone(), WitnessAlg::SubtreeV1MlDsa44))
            .collect();
        Ok(CosignedCheckpoint {
            checkpoint: Checkpoint::from_text(&text),
            binding: self.binding.clone(),
            genesis_pin: self.genesis_pin,
            log_algorithms: log_algorithms
                .into_iter()
                .filter_map(|code| Algorithm::try_from(code).ok())
                .collect(),
            cosign_times,
            witness_algorithms,
            invalid_signers: invalid_set.into_iter().collect(),
            ignored_signers: ignored_set.into_iter().collect(),
            note: note_bytes.to_vec(),
        })
    }
}

/// A checkpoint whose log signature and `k`-of-`n` cosignatures verified.
///
/// Only [`WitnessPolicy::open`] makes one, so holding one means the checkpoint was signed under
/// the log's genesis (the model's `issued`) and witnessed.
#[derive(Clone, Debug, PartialEq)]
pub struct CosignedCheckpoint {
    checkpoint: Checkpoint,
    binding: LogBinding,
    genesis_pin: Hash,
    log_algorithms: Vec<Algorithm>,
    cosign_times: BTreeMap<String, UnixMillis>,
    witness_algorithms: BTreeMap<String, WitnessAlg>,
    invalid_signers: Vec<String>,
    ignored_signers: Vec<String>,
    note: Vec<u8>,
}

// `tlog_core::Hash` is a byte array with derived `PartialEq`, so equality is total.
impl Eq for CosignedCheckpoint {}

impl CosignedCheckpoint {
    /// The checkpoint.
    #[must_use]
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// The pin of the genesis the checkpoint was opened under.
    #[must_use]
    pub fn genesis_pin(&self) -> &Hash {
        &self.genesis_pin
    }

    /// The binding the checkpoint was opened under (prefix, key-ID domain, origin, pin).
    #[must_use]
    pub fn binding(&self) -> &LogBinding {
        &self.binding
    }

    /// The algorithms of the log keys whose signature verified, in code order.
    #[must_use]
    pub fn log_algorithms(&self) -> &[Algorithm] {
        &self.log_algorithms
    }

    /// Each cosigning witness's name and its cosignature's timestamp.
    #[must_use]
    pub fn cosign_times(&self) -> &BTreeMap<String, UnixMillis> {
        &self.cosign_times
    }

    /// Each cosigning witness's name and the algorithm of its counted cosignature.
    #[must_use]
    pub fn witness_algorithms(&self) -> &BTreeMap<String, WitnessAlg> {
        &self.witness_algorithms
    }

    /// Key names of listed log or witness keys whose signature line failed verification or had
    /// an invalid timestamp and was skipped (sorted, deduplicated).
    #[must_use]
    pub fn invalid_signers(&self) -> &[String] {
        &self.invalid_signers
    }

    /// Listed names (the log's origin or a witness's name) that signed with a key the genesis
    /// doesn't list, such as an Ed25519 log signature or a `cosignature/v1` cosignature, which
    /// count for nothing (sorted, deduplicated).
    #[must_use]
    pub fn ignored_signers(&self) -> &[String] {
        &self.ignored_signers
    }

    /// The latest cosignature timestamp (`T_late`, [`crate::time::latest_time`]), or `None` with
    /// no cosignatures.
    ///
    /// With fewer than `k` compromised witnesses, at least one cosigner is honest, so this is no
    /// earlier than an honest witness's clock at cosigning: what [`crate::time`] relies on. Only
    /// verified `subtree/v1` cosignatures contribute.
    #[must_use]
    pub fn latest_cosign_time(&self) -> Option<UnixMillis> {
        self.cosign_times.values().copied().max()
    }

    /// The earliest cosignature timestamp, or `None` with no cosignatures.
    ///
    /// Since v0.4.0 accusations no longer use it: [`crate::receipt_status`] judges on the median
    /// `T_ckpt` ([`crate::time::checkpoint_time`], D54), because one backdating witness could pull
    /// the earliest time back and suppress every accusation.
    #[must_use]
    pub fn earliest_cosign_time(&self) -> Option<UnixMillis> {
        self.cosign_times.values().copied().min()
    }

    /// The signed note, as received.
    #[must_use]
    pub fn note(&self) -> &[u8] {
        &self.note
    }
}
