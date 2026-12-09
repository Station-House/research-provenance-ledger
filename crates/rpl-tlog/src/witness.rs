//! Opening a checkpoint signed by the log and cosigned by `k` of `n` witnesses (SPEC §7.4).
//!
//! Azul's `tlog_checkpoint::open_checkpoint` requires a signature from *every* verifier it is
//! given and aborts on any invalid signature line; a witnessed log needs `k`-of-`n` fault
//! tolerance, so this module verifies each signature line individually against the policy's
//! verifiers, skipping invalid lines and ignoring unknown keys. Witnesses are identified by key
//! name: a witness may hold several keys (for rotation or algorithm migration) and counts once.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use signed_note::{Ed25519NoteVerifier, KeyName, Note, NoteError, NoteVerifier};
use thiserror::Error;
use tlog_checkpoint::CheckpointText;
use tlog_core::EMPTY_HASH;
use tlog_cosignature::CosignatureV1NoteVerifier;

use crate::{UnixMillis, checkpoint::Checkpoint};

/// Length of a C2SP `cosignature/v1` signature payload: an 8-byte big-endian Unix timestamp in
/// seconds followed by a 64-byte Ed25519 signature.
const COSIGNATURE_V1_SIG_LEN: usize = 8 + 64;

/// Why a checkpoint note was rejected.
#[derive(Debug, Error)]
pub enum WitnessError {
    /// The note didn't parse, or a verifier key string was invalid.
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
    /// No valid signature from any of the log's keys is present.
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
    /// A witness verifier verified a signature but defines no timestamp (not a timed cosignature).
    #[error("cosignature from {0} has no timestamp")]
    UntimedCosignature(String),
    /// The policy itself is invalid.
    #[error("invalid witness policy: {0}")]
    InvalidPolicy(&'static str),
}

type VerifierKey = (KeyName, u32);
type VerifierMap = BTreeMap<VerifierKey, Box<dyn NoteVerifier + Send + Sync>>;

/// Which keys a checkpoint must carry: at least one of the log's, and `k` of the `n` witnesses'.
///
/// Both the log and each witness may have multiple keys (for rotation or algorithm migration).
/// Witnesses are identified by key name and counted at most once regardless of how many keys they
/// sign with.
pub struct WitnessPolicy {
    origin: String,
    log_verifiers: VerifierMap,
    witness_verifiers: VerifierMap,
    witness_names: BTreeSet<String>,
    k: usize,
}

impl fmt::Debug for WitnessPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let log_keys: Vec<String> = self
            .log_verifiers
            .keys()
            .map(|(name, id)| format!("{name}+{id:08x}"))
            .collect();
        let witness_keys: Vec<String> = self
            .witness_verifiers
            .keys()
            .map(|(name, id)| format!("{name}+{id:08x}"))
            .collect();
        f.debug_struct("WitnessPolicy")
            .field("origin", &self.origin)
            .field("log_keys", &log_keys)
            .field("witness_keys", &witness_keys)
            .field("k", &self.k)
            .field("n", &self.witness_names.len())
            .finish()
    }
}

/// Extracts the Unix-millisecond timestamp from an already-verified witness cosignature.
///
/// Local workaround for an unchecked `ts * 1000` multiplication in Azul's
/// `CosignatureV1NoteVerifier::extract_timestamp_millis` (rev `21edb38`): for 72-byte
/// `cosignature/v1` signatures we read the 8-byte big-endian seconds prefix ourselves and convert
/// with `checked_mul(1000)`. On overflow (or extraction failure on other formats), returns
/// `Ok(None)` so the caller treats the cosignature as invalid and skips it. Returns
/// `Err(WitnessError::UntimedCosignature(_))` if the verifier carries no timestamp at all.
fn extract_cosign_timestamp_millis(
    verifier: &dyn NoteVerifier,
    sig: &[u8],
) -> Result<Option<UnixMillis>, WitnessError> {
    if sig.len() == COSIGNATURE_V1_SIG_LEN {
        let ts_secs = u64::from_be_bytes([
            sig[0], sig[1], sig[2], sig[3], sig[4], sig[5], sig[6], sig[7],
        ]);
        return Ok(ts_secs.checked_mul(1000));
    }
    match verifier.extract_timestamp_millis(sig) {
        Ok(Some(ms)) => Ok(Some(ms)),
        Ok(None) => Err(WitnessError::UntimedCosignature(
            verifier.name().as_str().to_owned(),
        )),
        Err(_) => Ok(None),
    }
}

impl WitnessPolicy {
    /// A policy for the log named `origin`, signed by any key in `log` and cosigned by `k` of the
    /// `n` distinct witness names in `witnesses`.
    ///
    /// `k = 0` with no witnesses is v1 / bootstrap (a log signature alone). Otherwise `origin`
    /// must be a single non-empty line, `log` must be non-empty, no witness may share a log key's
    /// name, no `(name, key_id)` pair may appear twice, `k ≤ n`, and `2k > n`, so two inconsistent
    /// checkpoints need at least `2k − n` witness keys (SPEC §7.4).
    ///
    /// # Errors
    ///
    /// [`WitnessError::InvalidPolicy`] if any of those conditions fails.
    pub fn new(
        origin: &str,
        log: Vec<Box<dyn NoteVerifier + Send + Sync>>,
        witnesses: Vec<Box<dyn NoteVerifier + Send + Sync>>,
        k: usize,
    ) -> Result<Self, WitnessError> {
        if origin.is_empty() || origin.contains('\n') || origin.contains('\r') {
            return Err(WitnessError::InvalidPolicy(
                "origin must be a single non-empty line",
            ));
        }
        if log.is_empty() {
            return Err(WitnessError::InvalidPolicy(
                "at least one log key is required",
            ));
        }
        let mut log_names = BTreeSet::new();
        let mut log_verifiers: VerifierMap = BTreeMap::new();
        for verifier in log {
            let key = (verifier.name().clone(), verifier.key_id());
            if log_verifiers.contains_key(&key) {
                return Err(WitnessError::InvalidPolicy("duplicate log verifier key"));
            }
            log_names.insert(verifier.name().as_str().to_owned());
            log_verifiers.insert(key, verifier);
        }
        let mut witness_names = BTreeSet::new();
        let mut witness_verifiers: VerifierMap = BTreeMap::new();
        for verifier in witnesses {
            let name = verifier.name().as_str().to_owned();
            if log_names.contains(&name) {
                return Err(WitnessError::InvalidPolicy(
                    "a witness can't share a log key's name",
                ));
            }
            let key = (verifier.name().clone(), verifier.key_id());
            if witness_verifiers.contains_key(&key) {
                return Err(WitnessError::InvalidPolicy(
                    "duplicate witness verifier key",
                ));
            }
            witness_names.insert(name);
            witness_verifiers.insert(key, verifier);
        }
        let n = witness_names.len();
        if k > n {
            return Err(WitnessError::InvalidPolicy(
                "k exceeds the number of witnesses",
            ));
        }
        if n > 0 && 2 * k <= n {
            return Err(WitnessError::InvalidPolicy("2k > n is required"));
        }
        Ok(Self {
            origin: origin.to_owned(),
            log_verifiers,
            witness_verifiers,
            witness_names,
            k,
        })
    }

    /// Builds a policy from C2SP encoded verifier keys.
    ///
    /// `log_vkeys` are parsed as Ed25519 signed-note verifier keys (`<name>+<id>+<base64>`,
    /// algorithm `0x01`); `witness_vkeys` are parsed as C2SP `cosignature/v1` verifier keys
    /// (algorithm `0x04`). Multiple keys may share a name (key rotation); `n` is the number of
    /// distinct witness names.
    ///
    /// # Errors
    ///
    /// [`WitnessError::Note`] if any verifier key string is malformed, or
    /// [`WitnessError::InvalidPolicy`] if the resulting policy violates [`WitnessPolicy::new`].
    pub fn from_vkeys(
        origin: &str,
        log_vkeys: &[&str],
        witness_vkeys: &[&str],
        k: usize,
    ) -> Result<Self, WitnessError> {
        let log: Vec<Box<dyn NoteVerifier + Send + Sync>> = log_vkeys
            .iter()
            .map(|vkey| {
                let v = Ed25519NoteVerifier::new_from_encoded_key(vkey)?;
                Ok::<Box<dyn NoteVerifier + Send + Sync>, NoteError>(Box::new(v))
            })
            .collect::<Result<_, _>>()?;
        let witnesses: Vec<Box<dyn NoteVerifier + Send + Sync>> = witness_vkeys
            .iter()
            .map(|vkey| {
                let v = CosignatureV1NoteVerifier::new_from_encoded_key(vkey)?;
                Ok::<Box<dyn NoteVerifier + Send + Sync>, NoteError>(Box::new(v))
            })
            .collect::<Result<_, _>>()?;
        Self::new(origin, log, witnesses, k)
    }

    /// The log origin this policy is for.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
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

    /// Returns whether `note` carries at least one valid signature from any configured log key.
    /// Unknown keys and invalid signature lines are skipped.
    pub(crate) fn verify_log_note(&self, note: &Note) -> bool {
        for sig in note.signatures() {
            let key = (sig.name().clone(), sig.id());
            if let Some(verifier) = self.log_verifiers.get(&key)
                && verifier.verify(note.text(), sig.signature())
            {
                return true;
            }
        }
        false
    }

    /// Opens a signed checkpoint note: at least one valid log signature, and valid timed
    /// cosignatures from at least `k` distinct witnesses.
    ///
    /// Each signature line is verified individually so a single corrupted or poisoned witness line
    /// cannot reject an otherwise valid `k`-of-`n` checkpoint. Failed known-key lines are skipped
    /// and their key names are reported in [`CosignedCheckpoint::invalid_signers`]; unknown keys
    /// are ignored.
    ///
    /// # Errors
    ///
    /// Any [`WitnessError`] but `InvalidPolicy`.
    pub fn open(&self, note_bytes: &[u8]) -> Result<CosignedCheckpoint, WitnessError> {
        let note = Note::from_bytes(note_bytes)?;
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
        let mut log_signed = false;
        let mut cosign_times: BTreeMap<String, UnixMillis> = BTreeMap::new();
        let mut invalid_set: BTreeSet<String> = BTreeSet::new();
        for sig in note.signatures() {
            let key = (sig.name().clone(), sig.id());
            if let Some(verifier) = self.log_verifiers.get(&key) {
                if verifier.verify(note.text(), sig.signature()) {
                    log_signed = true;
                } else {
                    invalid_set.insert(sig.name().as_str().to_owned());
                }
            } else if let Some(verifier) = self.witness_verifiers.get(&key) {
                if !verifier.verify(note.text(), sig.signature()) {
                    invalid_set.insert(sig.name().as_str().to_owned());
                    continue;
                }
                if let Some(t) =
                    extract_cosign_timestamp_millis(verifier.as_ref(), sig.signature())?
                {
                    cosign_times
                        .entry(sig.name().as_str().to_owned())
                        .and_modify(|cur| *cur = (*cur).max(t))
                        .or_insert(t);
                } else {
                    invalid_set.insert(sig.name().as_str().to_owned());
                }
            }
        }
        if !log_signed {
            return Err(WitnessError::MissingLogSignature);
        }
        if cosign_times.len() < self.k {
            return Err(WitnessError::InsufficientCosignatures {
                have: cosign_times.len(),
                need: self.k,
            });
        }
        Ok(CosignedCheckpoint {
            checkpoint: Checkpoint::from_text(&text),
            cosign_times,
            invalid_signers: invalid_set.into_iter().collect(),
            note: note_bytes.to_vec(),
        })
    }
}

/// A checkpoint whose log signature and `k`-of-`n` cosignatures verified.
///
/// Only [`WitnessPolicy::open`] makes one, so holding one means the checkpoint was signed (the
/// model's `issued`) and witnessed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosignedCheckpoint {
    checkpoint: Checkpoint,
    cosign_times: BTreeMap<String, UnixMillis>,
    invalid_signers: Vec<String>,
    note: Vec<u8>,
}

impl CosignedCheckpoint {
    /// The checkpoint.
    #[must_use]
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// Each cosigning witness's name and its cosignature's timestamp.
    #[must_use]
    pub fn cosign_times(&self) -> &BTreeMap<String, UnixMillis> {
        &self.cosign_times
    }

    /// Key names of configured log or witness keys whose signature line failed verification or had
    /// an invalid timestamp and was skipped (sorted, deduplicated).
    #[must_use]
    pub fn invalid_signers(&self) -> &[String] {
        &self.invalid_signers
    }

    /// The latest cosignature timestamp, or `None` with no cosignatures (v1).
    ///
    /// With fewer than `k` compromised witnesses, at least one cosigner is honest, so this is no
    /// earlier than an honest witness's clock at cosigning: what [`crate::time`] relies on.
    #[must_use]
    pub fn latest_cosign_time(&self) -> Option<UnixMillis> {
        self.cosign_times.values().copied().max()
    }

    /// The signed note, as received.
    #[must_use]
    pub fn note(&self) -> &[u8] {
        &self.note
    }
}
