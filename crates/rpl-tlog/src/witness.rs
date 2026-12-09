//! Opening a checkpoint signed by the log and cosigned by `k` of `n` witnesses (SPEC §7.4).
//!
//! Azul's `tlog_checkpoint::open_checkpoint` requires a signature from *every* verifier it is
//! given; a witnessed log needs any `k` of `n`, so this module counts verified cosignatures itself.
//! Witnesses are told apart by key name: a witness counts once whatever number of its signatures
//! the note carries.

use std::collections::{BTreeMap, BTreeSet};

use signed_note::{Note, NoteError, NoteVerifier, VerifierList};
use thiserror::Error;
use tlog_checkpoint::CheckpointText;

use crate::{UnixMillis, checkpoint::Checkpoint};

/// Why a checkpoint note was rejected.
#[derive(Debug, Error)]
pub enum WitnessError {
    /// The note didn't parse, or a signature from a known key didn't verify.
    #[error("signed note: {0}")]
    Note(#[from] NoteError),
    /// The note's text isn't a checkpoint.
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
    /// The log's own signature is missing.
    #[error("missing the log's signature")]
    MissingLogSignature,
    /// Fewer than `k` distinct witnesses cosigned.
    #[error("{have} of the {need} cosignatures required")]
    InsufficientCosignatures {
        /// Distinct witnesses whose cosignature verified.
        have: usize,
        /// The policy's `k`.
        need: usize,
    },
    /// A cosignature verified but carries no timestamp (not a `cosignature/v1`).
    #[error("cosignature from {0} has no timestamp")]
    UntimedCosignature(String),
    /// The policy itself is invalid.
    #[error("invalid witness policy: {0}")]
    InvalidPolicy(&'static str),
}

/// Which keys a checkpoint must carry: the log's, and `k` of the `n` witnesses'.
pub struct WitnessPolicy {
    origin: String,
    log_name: String,
    log_key_id: u32,
    witness_names: BTreeSet<String>,
    k: usize,
    verifiers: VerifierList,
}

impl WitnessPolicy {
    /// A policy for the log named `origin`, signed by `log`, cosigned by `k` of `witnesses`.
    ///
    /// `k = 0` with no witnesses is v1 / bootstrap (the log's signature alone). Otherwise the
    /// witnesses' names must be distinct, distinct from the log's, `k ≤ n`, and `2k > n`, so two
    /// inconsistent checkpoints need at least `2k − n` witness keys (SPEC §7.4).
    ///
    /// # Errors
    ///
    /// [`WitnessError::InvalidPolicy`] if any of those conditions fails.
    pub fn new(
        origin: &str,
        log: Box<dyn NoteVerifier>,
        witnesses: Vec<Box<dyn NoteVerifier>>,
        k: usize,
    ) -> Result<Self, WitnessError> {
        let n = witnesses.len();
        let log_name = log.name().as_str().to_owned();
        let log_key_id = log.key_id();
        let witness_names: BTreeSet<String> = witnesses
            .iter()
            .map(|w| w.name().as_str().to_owned())
            .collect();
        if witness_names.len() != n {
            return Err(WitnessError::InvalidPolicy(
                "witness names must be distinct",
            ));
        }
        if witness_names.contains(&log_name) {
            return Err(WitnessError::InvalidPolicy(
                "a witness can't share the log's name",
            ));
        }
        if k > n {
            return Err(WitnessError::InvalidPolicy(
                "k exceeds the number of witnesses",
            ));
        }
        if n > 0 && 2 * k <= n {
            return Err(WitnessError::InvalidPolicy("2k > n is required"));
        }
        let mut all = witnesses;
        all.push(log);
        Ok(Self {
            origin: origin.to_owned(),
            log_name,
            log_key_id,
            witness_names,
            k,
            verifiers: VerifierList::new(all),
        })
    }

    /// The number of cosignatures a checkpoint needs.
    #[must_use]
    pub fn k(&self) -> usize {
        self.k
    }

    /// The number of witnesses.
    #[must_use]
    pub fn n(&self) -> usize {
        self.witness_names.len()
    }

    /// Opens a signed checkpoint note: the log's signature, and cosignatures from at least `k`
    /// distinct witnesses, each with its timestamp. Signatures from unknown keys are ignored.
    ///
    /// # Errors
    ///
    /// Any [`WitnessError`] but `InvalidPolicy`.
    pub fn open(&self, note_bytes: &[u8]) -> Result<CosignedCheckpoint, WitnessError> {
        let note = Note::from_bytes(note_bytes)?;
        let (verified, _unknown) = note.verify(&self.verifiers)?;
        let text = CheckpointText::from_bytes(note.text())
            .map_err(|_| WitnessError::MalformedCheckpoint)?;
        if text.origin() != self.origin {
            return Err(WitnessError::OriginMismatch {
                expected: self.origin.clone(),
                got: text.origin().to_owned(),
            });
        }
        let mut log_signed = false;
        let mut cosign_times = BTreeMap::new();
        for sig in &verified {
            let name = sig.name().as_str();
            if name == self.log_name && sig.id() == self.log_key_id {
                log_signed = true;
            } else if self.witness_names.contains(name) {
                let key = signed_note::Verifiers::verifier(&self.verifiers, sig.name(), sig.id())?;
                let t = key
                    .extract_timestamp_millis(sig.signature())?
                    .ok_or_else(|| WitnessError::UntimedCosignature(name.to_owned()))?;
                cosign_times.entry(name.to_owned()).or_insert(t);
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
