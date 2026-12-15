//! # rpl-tlog
//!
//! The verifier side of a C2SP tiled transparency log (`tlog-tiles`, `tlog-checkpoint`,
//! `signed-note`, `tlog-cosignature`), as the Research Provenance Ledger specifies it (SPEC §7)
//! and following its log model action for action (`spec/quint/log.qnt`, with Lean proofs of
//! rollback, split view, mirror fork, k-of-n equivocation, stall, no false alarm and the relying
//! party's mirror gate; the model is in `spec/quint/` and `lean/`).
//!
//! The log signs with a post-quantum **composite** key (ML-DSA-87 and SLH-DSA, both of which must
//! verify, through [`rpl_sig`]), and witnesses cosign with C2SP `subtree/v1` (ML-DSA-44); Ed25519
//! counts for nothing (D51). Every log signature is bound to the log's **genesis** entry, which
//! pins its keys and policies. Another tenant whose leaf 0 is its own genesis record runs its log
//! on the same code through [`WitnessPolicy::from_parts`] and its own [`LogBinding`].
//!
//! Every log built on this crate stores **opaque entries** after its genesis: what an entry means
//! is the application's business (the ledger's records, or any other tenant's). The crate is
//! transport-free and synchronous at its core, so it builds for native and `wasm32` targets alike:
//!
//! - [`genesis`]: the genesis entry (entry 0), its canonical encoding and its pin;
//! - [`composite`]: the composite log signature, its signed message and context, and its
//!   signed-note embedding (signer and verifier);
//! - [`checkpoint`]: checkpoints and the consistency check between two of them (the model's
//!   `proof(a, b)`), on top of `tlog_core`'s RFC 6962 proofs;
//! - [`witness`]: opening a checkpoint signed by the log and cosigned by at least `k` of `n`
//!   witnesses, with fault-tolerant signature verification and cosignature timestamps;
//! - [`client`]: the verifier's state machine, one-to-one with the model's `serve`, `compare`,
//!   `relyServe` and `act` actions (plus the compact SHA-256 mirror pin, proof planning, and
//!   overdue timer);
//! - [`time`]: what an attested seal proves about time: the median `T_ckpt`, `T_late`, and the
//!   strict beacon-margin check, over the sealed [`AttestedTimes`];
//! - [`seal`]: seal records (D57): a seal's RFC 3161 tokens in one log entry signed by the log
//!   key (kind 3), the operator's seal request, the sequencer's append checks, the verifier's
//!   validity and finality check, and the log-order scan that decides which records count;
//! - [`scan_state`]: a seal scan's saved progress (`rpl-seal-scan-state/v1`), from which a scan
//!   resumes reading only the entries after it, exactly as strictly as a scan from leaf 0;
//! - [`record`]: records (`rpl-record/v1`), the first entries with a meaning readers agree on
//!   (the kind `assessment-commitment/1`), and the rules by which a reader classifies every
//!   entry (seal record, seal nudge, record, opaque);
//! - [`receipt`]: per-batch signed receipts (`rpl-receipt-batch/v1`), per-entry inclusion proofs
//!   into the batch root, the per-entry receipt wire format (`rpl-entry-receipt/v1`), term checks, and
//!   the maximum merge delay;
//! - [`mirror`]: the checkpoint mirror's interface;
//! - [`tiles`]: reading a tiled log through any tile source;
//! - [`api`]: the sequencer's submission API (`add-entry`, and the operator's `seal`);
//! - [`memlog`]: an in-memory reference log, kept public as the reference fixture for tests and
//!   conformance against the model.
//!
//! **Status: v0.7.0.** Genesis format 3 (timestamp authorities pinned by one to four issuing-CA
//! certificates; format 2, pinned by signing certificates, D56, still decodes). The
//! median `T_ckpt` with O9a judged on it (D54), and seal records (D57): in the
//! timestamp-authority phase a seal's times come from the tokens in its seal record. v0.4.2 added
//! the seal nudge (`rpl-seal-nudge/v1`, an ordinary entry that moves an idle log past a stuck
//! seal floor) and its API names. v0.4.3 added [`tiles::TileSet::prove_consistency`], which
//! tells a tile that doesn't authenticate against the newer checkpoint's root (a read error, no
//! verdict) from authenticated tiles that show a fork; `impl ConsistencyProofs for TileSet` uses
//! it, so a tampered tile is an error, never an alarm. v0.5.0 adds a seal scan's saved progress
//! ([`SealScanState`], `rpl-seal-scan-state/v1`) and resuming from it, reading only the entries
//! after it ([`SealScanner::resume`]); `SealScanner::seal_for` and `first_seal_including` now
//! answer a `Result` (a breaking change). v0.6.0 adds genesis format 3 and the policy's pin kind
//! ([`WitnessPolicy::tsa_pin_kind`]); its API is additive, but [`Genesis::new`] now encodes
//! format 3 and [`WitnessPolicy::policy_digest`] values changed, hence the minor version.
//! v0.7.0 adds records ([`record`]: `rpl-record/v1`, the kind `assessment-commitment/1`, and
//! [`record::classify`]); the API is additive and the seal scan ignores records, but the
//! crate's version is in a saved seal scan's verifier line
//! ([`scan_state::scan_state_verifier`]), so a scan state saved by 0.6.0 isn't resumed by 0.7.0
//! (the scan starts from leaf 0 instead). Not yet implemented: the reserved composite witness
//! cosignature, and parameter changes after genesis (including the cutover out of the
//! timestamp-authority phase, and `P_tsa_list` changes, so a seal is verified under the
//! genesis's authorities). The sequencer (`crates/rpl-log-worker`, a
//! Cloudflare Worker) builds on this crate.
//!
//! Enable the optional `serde` feature for `Serialize` / `Deserialize` on [`ClientSnapshot`],
//! [`Checkpoint`], [`Alarm`], and [`ReceiptBatch`].

pub mod api;
pub mod checkpoint;
pub mod client;
pub mod composite;
pub mod genesis;
pub mod memlog;
pub mod mirror;
pub mod receipt;
pub mod record;
pub mod scan_state;
pub mod seal;
pub mod tiles;
pub mod time;
pub mod witness;

#[cfg(feature = "serde")]
pub(crate) mod hash_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use tlog_core::Hash;

    pub fn serialize<S: Serializer>(hash: &Hash, serializer: S) -> Result<S::Ok, S::Error> {
        hash.0.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Hash, D::Error> {
        <[u8; 32]>::deserialize(deserializer).map(Hash)
    }
}

pub use checkpoint::{Checkpoint, verify_extends};
pub use client::{
    Alarm, ClientSnapshot, ClientState, CompareError, CompareVerdict, ConsistencyProofs, Gate,
    MissingProof, ProofCache, ServeOutcome,
};
pub use composite::{CompositeError, CompositeNoteVerifier, LogBinding, LogSigner, SignatureKind};
pub use genesis::{
    BootstrapPhase, Genesis, GenesisError, GenesisParams, GenesisWitness, TimestampAuthority,
    WitnessAlg,
};
pub use receipt::{
    BatchTree, Receipt, ReceiptBatch, ReceiptError, ReceiptStatus, ReceiptWire,
    local_overdue_alarm, receipt_status, receipt_status_with_leaf,
};
pub use record::{AssessmentCommitment, EntryClass, Record, RecordError, Tier};
pub use rpl_sig;
pub use rpl_tsa;
/// What a genesis's timestamp-authority pins are hashes of (`rpl_tsa::PinKind`): issuing CAs
/// (format 3) or signing certificates (format 2).
pub use rpl_tsa::PinKind as TsaPinKind;
pub use scan_state::SealScanState;
pub use seal::{
    SealAlarm, SealAttestedCheckpoint, SealError, SealRecord, SealRequest, SealScanner,
    SealVerdict, VerifiedSealRecord,
};
pub use signed_note::{KeyName, Note, NoteError, NoteSignature, NoteSigner, NoteVerifier};
pub use tiles::TileError;
pub use time::{AttestedTimes, checkpoint_time, latest_time};
pub use tlog_core::{EMPTY_HASH, Hash, LeafIndex, Proof, TlogError, record_hash};
pub use witness::{CosignedCheckpoint, WitnessError, WitnessPolicy};

/// Milliseconds since the Unix epoch, as C2SP `subtree/v1` cosignatures carry them (to the second).
pub type UnixMillis = u64;
