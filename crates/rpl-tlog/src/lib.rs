//! # rpl-tlog
//!
//! The verifier side of a C2SP tiled transparency log (`tlog-tiles`, `tlog-checkpoint`,
//! `signed-note`, `tlog-cosignature`), as the Research Provenance Ledger specifies it (SPEC §7)
//! and following its log model action for action (`spec/quint/log.qnt`, with Lean proofs of
//! rollback, split view, mirror fork, k-of-n equivocation, stall, no false alarm and the relying
//! party's mirror gate; the model is in `spec/quint/` and `lean/`).
//!
//! Every log built on this crate stores **opaque entries**: what an entry means is the
//! application's business (the ledger's records, or any other tenant's). The crate is
//! transport-free and synchronous at its core, so it builds for native and `wasm32` targets alike:
//!
//! - [`genesis`]: the genesis entry (entry 0), its canonical encoding and its pin;
//! - [`composite`]: the composite log signature, its signed message and context, and its
//!   signed-note embedding (signer and verifier);
//! - [`checkpoint`]: checkpoints and the consistency check between two of them (the model's
//!   `proof(a, b)`), on top of `tlog_core`'s RFC 6962 proofs;
//! - [`witness`]: opening a checkpoint signed by the log and cosigned by at least `k` of `n`
//!   witnesses, with fault-tolerant signature verification, key rotation, and cosignature
//!   timestamps;
//! - [`client`]: the verifier's state machine, one-to-one with the model's `serve`, `compare`,
//!   `relyServe` and `act` actions (plus the compact SHA-256 mirror pin, proof planning, and
//!   overdue timer);
//! - [`time`]: what a cosigned checkpoint proves about time (the strict beacon-margin check);
//! - [`receipt`]: signed `rpl-receipt/v1` inclusion receipts, term checks, and the maximum merge
//!   delay;
//! - [`mirror`]: the checkpoint mirror's interface;
//! - [`tiles`]: reading a tiled log through any tile source;
//! - [`api`]: the sequencer's submission API (`add-entry`);
//! - [`memlog`]: an in-memory reference log, kept public as the reference fixture for tests and
//!   conformance against the model.
//!
//! **Status: v0.2.1** (compatible with API `tlog-api-v0.2.0`). The `checkpoint`, `witness`,
//! `client`, `time`, `receipt`, `tiles`, and `memlog` modules are implemented and tested; the
//! sequencer comes next.
//!
//! Enable the optional `serde` feature for `Serialize` / `Deserialize` on [`ClientSnapshot`],
//! [`Checkpoint`], [`Alarm`], and [`Receipt`].

pub mod api;
pub mod checkpoint;
pub mod client;
pub mod composite;
pub mod genesis;
pub mod memlog;
pub mod mirror;
pub mod receipt;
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
pub use composite::{CompositeError, CompositeNoteVerifier, LogSigner, SignatureKind};
pub use genesis::{
    BootstrapPhase, Genesis, GenesisError, GenesisParams, GenesisWitness, TimestampAuthority,
    WitnessAlg,
};
pub use receipt::{Receipt, ReceiptError, ReceiptStatus, receipt_status};
pub use rpl_sig;
pub use signed_note::{KeyName, NoteSigner, NoteVerifier};
pub use tiles::TileError;
pub use tlog_core::{EMPTY_HASH, Hash, LeafIndex, Proof, TlogError, record_hash};
pub use witness::{CosignedCheckpoint, WitnessError, WitnessPolicy};

/// Milliseconds since the Unix epoch, as C2SP cosignatures carry them (to the second).
pub type UnixMillis = u64;
