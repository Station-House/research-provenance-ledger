//! # rpl-tlog
//!
//! The verifier side of a C2SP tiled transparency log (`tlog-tiles`, `tlog-checkpoint`,
//! `signed-note`, `tlog-cosignature`), as the Research Provenance Ledger specifies it (SPEC §7)
//! and following its log model action for action (`spec/quint/log.qnt`, with Lean proofs of
//! rollback, split view, mirror fork, k-of-n equivocation, stall, no false alarm and the relying
//! party's mirror gate; the model lands in this repository next).
//!
//! Every log built on this crate stores **opaque entries**: what an entry means is the
//! application's business (the ledger's records, or any other tenant's). The crate is
//! transport-free and synchronous at its core, so it builds for native and `wasm32` targets alike:
//!
//! - [`checkpoint`]: checkpoints and the consistency check between two of them (the model's
//!   `proof(a, b)`), on top of `tlog_core`'s RFC 6962 proofs;
//! - [`witness`]: opening a checkpoint signed by the log and cosigned by at least `k` of `n`
//!   witnesses, with every cosignature's timestamp;
//! - [`client`]: the verifier's state machine, one-to-one with the model's `serve`, `compare` and
//!   `dispatch` actions (plus the mirror-head pin, which the model assumes);
//! - [`time`]: what a cosigned checkpoint proves about time (the beacon-margin check);
//! - [`receipt`]: signed inclusion receipts and the maximum merge delay;
//! - [`mirror`]: the checkpoint mirror's interface;
//! - [`tiles`]: reading a tiled log through any tile source;
//! - [`api`]: the sequencer's submission API (`add-entry`);
//! - [`memlog`]: an in-memory reference log, for tests and for conformance against the model.
//!
//! **Status: API skeleton** (`tlog-api-v0.1.0`). Signatures are what dependants pin to. Bodies
//! marked `todo!()` come in later releases; the checkpoint, witness, client and time modules are
//! implemented and tested.

pub mod api;
pub mod checkpoint;
pub mod client;
pub mod memlog;
pub mod mirror;
pub mod receipt;
pub mod tiles;
pub mod time;
pub mod witness;

pub use checkpoint::{Checkpoint, verify_extends};
pub use client::{
    Alarm, ClientSnapshot, ClientState, CompareVerdict, ConsistencyProofs, Gate, MissingProof,
    ProofCache, ServeOutcome,
};
pub use signed_note::KeyName;
pub use tlog_core::{EMPTY_HASH, Hash, LeafIndex, Proof, TlogError, record_hash};
pub use witness::{CosignedCheckpoint, WitnessError, WitnessPolicy};

/// Milliseconds since the Unix epoch, as C2SP cosignatures carry them (to the second).
pub type UnixMillis = u64;
