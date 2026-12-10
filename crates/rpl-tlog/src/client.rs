//! The verifier's state machine: a client's checkpoint cache, its comparison with the mirror, and
//! the relying party's gate (SPEC §7.3).
//!
//! It is the log model's client, action for action (`spec/quint/log.qnt`):
//!
//! | Model | Here |
//! |---|---|
//! | `serve(c, cp)` | [`ClientState::serve`] |
//! | `compare(c)` | [`ClientState::compare`] |
//! | `relyServe` / `act` (the relying party's mirror rule) | [`ClientState::gate`] |
//! | `proof(a, b)` | [`extends`], a checked RFC 6962 consistency proof |
//!
//! Beyond the model, [`ClientState::compare`] also pins the mirror's history using a compact
//! SHA-256 hash chain over seen entries' checkpoints (`mirror_len`, `mirror_head`,
//! `mirror_chain`). The model takes the mirror's append-only property as an assumption (A-mirror);
//! the pin detects a mirror that rewrites what this client saw.
//!
//! The state is pure. Consistency proofs come from a [`ConsistencyProofs`] source, which an
//! application backs with the log's tiles ([`crate::tiles`]) or with proofs it has prefetched
//! using [`ClientState::compare_plan`] / [`ClientState::serve_plan`] and [`ProofCache`]; a
//! transport error is returned and changes nothing, never an alarm.

use std::collections::BTreeMap;

use base64::{Engine, prelude::BASE64_STANDARD};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tlog_core::{EMPTY_HASH, Hash, Proof};

use crate::{
    UnixMillis,
    checkpoint::{Checkpoint, verify_extends},
    witness::CosignedCheckpoint,
};

/// A source of consistency proofs, usually the log itself.
pub trait ConsistencyProofs {
    /// A transport or storage error, including data that fails authentication (a tampered
    /// tile, [`crate::tiles::TileSet::prove_consistency`]): no verdict, retry later.
    type Error;

    /// A proof that `new` extends `old` (`old.size < new.size`), or `Ok(None)` for "no proof".
    ///
    /// `Ok(None)` is a verdict: the caller raises an alarm on it ([`Alarm::Rollback`],
    /// [`Alarm::Clash`], [`Alarm::MirrorFork`]). Return it only on authenticated evidence that
    /// `new` doesn't extend `old` (tiles authenticated against `new.root` that show another
    /// root at `old.size`, as [`crate::tiles::TileSet::prove_consistency`] decides), or when a
    /// source the caller trusts to answer for the log (the log itself, over an authenticated
    /// channel) says it has no proof: a log that can't produce a valid proof is then treated as
    /// having none, and that is the log's fault. A returned proof needn't be trusted: the
    /// caller verifies it, and one that doesn't verify counts as none.
    ///
    /// Data that fails authentication (a tampered or truncated tile, a malformed response from
    /// any party on the path) is **never** `Ok(None)`: it says nothing about the log, so return
    /// it as `Err`.
    ///
    /// # Errors
    ///
    /// A transport or storage error, or data that fails authentication: no verdict, and the
    /// caller's state is left unchanged.
    fn consistency_proof(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
    ) -> Result<Option<Proof>, Self::Error>;
}

/// Whether `new` extends `old` (the model's `proof(old, new)`), asking `proofs` for the proof
/// only when one is needed.
///
/// An empty tree (`size == 0`) is valid only with root [`EMPTY_HASH`].
///
/// # Errors
///
/// The proof source's transport error.
pub fn extends<P: ConsistencyProofs + ?Sized>(
    old: &Checkpoint,
    new: &Checkpoint,
    proofs: &P,
) -> Result<bool, P::Error> {
    if old.origin != new.origin || old.size > new.size {
        return Ok(false);
    }
    if old.size == 0 {
        if old.root != EMPTY_HASH {
            return Ok(false);
        }
        if new.size == 0 {
            return Ok(new.root == EMPTY_HASH);
        }
        return Ok(true);
    }
    if old.size == new.size {
        return Ok(old.root == new.root);
    }
    Ok(match proofs.consistency_proof(old, new)? {
        Some(proof) => verify_extends(old, new, &proof),
        None => false,
    })
}

/// Whether `a` and `b` are consistent: one extends the other (the model's `consistent`).
///
/// # Errors
///
/// The proof source's transport error.
pub fn consistent<P: ConsistencyProofs + ?Sized>(
    a: &Checkpoint,
    b: &Checkpoint,
    proofs: &P,
) -> Result<bool, P::Error> {
    if a.size <= b.size {
        extends(a, b, proofs)
    } else {
        extends(b, a, proofs)
    }
}

fn needs_proof(old: &Checkpoint, new: &Checkpoint) -> bool {
    old.origin == new.origin && old.size > 0 && old.size < new.size
}

/// Extends the mirror hash chain by one checkpoint.
///
/// The chain starts at `chain_0 = [0u8; 32]`. Each entry `i` updates it as
/// `chain_{i+1} = SHA-256(chain_i || encode(entry_i))`, where `encode(cp)` is the C2SP
/// `tlog-checkpoint` text of `(cp.origin, cp.size, cp.root)` with no extensions:
/// `<origin>\n<size>\n<base64(root)>\n`.
fn chain_step(prev: [u8; 32], cp: &Checkpoint) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prev);
    hasher.update(cp.origin.as_bytes());
    hasher.update(b"\n");
    hasher.update(cp.size.to_string().as_bytes());
    hasher.update(b"\n");
    hasher.update(BASE64_STANDARD.encode(cp.root.0).as_bytes());
    hasher.update(b"\n");
    hasher.finalize().into()
}

/// A proof the caller must fetch: `new` extends `old`, asked of the log by tree sizes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingProof {
    /// The smaller checkpoint.
    pub old: Checkpoint,
    /// The larger checkpoint.
    pub new: Checkpoint,
}

/// `(old origin, old size, old root, new origin, new size, new root)`.
type ProofKey = (String, u64, [u8; 32], String, u64, [u8; 32]);

/// Proofs fetched ahead of time, for callers whose I/O is async (a Worker, a browser).
///
/// Callers can pre-plan all needed proofs in one batch with [`ClientState::compare_plan`],
/// [`ClientState::serve_plan`], or [`ClientState::gate_plan`], fetch them concurrently, insert
/// them into a `ProofCache`, and then run the synchronous state transition. Every [`ClientState`]
/// method also leaves the state unchanged when the proof source errs, so fetch-and-retry on
/// `Err(MissingProof { old, new })` works too.
#[derive(Clone, Debug, Default)]
pub struct ProofCache {
    proofs: BTreeMap<ProofKey, Option<Proof>>,
}

impl ProofCache {
    fn key(old: &Checkpoint, new: &Checkpoint) -> ProofKey {
        (
            old.origin.clone(),
            old.size,
            old.root.0,
            new.origin.clone(),
            new.size,
            new.root.0,
        )
    }

    /// Records the log's answer for `old → new`: its proof, or `None` if it has none.
    ///
    /// `None` is a verdict (see [`ConsistencyProofs::consistency_proof`]): record it only on
    /// authenticated evidence that `new` doesn't extend `old` (for example
    /// [`crate::tiles::TileSet::prove_consistency`] returning `Ok(None)`), or the log's own
    /// answer that it has no proof. Never record `None` for a fetch that failed or for data
    /// that didn't authenticate (a tampered tile): leave the entry out instead, so the
    /// transition returns [`MissingProof`] and leaves the state unchanged, and fetch again.
    pub fn insert(&mut self, old: &Checkpoint, new: &Checkpoint, proof: Option<Vec<Hash>>) {
        self.proofs.insert(Self::key(old, new), proof);
    }
}

impl ConsistencyProofs for ProofCache {
    type Error = MissingProof;

    fn consistency_proof(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
    ) -> Result<Option<Proof>, MissingProof> {
        self.proofs
            .get(&Self::key(old, new))
            .cloned()
            .ok_or_else(|| MissingProof {
                old: old.clone(),
                new: new.clone(),
            })
    }
}

/// Why [`ClientState::compare`] could not run (a caller or proof-source error, not an alarm).
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CompareError<E> {
    /// The proof source returned a transport or storage error; client state is unchanged.
    #[error("proof source: {0}")]
    Proof(#[source] E),
    /// `start` is past the pinned head or `entries` does not reach the pinned head.
    #[error(
        "mirror slice starting at {start} (len {entries_len}) does not cover pinned head (pinned_len {pinned_len})"
    )]
    Range {
        /// The `start` position passed by the caller.
        start: u64,
        /// The number of entries passed by the caller.
        entries_len: u64,
        /// The mirror length currently pinned by the client.
        pinned_len: u64,
    },
}

/// Evidence that the log misbehaved. Every alarm is sticky.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Alarm {
    /// A served checkpoint is inconsistent with the client's latest: a rewritten or forked
    /// history (the model's `serve` alarm).
    #[error(
        "rollback on {}: served size {} inconsistent with held size {}",
        held.origin,
        served.size,
        held.size
    )]
    Rollback {
        /// The client's latest accepted checkpoint.
        held: Checkpoint,
        /// The checkpoint served.
        served: Checkpoint,
    },
    /// A mirrored checkpoint is inconsistent with the client's latest: a split view (the model's
    /// `compare` clash).
    #[error(
        "clash on {}: held size {} inconsistent with mirrored size {}",
        held.origin,
        held.size,
        mirrored.size
    )]
    Clash {
        /// The client's latest accepted checkpoint.
        held: Checkpoint,
        /// The inconsistent mirrored checkpoint.
        mirrored: Checkpoint,
    },
    /// Two mirrored checkpoints are inconsistent: a public fork (the model's `compare` fork).
    #[error(
        "mirror fork on {}: size {} inconsistent with size {}",
        a.origin,
        a.size,
        b.size
    )]
    MirrorFork {
        /// The largest mirrored checkpoint before the inconsistent one.
        a: Checkpoint,
        /// The inconsistent mirrored checkpoint.
        b: Checkpoint,
    },
    /// The mirror no longer shows what this client saw at its last comparison.
    #[error("mirror rewritten: pinned length {pinned_len}, saw length {len}")]
    MirrorRewritten {
        /// The mirror's length at the last comparison.
        pinned_len: u64,
        /// The mirror's length now.
        len: u64,
    },
    /// A checkpoint stayed unmirrored past its bound (SPEC §7.3: `P_seal + P_mmd`).
    #[error(
        "checkpoint unmirrored past bound on {} at size {}",
        checkpoint.origin,
        checkpoint.size
    )]
    UnmirroredOverdue {
        /// The checkpoint still unmirrored.
        checkpoint: Checkpoint,
    },
    /// A checkpoint named a different log origin than this client tracks.
    #[error("wrong log origin: saw {} at size {}", checkpoint.origin, checkpoint.size)]
    WrongLog {
        /// The foreign checkpoint.
        checkpoint: Checkpoint,
    },
}

/// What [`ClientState::serve`] did with a served checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServeOutcome {
    /// It extends the latest, which it now is; it is unverified until mirrored.
    Accepted,
    /// It equals the latest.
    Unchanged,
    /// The latest extends it: stale, ignored. (Truncation can't be told from a stale cache; it's
    /// left to receipts and the maximum merge delay.)
    Stale,
    /// Neither extends the other, or the checkpoint names another log.
    Alarm(Alarm),
}

/// What [`ClientState::compare`] concluded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompareVerdict {
    /// The client holds only the empty tree: nothing to compare.
    NothingHeld,
    /// A mirrored checkpoint equals or extends the client's latest.
    Verified,
    /// The mirror hasn't reached the client's latest yet: no verdict.
    Pending,
    /// The mirror, the client's latest against it, or an earlier sticky alarm shows misbehaviour.
    Alarm(Alarm),
}

/// The relying party's decision about acting on a checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    /// The checkpoint is mirrored and the mirror isn't forked: act.
    Act,
    /// Not mirrored yet: wait (and alarm if it stays so past its bound).
    Wait,
    /// An alarm is raised: never act.
    Refuse(Alarm),
}

/// A [`ClientState`]'s persistent form; the application chooses the encoding (or enables the
/// optional `serde` feature).
///
/// The mirror pin is compact (`mirror_len`, `mirror_head`, `mirror_chain`, `mirror_max`), so a
/// snapshot stays constant-size regardless of mirror length.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClientSnapshot {
    origin: String,
    latest: Checkpoint,
    checked: bool,
    unverified_since: Option<UnixMillis>,
    alarms: Vec<Alarm>,
    mirror_len: u64,
    mirror_head: Option<Checkpoint>,
    mirror_chain: [u8; 32],
    mirror_max: Option<Checkpoint>,
}

impl ClientSnapshot {
    /// The log origin this client tracks.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The latest accepted checkpoint.
    #[must_use]
    pub fn latest(&self) -> &Checkpoint {
        &self.latest
    }

    /// Whether the latest checkpoint has been compared with the mirror, with a verdict.
    #[must_use]
    pub fn checked(&self) -> bool {
        self.checked
    }

    /// When the client first entered an unverified state since genesis or its last `Verified`
    /// comparison, if currently unverified.
    #[must_use]
    pub fn unverified_since(&self) -> Option<UnixMillis> {
        self.unverified_since
    }

    /// Every distinct alarm raised, oldest first.
    #[must_use]
    pub fn alarms(&self) -> &[Alarm] {
        &self.alarms
    }

    /// The number of mirror entries pinned at the last comparison.
    #[must_use]
    pub fn mirror_len(&self) -> u64 {
        self.mirror_len
    }

    /// The last mirror entry seen (at position `mirror_len - 1`), if any.
    #[must_use]
    pub fn mirror_head(&self) -> Option<&Checkpoint> {
        self.mirror_head.as_ref()
    }

    /// The SHA-256 hash chain over all `mirror_len` seen entries' checkpoints.
    ///
    /// Defined by `chain_0 = [0u8; 32]` and
    /// `chain_{i+1} = SHA-256(chain_i || "<origin>\n<size>\n<base64(root)>\n")`.
    #[must_use]
    pub fn mirror_chain(&self) -> [u8; 32] {
        self.mirror_chain
    }

    /// The largest mirrored checkpoint seen.
    #[must_use]
    pub fn mirror_max(&self) -> Option<&Checkpoint> {
        self.mirror_max.as_ref()
    }
}

enum PinCheck {
    Ok {
        new_offset: usize,
        total_len: u64,
    },
    Rewritten(Alarm),
    BadRange {
        start: u64,
        entries_len: u64,
        pinned_len: u64,
    },
}

/// One client's view of one log.
#[derive(Clone, Debug)]
pub struct ClientState {
    origin: String,
    latest: Checkpoint,
    checked: bool,
    unverified_since: Option<UnixMillis>,
    alarms: Vec<Alarm>,
    mirror_len: u64,
    mirror_head: Option<Checkpoint>,
    mirror_chain: [u8; 32],
    /// The largest mirrored checkpoint; every mirrored checkpoint is a prefix of it.
    mirror_max: Option<Checkpoint>,
}

impl ClientState {
    /// A client that holds only the empty tree of the log named `origin`.
    #[must_use]
    pub fn new(origin: &str) -> Self {
        Self {
            origin: origin.to_owned(),
            latest: Checkpoint::genesis(origin),
            checked: false,
            unverified_since: None,
            alarms: Vec::new(),
            mirror_len: 0,
            mirror_head: None,
            mirror_chain: [0u8; 32],
            mirror_max: None,
        }
    }

    /// The state to persist between runs (a CLI must, or its head pin is lost).
    #[must_use]
    pub fn snapshot(&self) -> ClientSnapshot {
        ClientSnapshot {
            origin: self.origin.clone(),
            latest: self.latest.clone(),
            checked: self.checked,
            unverified_since: self.unverified_since,
            alarms: self.alarms.clone(),
            mirror_len: self.mirror_len,
            mirror_head: self.mirror_head.clone(),
            mirror_chain: self.mirror_chain,
            mirror_max: self.mirror_max.clone(),
        }
    }

    /// A client restored from a [`ClientSnapshot`] it persisted (trusted local storage).
    #[must_use]
    pub fn restore(snapshot: ClientSnapshot) -> Self {
        Self {
            origin: snapshot.origin,
            latest: snapshot.latest,
            checked: snapshot.checked,
            unverified_since: snapshot.unverified_since,
            alarms: snapshot.alarms,
            mirror_len: snapshot.mirror_len,
            mirror_head: snapshot.mirror_head,
            mirror_chain: snapshot.mirror_chain,
            mirror_max: snapshot.mirror_max,
        }
    }

    /// The log origin this client tracks.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The latest accepted checkpoint.
    #[must_use]
    pub fn latest(&self) -> &Checkpoint {
        &self.latest
    }

    /// Whether the latest has been compared with the mirror since it was accepted, with a verdict
    /// (the model's `checked`).
    #[must_use]
    pub fn checked(&self) -> bool {
        self.checked
    }

    /// When the client first accepted an unverified checkpoint after genesis or its last
    /// `Verified` comparison, if any.
    #[must_use]
    pub fn unverified_since(&self) -> Option<UnixMillis> {
        self.unverified_since
    }

    /// Every distinct alarm raised, oldest first.
    #[must_use]
    pub fn alarms(&self) -> &[Alarm] {
        &self.alarms
    }

    /// Whether any sticky alarm has been recorded.
    #[must_use]
    pub fn is_alarmed(&self) -> bool {
        !self.alarms.is_empty()
    }

    /// The number of mirror entries pinned at the last comparison.
    #[must_use]
    pub fn mirror_len(&self) -> u64 {
        self.mirror_len
    }

    /// The last mirror entry seen (at position `mirror_len - 1`), if any.
    #[must_use]
    pub fn mirror_head(&self) -> Option<&Checkpoint> {
        self.mirror_head.as_ref()
    }

    /// The SHA-256 hash chain over all `mirror_len` seen entries' checkpoints.
    #[must_use]
    pub fn mirror_chain(&self) -> [u8; 32] {
        self.mirror_chain
    }

    /// The largest mirrored checkpoint seen, if any.
    #[must_use]
    pub fn mirror_max(&self) -> Option<&Checkpoint> {
        self.mirror_max.as_ref()
    }

    fn record_alarm(&mut self, alarm: &Alarm) {
        if !self.alarms.contains(alarm) {
            self.alarms.push(alarm.clone());
        }
    }

    /// Plans the consistency proof (if any) that [`ClientState::serve`] will ask for given
    /// `served`, computed from sizes alone.
    #[must_use]
    pub fn serve_plan(&self, served: &CosignedCheckpoint) -> Vec<MissingProof> {
        let cp = served.checkpoint();
        if cp.origin != self.origin || *cp == self.latest {
            return Vec::new();
        }
        if needs_proof(&self.latest, cp) {
            vec![MissingProof {
                old: self.latest.clone(),
                new: cp.clone(),
            }]
        } else if needs_proof(cp, &self.latest) {
            vec![MissingProof {
                old: cp.clone(),
                new: self.latest.clone(),
            }]
        } else {
            Vec::new()
        }
    }

    /// The model's `serve`: accept a checkpoint that extends the latest, ignore one the latest
    /// extends, and raise [`Alarm::Rollback`] otherwise (or [`Alarm::WrongLog`] if `served` names
    /// another log).
    ///
    /// On the first acceptance from genesis or after a `Verified` comparison, records
    /// `unverified_since = now`; later acceptances before verification do not reset it.
    ///
    /// # Errors
    ///
    /// The proof source's transport error; the state is then unchanged.
    pub fn serve<P: ConsistencyProofs + ?Sized>(
        &mut self,
        served: &CosignedCheckpoint,
        now: UnixMillis,
        proofs: &P,
    ) -> Result<ServeOutcome, P::Error> {
        let cp = served.checkpoint();
        if cp.origin != self.origin {
            let alarm = Alarm::WrongLog {
                checkpoint: cp.clone(),
            };
            self.record_alarm(&alarm);
            return Ok(ServeOutcome::Alarm(alarm));
        }
        if *cp == self.latest {
            return Ok(ServeOutcome::Unchanged);
        }
        if self.latest.size <= cp.size {
            if extends(&self.latest, cp, proofs)? {
                self.latest = cp.clone();
                self.checked = false;
                if self.unverified_since.is_none() {
                    self.unverified_since = Some(now);
                }
                return Ok(ServeOutcome::Accepted);
            }
        } else if extends(cp, &self.latest, proofs)? {
            return Ok(ServeOutcome::Stale);
        }
        let alarm = Alarm::Rollback {
            held: self.latest.clone(),
            served: cp.clone(),
        };
        self.record_alarm(&alarm);
        Ok(ServeOutcome::Alarm(alarm))
    }

    /// Verifies `start` and `entries` against the pinned mirror history without mutating `self`.
    fn verify_mirror_pin(&self, start: u64, entries: &[CosignedCheckpoint]) -> PinCheck {
        let entries_len = entries.len() as u64;
        if start == 0 {
            let Ok(pinned_usize) = usize::try_from(self.mirror_len) else {
                return PinCheck::Rewritten(Alarm::MirrorRewritten {
                    pinned_len: self.mirror_len,
                    len: entries_len,
                });
            };
            if entries.len() < pinned_usize {
                return PinCheck::Rewritten(Alarm::MirrorRewritten {
                    pinned_len: self.mirror_len,
                    len: entries_len,
                });
            }
            let mut chain = [0u8; 32];
            for entry in &entries[..pinned_usize] {
                chain = chain_step(chain, entry.checkpoint());
            }
            let head_ok = if pinned_usize == 0 {
                self.mirror_head.is_none()
            } else {
                self.mirror_head.as_ref() == Some(entries[pinned_usize - 1].checkpoint())
            };
            if chain != self.mirror_chain || !head_ok {
                return PinCheck::Rewritten(Alarm::MirrorRewritten {
                    pinned_len: self.mirror_len,
                    len: entries_len,
                });
            }
            return PinCheck::Ok {
                new_offset: pinned_usize,
                total_len: entries_len,
            };
        }
        let Some(end) = start.checked_add(entries_len) else {
            return PinCheck::BadRange {
                start,
                entries_len,
                pinned_len: self.mirror_len,
            };
        };
        if self.mirror_len == 0 || start >= self.mirror_len || end < self.mirror_len {
            return PinCheck::BadRange {
                start,
                entries_len,
                pinned_len: self.mirror_len,
            };
        }
        let Ok(head_offset) = usize::try_from(self.mirror_len - 1 - start) else {
            return PinCheck::BadRange {
                start,
                entries_len,
                pinned_len: self.mirror_len,
            };
        };
        if self.mirror_head.as_ref() != Some(entries[head_offset].checkpoint()) {
            return PinCheck::Rewritten(Alarm::MirrorRewritten {
                pinned_len: self.mirror_len,
                len: end,
            });
        }
        PinCheck::Ok {
            new_offset: head_offset + 1,
            total_len: end,
        }
    }

    /// Plans the consistency proofs that [`ClientState::compare`] will ask for given `start` and
    /// `entries`, computed from sizes alone.
    ///
    /// Filling a [`ProofCache`] with the returned pairs (in one concurrent batch) lets the
    /// matching [`ClientState::compare`] call complete without any [`MissingProof`] error. Pairs
    /// that need no proof (equal sizes or size 0) are omitted, and duplicate pairs are
    /// deduplicated.
    #[must_use]
    pub fn compare_plan(&self, start: u64, entries: &[CosignedCheckpoint]) -> Vec<MissingProof> {
        let PinCheck::Ok { new_offset, .. } = self.verify_mirror_pin(start, entries) else {
            return Vec::new();
        };
        let mut plan: Vec<MissingProof> = Vec::new();
        let mut push_unique = |old: &Checkpoint, new: &Checkpoint| {
            if needs_proof(old, new) {
                let item = MissingProof {
                    old: old.clone(),
                    new: new.clone(),
                };
                if !plan.contains(&item) {
                    plan.push(item);
                }
            }
        };
        let mut max = self.mirror_max.clone();
        for entry in &entries[new_offset..] {
            let m = entry.checkpoint();
            if m.origin != self.origin {
                return plan;
            }
            match &max {
                None => max = Some(m.clone()),
                Some(cur) if m.size <= cur.size => {
                    push_unique(m, cur);
                }
                Some(cur) => {
                    push_unique(cur, m);
                    max = Some(m.clone());
                }
            }
        }
        if self.latest.size > 0
            && let Some(top) = &max
        {
            if self.latest.size < top.size {
                push_unique(&self.latest, top);
            } else if top.size < self.latest.size {
                push_unique(top, &self.latest);
            }
        }
        plan
    }

    /// The model's `compare`, plus the mirror pin: check that the mirror still shows what this
    /// client saw, that the mirrored checkpoints form one chain for this log, and whether the
    /// client's latest is covered (verified), ahead of the mirror (pending) or inconsistent with
    /// it (alarm).
    ///
    /// `entries` are the mirror's entries starting at position `start` in publication order:
    /// - **`start == 0` (full check):** recomputes the SHA-256 hash chain over the first
    ///   `mirror_len` entries and requires it to equal `mirror_chain`. A shortened mirror or a
    ///   changed entry raises [`Alarm::MirrorRewritten`].
    /// - **`0 < start < mirror_len` (head-only check):** requires `entries` to cover position
    ///   `mirror_len - 1` and that entry to equal `mirror_head` (e.g., fetch from
    ///   `client.mirror_len().saturating_sub(1)`). A partial fetch checks only the pinned head;
    ///   a full check (`start == 0`) or an authenticated mirror (such as a Git history) covers
    ///   earlier entries.
    /// - **`start >= mirror_len` (when `start > 0`), or `entries` not reaching `mirror_len - 1`:**
    ///   returns [`CompareError::Range`] (a caller error, not an alarm).
    ///
    /// Only the checkpoint `(origin, size, root)` is pinned; replacing cosignatures on a mirrored
    /// entry without changing its checkpoint is not treated as a rewrite.
    ///
    /// If a sticky alarm already exists and this call finds no new alarm, returns
    /// `CompareVerdict::Alarm` with the first recorded alarm rather than `Verified`, `Pending`, or
    /// `NothingHeld`.
    ///
    /// # Errors
    ///
    /// [`CompareError::Range`] if `start` / `entries` do not cover the pinned head, or
    /// [`CompareError::Proof`] on a proof-source error; in either case the state is unchanged.
    pub fn compare<P: ConsistencyProofs + ?Sized>(
        &mut self,
        start: u64,
        entries: &[CosignedCheckpoint],
        proofs: &P,
    ) -> Result<CompareVerdict, CompareError<P::Error>> {
        let (new_offset, total_len) = match self.verify_mirror_pin(start, entries) {
            PinCheck::Ok {
                new_offset,
                total_len,
            } => (new_offset, total_len),
            PinCheck::Rewritten(alarm) => return Ok(self.record_compare_alarm(alarm)),
            PinCheck::BadRange {
                start,
                entries_len,
                pinned_len,
            } => {
                return Err(CompareError::Range {
                    start,
                    entries_len,
                    pinned_len,
                });
            }
        };

        // Extend the chain with the new entries: each must name this log and be a prefix of, or
        // extend, the largest.
        let mut max = self.mirror_max.clone();
        let mut chain = self.mirror_chain;
        let mut head = self.mirror_head.clone();
        for entry in &entries[new_offset..] {
            let m = entry.checkpoint();
            if m.origin != self.origin {
                return Ok(self.record_compare_alarm(Alarm::WrongLog {
                    checkpoint: m.clone(),
                }));
            }
            match &max {
                None => max = Some(m.clone()),
                Some(cur) if m.size <= cur.size => {
                    if !extends(m, cur, proofs).map_err(CompareError::Proof)? {
                        return Ok(self.record_compare_alarm(Alarm::MirrorFork {
                            a: cur.clone(),
                            b: m.clone(),
                        }));
                    }
                }
                Some(cur) => {
                    if extends(cur, m, proofs).map_err(CompareError::Proof)? {
                        max = Some(m.clone());
                    } else {
                        return Ok(self.record_compare_alarm(Alarm::MirrorFork {
                            a: cur.clone(),
                            b: m.clone(),
                        }));
                    }
                }
            }
            chain = chain_step(chain, m);
            head = Some(m.clone());
        }

        // Every mirrored checkpoint is a prefix of `max`, so the latest is covered by one iff it
        // is a prefix of `max`, and inconsistent with one iff it is inconsistent with `max`.
        let verdict = self.compare_latest_against(max.as_ref(), proofs)?;

        self.mirror_len = total_len;
        self.mirror_head = head;
        self.mirror_chain = chain;
        self.mirror_max = max;

        match verdict {
            CompareVerdict::Alarm(alarm) => Ok(self.record_compare_alarm(alarm)),
            CompareVerdict::Verified => {
                if let Some(first) = self.alarms.first() {
                    return Ok(CompareVerdict::Alarm(first.clone()));
                }
                self.checked = true;
                self.unverified_since = None;
                Ok(CompareVerdict::Verified)
            }
            CompareVerdict::NothingHeld | CompareVerdict::Pending => {
                if let Some(first) = self.alarms.first() {
                    return Ok(CompareVerdict::Alarm(first.clone()));
                }
                Ok(verdict)
            }
        }
    }

    fn record_compare_alarm(&mut self, alarm: Alarm) -> CompareVerdict {
        self.record_alarm(&alarm);
        if self.latest.size > 0 {
            self.checked = true;
        }
        CompareVerdict::Alarm(alarm)
    }

    fn compare_latest_against<P: ConsistencyProofs + ?Sized>(
        &self,
        max: Option<&Checkpoint>,
        proofs: &P,
    ) -> Result<CompareVerdict, CompareError<P::Error>> {
        if self.latest.size == 0 {
            return Ok(CompareVerdict::NothingHeld);
        }
        let Some(top) = max else {
            return Ok(CompareVerdict::Pending);
        };
        if self.latest.size <= top.size {
            if extends(&self.latest, top, proofs).map_err(CompareError::Proof)? {
                Ok(CompareVerdict::Verified)
            } else {
                Ok(CompareVerdict::Alarm(Alarm::Clash {
                    held: self.latest.clone(),
                    mirrored: top.clone(),
                }))
            }
        } else if extends(top, &self.latest, proofs).map_err(CompareError::Proof)? {
            Ok(CompareVerdict::Pending)
        } else {
            Ok(CompareVerdict::Alarm(Alarm::Clash {
                held: self.latest.clone(),
                mirrored: top.clone(),
            }))
        }
    }

    /// Plans the consistency proof (if any) that [`ClientState::gate`] will ask for given `cp`,
    /// computed from sizes alone.
    #[must_use]
    pub fn gate_plan(&self, cp: &CosignedCheckpoint) -> Vec<MissingProof> {
        if !self.alarms.is_empty() {
            return Vec::new();
        }
        let cp = cp.checkpoint();
        if cp.origin != self.origin {
            return Vec::new();
        }
        let Some(top) = &self.mirror_max else {
            return Vec::new();
        };
        if needs_proof(cp, top) {
            vec![MissingProof {
                old: cp.clone(),
                new: top.clone(),
            }]
        } else if needs_proof(top, cp) {
            vec![MissingProof {
                old: top.clone(),
                new: cp.clone(),
            }]
        } else {
            Vec::new()
        }
    }

    /// The relying party's rule (the model's `act`, after `relyServe`): act on `cp` only once the
    /// last comparison found a mirrored checkpoint equal to or extending it, and never after an
    /// alarm. Call [`ClientState::compare`] first, with the current mirror.
    ///
    /// If `cp` names another log or clashes with the mirrored history, the resulting alarm is
    /// recorded (sticky) before returning [`Gate::Refuse`].
    ///
    /// # Errors
    ///
    /// The proof source's transport error; the state is then unchanged.
    pub fn gate<P: ConsistencyProofs + ?Sized>(
        &mut self,
        cp: &CosignedCheckpoint,
        proofs: &P,
    ) -> Result<Gate, P::Error> {
        if let Some(alarm) = self.alarms.first() {
            return Ok(Gate::Refuse(alarm.clone()));
        }
        let cp = cp.checkpoint();
        if cp.origin != self.origin {
            let alarm = Alarm::WrongLog {
                checkpoint: cp.clone(),
            };
            self.record_alarm(&alarm);
            return Ok(Gate::Refuse(alarm));
        }
        match &self.mirror_max {
            None => Ok(Gate::Wait),
            Some(top) if cp.size <= top.size => {
                if extends(cp, top, proofs)? {
                    Ok(Gate::Act)
                } else {
                    let alarm = Alarm::Clash {
                        held: cp.clone(),
                        mirrored: top.clone(),
                    };
                    self.record_alarm(&alarm);
                    Ok(Gate::Refuse(alarm))
                }
            }
            Some(top) => {
                if extends(top, cp, proofs)? {
                    Ok(Gate::Wait)
                } else {
                    let alarm = Alarm::Clash {
                        held: cp.clone(),
                        mirrored: top.clone(),
                    };
                    self.record_alarm(&alarm);
                    Ok(Gate::Refuse(alarm))
                }
            }
        }
    }

    /// Raise [`Alarm::UnmirroredOverdue`] if the latest checkpoint has remained unverified past
    /// `bound_ms` since it first became unverified (SPEC §7.3: `P_seal + P_mmd`). The model
    /// assumes this timing rule rather than modelling it.
    pub fn check_overdue(&mut self, now: UnixMillis, bound_ms: u64) -> Option<Alarm> {
        let since = self.unverified_since?;
        if self.checked || self.latest.size == 0 || now.saturating_sub(since) <= bound_ms {
            return None;
        }
        let alarm = Alarm::UnmirroredOverdue {
            checkpoint: self.latest.clone(),
        };
        self.record_alarm(&alarm);
        Some(alarm)
    }
}
