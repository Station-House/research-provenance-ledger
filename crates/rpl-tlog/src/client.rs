//! The verifier's state machine: a client's checkpoint cache, its comparison with the mirror, and
//! the relying party's gate (SPEC §7.3).
//!
//! It is the log model's client, action for action (`spec/quint/log.qnt`):
//!
//! | Model | Here |
//! |---|---|
//! | `serve(c, cp)` | [`ClientState::serve`] |
//! | `compare(c)` | [`ClientState::compare`] |
//! | `dispatch` (the relying party's mirror rule) | [`ClientState::gate`] |
//! | `proof(a, b)` | [`extends`], a checked RFC 6962 consistency proof |
//!
//! Beyond the model, [`ClientState::compare`] also pins the mirror's head: the entries it has
//! seen must still be there, unchanged, at the next comparison. The model takes the mirror's
//! append-only property as an assumption (A-mirror); the pin detects a mirror that rewrites what
//! this client saw.
//!
//! The state is pure. Consistency proofs come from a [`ConsistencyProofs`] source, which an
//! application backs with the log's tiles ([`crate::tiles`]) or with proofs it has prefetched; a
//! transport error is returned and changes nothing, never an alarm.

use crate::{
    UnixMillis,
    checkpoint::{Checkpoint, verify_extends},
    witness::CosignedCheckpoint,
};
use std::collections::BTreeMap;

use tlog_core::{EMPTY_HASH, Hash, Proof};

/// A source of consistency proofs, usually the log itself.
pub trait ConsistencyProofs {
    /// A transport or storage error: no verdict, retry later.
    type Error;

    /// A proof that `new` extends `old` (`old.size < new.size`), or `Ok(None)` if the source has
    /// none. A log that can't produce a valid proof is treated as having none: from the client's
    /// side the two can't be told apart, and either is the log's fault.
    ///
    /// # Errors
    ///
    /// A transport or storage error.
    fn consistency_proof(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
    ) -> Result<Option<Proof>, Self::Error>;
}

/// Whether `new` extends `old` (the model's `proof(old, new)`), asking `proofs` for the proof
/// only when one is needed.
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
    if old.size == new.size {
        return Ok(old.root == new.root);
    }
    if old.size == 0 {
        return Ok(old.root == EMPTY_HASH);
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

/// A proof the caller must fetch: `new` extends `old`, asked of the log by tree sizes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingProof {
    /// The smaller checkpoint.
    pub old: Checkpoint,
    /// The larger checkpoint.
    pub new: Checkpoint,
}

/// `(old size, old root, new size, new root)`.
type ProofKey = (u64, [u8; 32], u64, [u8; 32]);

/// Proofs fetched ahead of time, for callers whose I/O is async (a Worker, a browser).
///
/// Every [`ClientState`] method leaves the state unchanged when the proof source errs, so the
/// pattern is: call; on `Err(MissingProof { old, new })`, fetch that proof (or learn the log has
/// none), [`ProofCache::insert`] it, and call again.
#[derive(Clone, Debug, Default)]
pub struct ProofCache {
    proofs: BTreeMap<ProofKey, Option<Proof>>,
}

impl ProofCache {
    fn key(old: &Checkpoint, new: &Checkpoint) -> ProofKey {
        (old.size, old.root.0, new.size, new.root.0)
    }

    /// Records the log's answer for `old → new`: its proof, or `None` if it has none.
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

/// Evidence that the log misbehaved. Every alarm is sticky.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alarm {
    /// A served checkpoint is inconsistent with the client's latest: a rewritten or forked
    /// history (the model's `serve` alarm).
    Rollback {
        /// The client's latest accepted checkpoint.
        held: Checkpoint,
        /// The checkpoint served.
        served: Checkpoint,
    },
    /// A mirrored checkpoint is inconsistent with the client's latest: a split view (the model's
    /// `compare` clash).
    Clash {
        /// The client's latest accepted checkpoint.
        held: Checkpoint,
        /// The inconsistent mirrored checkpoint.
        mirrored: Checkpoint,
    },
    /// Two mirrored checkpoints are inconsistent: a public fork (the model's `compare` fork).
    MirrorFork {
        /// The largest mirrored checkpoint before the inconsistent one.
        a: Checkpoint,
        /// The inconsistent mirrored checkpoint.
        b: Checkpoint,
    },
    /// The mirror no longer shows what this client saw at its last comparison.
    MirrorRewritten {
        /// The mirror's length at the last comparison.
        pinned_len: usize,
        /// The mirror's length now.
        len: usize,
    },
    /// A checkpoint stayed unmirrored past its bound (SPEC §7.3: `P_seal + P_mmd`).
    UnmirroredOverdue {
        /// The checkpoint still unmirrored.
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
    /// Neither extends the other.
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
    /// The mirror, or the client's latest against it, shows misbehaviour.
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

/// A [`ClientState`]'s persistent form; the application chooses the encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientSnapshot {
    /// The latest accepted checkpoint.
    pub latest: Checkpoint,
    /// Whether it has been compared with the mirror, with a verdict.
    pub checked: bool,
    /// Every alarm raised, oldest first.
    pub alarms: Vec<Alarm>,
    /// The mirror's entries at the last comparison (the head pin).
    pub mirror_seen: Vec<Checkpoint>,
    /// The largest mirrored checkpoint.
    pub mirror_max: Option<Checkpoint>,
}

/// One client's view of one log.
#[derive(Clone, Debug)]
pub struct ClientState {
    latest: Checkpoint,
    checked: bool,
    alarms: Vec<Alarm>,
    /// The mirror's length and its entries' checkpoints at the last comparison.
    mirror_seen: Vec<Checkpoint>,
    /// The largest mirrored checkpoint; every mirrored checkpoint is a prefix of it.
    mirror_max: Option<Checkpoint>,
}

impl ClientState {
    /// A client that holds only the empty tree of the log named `origin`.
    #[must_use]
    pub fn new(origin: &str) -> Self {
        Self {
            latest: Checkpoint::genesis(origin),
            checked: false,
            alarms: Vec::new(),
            mirror_seen: Vec::new(),
            mirror_max: None,
        }
    }

    /// The state to persist between runs (a CLI must, or its head pin is lost).
    #[must_use]
    pub fn snapshot(&self) -> ClientSnapshot {
        ClientSnapshot {
            latest: self.latest.clone(),
            checked: self.checked,
            alarms: self.alarms.clone(),
            mirror_seen: self.mirror_seen.clone(),
            mirror_max: self.mirror_max.clone(),
        }
    }

    /// A client restored from a [`ClientSnapshot`] it persisted (trusted local storage).
    #[must_use]
    pub fn restore(snapshot: ClientSnapshot) -> Self {
        Self {
            latest: snapshot.latest,
            checked: snapshot.checked,
            alarms: snapshot.alarms,
            mirror_seen: snapshot.mirror_seen,
            mirror_max: snapshot.mirror_max,
        }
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

    /// Every alarm raised, oldest first.
    #[must_use]
    pub fn alarms(&self) -> &[Alarm] {
        &self.alarms
    }

    /// The model's `serve`: accept a checkpoint that extends the latest, ignore one the latest
    /// extends, and raise [`Alarm::Rollback`] otherwise.
    ///
    /// # Errors
    ///
    /// The proof source's transport error; the state is then unchanged.
    pub fn serve<P: ConsistencyProofs + ?Sized>(
        &mut self,
        served: &CosignedCheckpoint,
        proofs: &P,
    ) -> Result<ServeOutcome, P::Error> {
        let cp = served.checkpoint();
        if *cp == self.latest {
            return Ok(ServeOutcome::Unchanged);
        }
        if extends(&self.latest, cp, proofs)? {
            self.latest = cp.clone();
            self.checked = false;
            return Ok(ServeOutcome::Accepted);
        }
        if extends(cp, &self.latest, proofs)? {
            return Ok(ServeOutcome::Stale);
        }
        let alarm = Alarm::Rollback {
            held: self.latest.clone(),
            served: cp.clone(),
        };
        self.alarms.push(alarm.clone());
        Ok(ServeOutcome::Alarm(alarm))
    }

    /// The model's `compare`, plus the head pin: check that the mirror still shows what this
    /// client saw, that the mirrored checkpoints form one chain, and whether the client's latest
    /// is covered (verified), ahead of the mirror (pending) or inconsistent with it (alarm).
    ///
    /// `mirror` is the whole mirror, in publication order; only entries past the last comparison
    /// need proofs.
    ///
    /// # Errors
    ///
    /// The proof source's transport error; the state is then unchanged.
    pub fn compare<P: ConsistencyProofs + ?Sized>(
        &mut self,
        mirror: &[CosignedCheckpoint],
        proofs: &P,
    ) -> Result<CompareVerdict, P::Error> {
        let pinned_len = self.mirror_seen.len();
        if mirror.len() < pinned_len
            || mirror
                .iter()
                .zip(&self.mirror_seen)
                .any(|(m, seen)| m.checkpoint() != seen)
        {
            let alarm = Alarm::MirrorRewritten {
                pinned_len,
                len: mirror.len(),
            };
            self.alarms.push(alarm.clone());
            return Ok(CompareVerdict::Alarm(alarm));
        }
        // Extend the chain with the new entries: each must be a prefix of, or extend, the largest.
        let mut max = self.mirror_max.clone();
        let mut fork = None;
        for m in &mirror[pinned_len..] {
            let m = m.checkpoint();
            match &max {
                None => max = Some(m.clone()),
                Some(cur) if m.size <= cur.size => {
                    if !extends(m, cur, proofs)? {
                        fork = Some(Alarm::MirrorFork {
                            a: cur.clone(),
                            b: m.clone(),
                        });
                        break;
                    }
                }
                Some(cur) => {
                    if extends(cur, m, proofs)? {
                        max = Some(m.clone());
                    } else {
                        fork = Some(Alarm::MirrorFork {
                            a: cur.clone(),
                            b: m.clone(),
                        });
                        break;
                    }
                }
            }
        }
        if let Some(alarm) = fork {
            self.alarms.push(alarm.clone());
            self.checked = true;
            return Ok(CompareVerdict::Alarm(alarm));
        }
        // Every mirrored checkpoint is a prefix of `max`, so the latest is covered by one iff it
        // is a prefix of `max`, and inconsistent with one iff it is inconsistent with `max`.
        let verdict = if self.latest.size == 0 {
            CompareVerdict::NothingHeld
        } else {
            match &max {
                None => CompareVerdict::Pending,
                Some(top) if extends(&self.latest, top, proofs)? => CompareVerdict::Verified,
                Some(top) if extends(top, &self.latest, proofs)? => CompareVerdict::Pending,
                Some(top) => CompareVerdict::Alarm(Alarm::Clash {
                    held: self.latest.clone(),
                    mirrored: top.clone(),
                }),
            }
        };
        self.mirror_seen = mirror.iter().map(|m| m.checkpoint().clone()).collect();
        self.mirror_max = max;
        match &verdict {
            CompareVerdict::Verified => self.checked = true,
            CompareVerdict::Alarm(alarm) => {
                self.alarms.push(alarm.clone());
                self.checked = true;
            }
            CompareVerdict::NothingHeld | CompareVerdict::Pending => {}
        }
        Ok(verdict)
    }

    /// The relying party's rule (the model's `dispatch`): act on `cp` only once the last
    /// comparison found a mirrored checkpoint equal to or extending it, and never after an alarm.
    /// Call [`ClientState::compare`] first, with the current mirror.
    ///
    /// # Errors
    ///
    /// The proof source's transport error.
    pub fn gate<P: ConsistencyProofs + ?Sized>(
        &self,
        cp: &CosignedCheckpoint,
        proofs: &P,
    ) -> Result<Gate, P::Error> {
        if let Some(alarm) = self.alarms.first() {
            return Ok(Gate::Refuse(alarm.clone()));
        }
        let cp = cp.checkpoint();
        Ok(match &self.mirror_max {
            None => Gate::Wait,
            Some(top) if extends(cp, top, proofs)? => Gate::Act,
            Some(top) if extends(top, cp, proofs)? => Gate::Wait,
            Some(top) => Gate::Refuse(Alarm::Clash {
                held: cp.clone(),
                mirrored: top.clone(),
            }),
        })
    }

    /// Raise [`Alarm::UnmirroredOverdue`] if the latest, first held at `held_since`, is still not
    /// verified at `now`, past `bound_ms` (SPEC §7.3: `P_seal + P_mmd`). The model assumes this
    /// timing rule rather than modelling it.
    pub fn check_overdue(
        &mut self,
        held_since: UnixMillis,
        now: UnixMillis,
        bound_ms: u64,
    ) -> Option<Alarm> {
        if self.checked || self.latest.size == 0 || now.saturating_sub(held_since) <= bound_ms {
            return None;
        }
        let alarm = Alarm::UnmirroredOverdue {
            checkpoint: self.latest.clone(),
        };
        self.alarms.push(alarm.clone());
        Some(alarm)
    }
}
