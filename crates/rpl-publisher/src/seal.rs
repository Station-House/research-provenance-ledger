//! One publisher run ([`seal_once`]) and the mirror's re-verification ([`check_mirror`]).

use rpl_tlog::{
    Checkpoint, CosignedCheckpoint, Hash, LeafIndex, Receipt, SealAttestedCheckpoint, SealError,
    SealRecord, SealRequest, SealScanState, SealScanner, WitnessPolicy, checkpoint_time,
    latest_time, record_hash,
    scan_state::scan_state_verifier,
    seal::{is_reserved_entry, token_hash},
    tiles::{TileSet, consistency_tiles, inclusion_tiles},
};

use crate::{
    config::{LogConfig, Options, PublisherConfig},
    error::PublishError,
    io::{Clock, Entropy, Http},
    log::{LogClient, tile_error},
    mirror::{HeadUpdate, Mirror, MirrorRefusal},
    scan_state::{NoScanState, ScanStateEvent, ScanStateStore},
    tokens::{TokenSet, fetch_tokens},
};

/// A counted seal, as the scan found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealSummary {
    /// The sealed checkpoint `S`.
    pub checkpoint: Checkpoint,
    /// The seal record's leaf index.
    pub leaf_index: LeafIndex,
    /// The counted authorities (the first valid token per authority), by name.
    pub authorities: Vec<String>,
    /// `T_ckpt`, the lower median of the counted tokens' `genTime`s, in Unix ms.
    pub t_ckpt_ms: Option<u64>,
    /// `T_late`, the latest counted `genTime`, in Unix ms.
    pub t_late_ms: Option<u64>,
}

impl SealSummary {
    fn of(seal: &SealAttestedCheckpoint) -> Self {
        Self {
            checkpoint: seal.checkpoint().clone(),
            leaf_index: seal.leaf_index(),
            authorities: seal
                .times_by_authority()
                .keys()
                .map(|s| (*s).to_owned())
                .collect(),
            t_ckpt_ms: checkpoint_time(seal),
            t_late_ms: latest_time(seal),
        }
    }
}

/// How a run got past the sequencer's seal floor after its first seal request was refused at
/// it ([`seal_once`]'s recovery).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorRecovery {
    /// The floor the sequencer named (`rpl-seal-floor`).
    pub floor: u64,
    /// The checkpoint whose seal was refused (`size ≤ floor`).
    pub refused: Checkpoint,
    /// Whether this run posted a nudge (the log was still at or below the floor).
    pub nudged: bool,
    /// The nudge's leaf index, if the sequencer appended it for this run (`None`: no nudge, or
    /// the sequencer answered `409` because the log had meanwhile grown past the floor).
    pub nudge_index: Option<LeafIndex>,
}

/// What a run did.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealOutcome {
    /// Nothing to do: every entry but seal records is under the latest counted seal, and the
    /// mirror's head covers that seal's record. Nothing was sent, and nothing written but, if
    /// `head_repaired`, the mirror's readers' copy of its head.
    Idle {
        /// The log's checkpoint.
        log: Checkpoint,
        /// The mirror's head.
        mirrored: Option<Checkpoint>,
        /// The latest counted seal.
        last_seal: Option<SealSummary>,
        /// Whether the mirror's readers' copy of its head was missing or stale (a publish
        /// interrupted between the entry and the copy) and was rewritten from the head
        /// ([`Mirror::repair_head`]). Every run repairs it first; only an idle run reports it,
        /// since any other run rewrites the copy anyway when it mirrors.
        head_repaired: bool,
    },
    /// No new entries to seal, but the mirror's head didn't cover the latest counted seal
    /// record (an earlier run stopped after appending it): the log's checkpoint, which covers
    /// it, was verified and mirrored.
    CaughtUp {
        /// The newly mirrored checkpoint.
        mirrored: Checkpoint,
        /// The seal it covers.
        seal: SealSummary,
    },
    /// A new seal was taken, its record counted, and a checkpoint covering it was mirrored.
    Sealed {
        /// The new seal.
        seal: SealSummary,
        /// The newly mirrored checkpoint `M`.
        mirrored: Checkpoint,
        /// The tokens sent, the authorities that failed, and any dropped for size.
        tokens: TokenSet,
        /// A checkpoint mirrored first to catch up with an earlier counted seal, if any.
        caught_up: Option<Checkpoint>,
        /// Set if the first seal request was refused at the sequencer's floor and the run
        /// recovered (re-reading the log, or nudging it, and sealing the larger tree).
        recovered: Option<FloorRecovery>,
    },
}

/// The mirror's head, opened under the policy.
async fn mirror_head<M: Mirror>(
    log: &LogConfig,
    mirror: &M,
) -> Result<Option<CosignedCheckpoint>, PublishError> {
    match mirror
        .head()
        .await
        .map_err(|e| PublishError::Mirror(e.to_string()))?
    {
        None => Ok(None),
        Some(note) => log
            .policy()
            .open(&note)
            .map(Some)
            .map_err(PublishError::BadMirrorHead),
    }
}

/// Fails on any alarm the scan raised.
fn no_alarms(scan: &SealScanner<'_>) -> Result<(), PublishError> {
    if scan.alarms().is_empty() {
        Ok(())
    } else {
        Err(PublishError::ScanAlarms(scan.alarms().to_vec()))
    }
}

/// A mirror error, as a [`PublishError`].
fn mirror_err(e: impl core::fmt::Display) -> PublishError {
    PublishError::Mirror(e.to_string())
}

/// A mirror's write error, classified: [`MirrorRefusal::ForeignHeadCopy`] is a safety alarm
/// ([`PublishError::BadHeadCopy`]); anything else a mirror fault.
fn mirror_write_err<M: Mirror>(e: &M::Error) -> PublishError {
    match M::refusal(e) {
        Some(r @ MirrorRefusal::ForeignHeadCopy { .. }) => PublishError::BadHeadCopy(r.to_string()),
        _ => mirror_err(e),
    }
}

/// Mirrors `new` over `head` with `proof` (from `head` to `new`).
async fn publish<M: Mirror>(
    mirror: &M,
    head: Option<&CosignedCheckpoint>,
    new: &CosignedCheckpoint,
    proof: &[Hash],
) -> Result<(), PublishError> {
    mirror
        .publish(&HeadUpdate {
            previous: head.map(CosignedCheckpoint::checkpoint),
            checkpoint: new.checkpoint(),
            note: new.note(),
            consistency: proof,
        })
        .await
        .map_err(|e| mirror_write_err::<M>(&e))
}

/// One publisher run (SPEC §7.1 Seals, §7.2, D57, D59). Each run:
///
/// 1. reads the mirror's head `H`, opens it under the genesis policy, and has the mirror bring
///    its readers' copy of the head in line with it ([`Mirror::repair_head`]: after a publish
///    interrupted between the entry and the copy, even on an idle log). A copy that no publish
///    left (byte-identical to no entry, or present in a mirror with no entries) is a safety
///    alarm ([`PublishError::BadHeadCopy`]) and is never overwritten;
/// 2. `GET /checkpoint` and opens it: `S`; checks that `S` extends `H` (`size(S) ≥ size(H)`, a
///    consistency proof from `S`'s tiles). A rollback, or a fork proven from tiles that
///    authenticate against `S`'s signed root, stops with a safety error
///    ([`PublishError::Rollback`], [`PublishError::Inconsistent`]); a tile that doesn't
///    authenticate (a read fault, no evidence about the log) stops with a transient error
///    ([`PublishError::TileRead`]) and nothing is mirrored. The same holds for every tile read
///    below (steps 3 and 7, the floor recovery);
/// 3. scans every entry of `S` from leaf 0 ([`SealScanner`]; any alarm stops the run) and finds
///    the latest counted seal `C` (size `s`, record index `i`); with a saved scan state
///    ([`seal_once_with_state`]) the scan resumes from it instead, reading only the entries
///    after its head, exactly as strictly. Either way, all from `S`'s tiles, the scan stops at
///    `H` on the way: there its state is that of a complete, clean scan of `H`, which
///    [`seal_once_with_state`] saves;
/// 4. if the mirror doesn't cover `C`'s record (`size(H) ≤ i`), mirrors `S` (which covers it;
///    every check of step 7 has already passed for `S`): a run that stopped after appending a
///    record is completed here;
/// 5. **skips** sealing unless some entry at an index `≥ s` is not a seal record (the first
///    run seals the genesis): sealing a tree whose only new entries are seal records would make
///    a seal record per run forever, and those entries need no seal (a record is final once a
///    mirrored checkpoint covers it). A seal nudge is an ordinary entry here;
/// 6. fetches the tokens ([`fetch_tokens`]; fewer than `P_k_tsa` sends nothing) and posts
///    `S` and the tokens to `POST /seal` with `SEAL_TOKEN`; a refusal (`409`, `422`, …) stops
///    the run, except a floor refusal (below); checks the receipt (it opens under the genesis,
///    and its index `i'` is at least `size(S)`);
/// 7. polls `GET /checkpoint` (bounded) until it covers `i'`: `M`; checks that `M` extends `H`
///    and `S`; scans `M`, resuming the scan of `S` with the proof from `S` to `M` (the same
///    verdicts as a scan of `M` from leaf 0; no alarm allowed), and requires the entry
///    at `i'` to hash to the receipt's entry hash, to be a seal record of exactly `S` with the
///    tokens sent, and to be **counted**;
/// 8. only then mirrors `M` over `H`.
///
/// **Floor recovery** (at most once per run, never a loop). If `POST /seal` answers `409` with
/// `rpl-seal-floor: f` and `size(S) ≤ f` (an earlier seal moved the sequencer's floor and its
/// record was lost), the run:
///
/// 1. re-reads `GET /checkpoint` and checks that it extends `S` (else a safety stop on a
///    rollback or an authenticated fork, a transient stop on a tile read fault; either way
///    with no nudge sent); if its size is above `f`, that checkpoint is `S'`;
/// 2. otherwise (the log is idle at the floor) posts `POST /seal/nudge` **once** (the sequencer
///    appends `rpl-seal-nudge/v1\n<f>\n` only while its size is at most `f`), then polls
///    `GET /checkpoint` (bounded) for a size above `f`: `S'` (none: [`PublishError::FloorNotPassed`],
///    transient);
/// 3. checks that `S'` extends `S`, then repeats steps 2 to 8 with `S'` in place of `S`
///    (`S'` must extend `H` and pass the scan; fresh tokens over `S'`; the same verification of
///    `M`), within this run, so the entries `S` covered are sealed before their merge deadlines
///    rather than a `P_seal` later. A second refusal stops the run ([`PublishError::SealRefused`]).
///
/// `seal_once` keeps no state between runs ([`NoScanState`]): the scan of `S` reads every entry
/// bundle of the log (about `size / 256` requests and the log's bytes) once per run, and the
/// scan of `M` only the entries after `S`. [`seal_once_with_state`] keeps the scan's progress in
/// a [`ScanStateStore`], so a run reads only the entries appended since the last.
///
/// # Errors
///
/// [`PublishError`]; whatever the error, nothing was mirrored after it (a catch-up at step 4
/// may have been mirrored before it, fully verified).
pub async fn seal_once<H: Http, M: Mirror, C: Clock, E: Entropy>(
    config: &PublisherConfig,
    http: &H,
    mirror: &M,
    clock: &C,
    entropy: &E,
) -> Result<SealOutcome, PublishError> {
    seal_once_with_state(config, http, mirror, &NoScanState, clock, entropy).await
}

/// [`seal_once`], keeping the seal scan's progress in `store` between runs (see
/// [`crate::scan_state`] for what is saved, when, and what a bad state costs).
///
/// A state is saved **only for a checkpoint the mirror holds**, from a complete scan of it
/// with no alarm, and never for anything past the part of the run that went wrong:
///
/// - at the mirror's head `H`, once step 3's scan has reached it with no alarm (and the latest
///   counted seal is known), before any token is fetched: a later error or alarm in the run
///   leaves the state at `H`;
/// - at `S`, once step 4 has mirrored it (a catch-up);
/// - at `M`, once step 8 has mirrored it; a mirror failure there leaves the state at `H`.
///
/// With an empty mirror nothing is saved until the first checkpoint is mirrored. An unchanged
/// state isn't written again, and a failed save is reported through
/// [`ScanStateStore::event`], not returned.
///
/// Step 3 resumes from the saved state if it decodes, is this log's, this verifier's and this
/// policy's ([`rpl_tlog::WitnessPolicy::policy_digest`]), and its head is at most `H`'s size:
/// it proves that `S` extends the saved head from `S`'s tiles (else
/// [`PublishError::ScanStateFork`], a safety stop; a tile that doesn't authenticate is
/// [`PublishError::TileRead`]), reads only the entries after it, and re-verifies the latest
/// counted seal from its entry if it counted before (if that fails, the state is discarded and
/// the scan starts from leaf 0). Otherwise step 3 scans from leaf 0. Since the saved head is at
/// most `H`, which `S` must extend anyway (step 2), a stale `GET /checkpoint` behaves as
/// without state.
///
/// # Errors
///
/// As [`seal_once`], and [`PublishError::ScanStateFork`].
pub async fn seal_once_with_state<H: Http, M: Mirror, S: ScanStateStore, C: Clock, E: Entropy>(
    config: &PublisherConfig,
    http: &H,
    mirror: &M,
    store: &S,
    clock: &C,
    entropy: &E,
) -> Result<SealOutcome, PublishError> {
    // 1: the mirror's head, and its readers' copy brought in line with it (a copy no publish
    // left is a safety alarm, never overwritten).
    let head = mirror_head(config.log(), mirror).await?;
    let head_repaired = if let Some(h) = &head {
        mirror
            .repair_head(h.note())
            .await
            .map_err(|e| mirror_write_err::<M>(&e))?
    } else if mirror.published_head().await.map_err(mirror_err)?.is_some() {
        return Err(PublishError::BadHeadCopy(
            "a published head, but no mirrored entry".into(),
        ));
    } else {
        false
    };
    let loaded = load_state(
        config.log().policy(),
        store,
        head.as_ref().map(CosignedCheckpoint::checkpoint),
    )
    .await?;
    let (base, saved) = match loaded {
        Some((state, bytes)) => (
            Some(Base {
                state,
                latest: Latest::Unknown,
                from_store: true,
            }),
            Some(bytes),
        ),
        None => (None, None),
    };
    let mut run = Run {
        config,
        http,
        mirror,
        store,
        clock,
        entropy,
        log: LogClient::new(config.log(), config.options(), http, clock),
        tiles: TileSet::default(),
        head,
        caught_up: None,
        head_repaired,
        base,
        saved,
    };
    run.run().await
}

/// The saved state from `store`, with its bytes, if it decodes, is this log's, this verifier's
/// and this policy's, and its head is at most the mirror's head `mirrored` (a state is saved
/// only for a checkpoint the mirror holds); otherwise `None`, reported through
/// [`ScanStateStore::event`].
///
/// # Errors
///
/// [`PublishError::ScanStateUnreadable`] (transient) if the store can't be read: a read error
/// is no reason to scan from leaf 0 (on a large log, one invocation may not finish that scan), so
/// the run stops and the next one reads the store again.
async fn load_state<S: ScanStateStore>(
    policy: &WitnessPolicy,
    store: &S,
    mirrored: Option<&Checkpoint>,
) -> Result<Option<(SealScanState, Vec<u8>)>, PublishError> {
    let discard = |reason: String| {
        store.event(&ScanStateEvent::Discarded { reason });
        Ok(None)
    };
    let bytes = match store.load().await {
        Ok(Some(b)) => b,
        Ok(None) => return discard("nothing saved".into()),
        Err(e) => return Err(PublishError::ScanStateUnreadable(e.to_string())),
    };
    let state = match SealScanState::from_bytes(&bytes) {
        Ok(s) => s,
        Err(e) => return discard(e.to_string()),
    };
    if state.binding() != policy.binding() {
        return discard("it is another log's".into());
    }
    if state.verifier() != scan_state_verifier() {
        return discard(format!("it was reached by {}", state.verifier()));
    }
    if state.policy() != policy.policy_digest() {
        return discard("it was reached under another policy".into());
    }
    match mirrored {
        None => return discard("the mirror holds no checkpoint".into()),
        Some(h) if state.head().size > h.size => {
            return discard(format!(
                "its head (size {}) is above the mirror's head (size {})",
                state.head().size,
                h.size
            ));
        }
        Some(_) => {}
    }
    Ok(Some((state, bytes)))
}

/// The latest counted seal at a [`Base`]'s head.
#[derive(Clone)]
enum Latest {
    /// Not known yet: the state was loaded, and the seal is re-verified from its entry
    /// ([`Run::latest_seal`]).
    Unknown,
    /// Known from this run's own scan (`None`: no seal yet).
    Known(Option<SealSummary>),
}

/// A complete scan with no alarm of a checkpoint the mirror holds (the mirror's head, or at
/// most it for a loaded state), which the scan of `S` resumes from.
#[derive(Clone)]
struct Base {
    state: SealScanState,
    latest: Latest,
    /// Loaded from the store (not yet trusted), rather than reached in this run.
    from_store: bool,
}

/// One run's state: the I/O, the tiles fetched so far, the mirror's head as it moves, the scan
/// to resume from, and what the store holds.
struct Run<'a, H, M, S, C, E> {
    config: &'a PublisherConfig,
    http: &'a H,
    mirror: &'a M,
    store: &'a S,
    clock: &'a C,
    entropy: &'a E,
    log: LogClient<'a, H, C>,
    tiles: TileSet,
    head: Option<CosignedCheckpoint>,
    caught_up: Option<Checkpoint>,
    head_repaired: bool,
    /// The scan the scan of `S` resumes from: loaded, or this run's of the mirror's head.
    base: Option<Base>,
    /// The bytes the store holds, as loaded or last saved (an unchanged state isn't saved again).
    saved: Option<Vec<u8>>,
}

/// How one sealing attempt ended.
enum Attempt {
    /// With an outcome.
    Done(Box<SealOutcome>),
    /// `POST /seal` refused `size(S) ≤ floor` (the error, to report if no recovery follows).
    Floor {
        floor: u64,
        refused: Checkpoint,
        error: PublishError,
    },
}

impl<'a, H: Http, M: Mirror, S: ScanStateStore, C: Clock, E: Entropy> Run<'a, H, M, S, C, E> {
    /// Steps 2 to 8 of [`seal_once`], with the floor recovery.
    async fn run(&mut self) -> Result<SealOutcome, PublishError> {
        let s = self.log.checkpoint().await?;
        match self.attempt(s, None).await? {
            Attempt::Done(outcome) => Ok(*outcome),
            Attempt::Floor { floor, refused, .. } => {
                let (next, recovery) = self.recover(&refused, floor).await?;
                match self.attempt(next, Some(recovery)).await? {
                    Attempt::Done(outcome) => Ok(*outcome),
                    Attempt::Floor { error, .. } => Err(error),
                }
            }
        }
    }

    /// `state`, of the checkpoint the mirror's head now is (a complete scan with no alarm whose
    /// latest counted seal is `latest`), becomes the base to resume from, and is saved.
    async fn mirrored_scan(&mut self, state: SealScanState, latest: Option<SealSummary>) {
        self.persist(&state).await;
        self.base = Some(Base {
            state,
            latest: Latest::Known(latest),
            from_store: false,
        });
    }

    /// Saves `state` unless the store already holds it. A failure is reported, not returned.
    async fn persist(&mut self, state: &SealScanState) {
        let bytes = state.to_bytes();
        if self.saved.as_ref() == Some(&bytes) {
            return;
        }
        match self.store.save(&bytes).await {
            Ok(()) => {
                self.store.event(&ScanStateEvent::Saved {
                    size: state.head().size,
                });
                self.saved = Some(bytes);
            }
            Err(e) => self.store.event(&ScanStateEvent::SaveFailed {
                error: e.to_string(),
            }),
        }
    }

    /// Step 3: the scan of `s` (with no alarm) and the latest counted seal, resumed from
    /// [`Run::base`] if there is one. `proof_h_s` is the proof from the mirror's head to `s`
    /// (step 2). A loaded state that fails ([`Run::latest_seal`]) is discarded and the scan
    /// restarts from leaf 0; a log that doesn't extend it is a safety stop.
    async fn scan_s(
        &mut self,
        s: &CosignedCheckpoint,
        proof_h_s: &[Hash],
    ) -> Result<(SealScanner<'a>, Option<SealSummary>), PublishError> {
        let s_cp = s.checkpoint();
        if let Some(base) = self.base.clone() {
            let saved = base.state.head();
            let fork = || PublishError::ScanStateFork {
                saved: Box::new(saved.clone()),
                served: Box::new(s_cp.clone()),
            };
            let proof = if self.head.as_ref().map(CosignedCheckpoint::checkpoint) == Some(saved) {
                proof_h_s.to_vec()
            } else {
                // From `S`'s tiles, each authenticated against its signed root: a tile that
                // doesn't authenticate is `TileRead`, never a fork.
                match self.log.prove_extends(saved, s_cp, &mut self.tiles).await {
                    Ok(p) => p,
                    Err(PublishError::Rollback { .. } | PublishError::Inconsistent { .. }) => {
                        return Err(fork());
                    }
                    Err(e) => return Err(e),
                }
            };
            let scan = SealScanner::resume(self.log.policy(), &base.state, s, &proof).map_err(
                |e| match e {
                    SealError::ResumeInconsistent { .. } => fork(),
                    e => PublishError::Scan(e),
                },
            )?;
            let resumed = base.from_store.then_some(saved.size);
            match self
                .scan_through(scan, s_cp, proof_h_s, base.latest, resumed)
                .await?
            {
                Ok(done) => return Ok(done),
                Err(reason) => {
                    self.store.event(&ScanStateEvent::Discarded { reason });
                    self.base = None;
                }
            }
        }
        let scan = SealScanner::new(self.log.policy(), s).map_err(PublishError::Scan)?;
        self.scan_through(scan, s_cp, proof_h_s, Latest::Known(None), None)
            .await?
            .map_err(PublishError::ScanFailed)
    }

    /// Reads `scan` on to `S` (its trusted checkpoint) with no alarm, stopping on the way at the
    /// mirror's head `H` (which `S` extends by `proof_h_s`): there, once the latest counted seal
    /// is known (`latest` at the scan's start, re-verified from its entry if unknown), the state
    /// at `H` is saved, since `H` is mirrored and its scan complete and clean. `resumed` is the
    /// loaded state's head, reported once the state is trusted. The inner `Err` says why a
    /// loaded state can't be trusted.
    async fn scan_through(
        &mut self,
        mut scan: SealScanner<'a>,
        s_cp: &Checkpoint,
        proof_h_s: &[Hash],
        mut latest: Latest,
        resumed: Option<u64>,
    ) -> Result<Result<(SealScanner<'a>, Option<SealSummary>), String>, PublishError> {
        let mut report = resumed;
        if let Some(h) = self.head.as_ref().map(|h| h.checkpoint().clone())
            && h.size >= scan.observed()
        {
            self.log.scan_to(&mut scan, h.size, &mut self.tiles).await?;
            no_alarms(&scan)?;
            let at_h = match self.latest_seal(&scan, s_cp, &latest).await? {
                Ok(l) => l,
                Err(reason) => return Ok(Err(reason)),
            };
            if let Some(from) = report.take() {
                self.store.event(&ScanStateEvent::Resumed {
                    from,
                    to: s_cp.size,
                });
            }
            let state_h = scan.state_at(&h, proof_h_s).map_err(PublishError::Scan)?;
            latest = Latest::Known(at_h.clone());
            self.mirrored_scan(state_h, at_h).await;
        }
        self.log
            .scan_to(&mut scan, s_cp.size, &mut self.tiles)
            .await?;
        no_alarms(&scan)?;
        let at_s = match self.latest_seal(&scan, s_cp, &latest).await? {
            Ok(l) => l,
            Err(reason) => return Ok(Err(reason)),
        };
        if let Some(from) = report {
            self.store.event(&ScanStateEvent::Resumed {
                from,
                to: s_cp.size,
            });
        }
        Ok(Ok((scan, at_s)))
    }

    /// The latest counted seal of `scan` (against `s_cp`) so far: held by the scan if it
    /// counted since the scan started, else `latest` (the latest at the start) if known, else
    /// re-verified from its entry ([`SealScanner::reverify_counted`]). The inner `Err` says why
    /// the loaded state can't be trusted (the record isn't what it says, or doesn't re-verify):
    /// the caller discards it. A tile that doesn't authenticate is [`PublishError::TileRead`].
    async fn latest_seal(
        &mut self,
        scan: &SealScanner<'_>,
        s_cp: &Checkpoint,
        latest: &Latest,
    ) -> Result<Result<Option<SealSummary>, String>, PublishError> {
        if let Some(c) = scan.counted().last() {
            return Ok(Ok(Some(SealSummary::of(c))));
        }
        if let Latest::Known(l) = latest {
            debug_assert_eq!(
                l.as_ref().map(|c| c.leaf_index),
                scan.latest_counted().map(|(_, i)| i)
            );
            return Ok(Ok(l.clone()));
        }
        let Some((size, leaf)) = scan.latest_counted() else {
            return Ok(Ok(None));
        };
        let failed = |why: String| {
            Ok(Err(format!(
                "the latest counted seal (size {size}, record {leaf}) doesn't re-verify: {why}"
            )))
        };
        let entry = self
            .log
            .entries(s_cp, leaf..leaf + 1, &mut self.tiles)
            .await?
            .pop()
            .ok_or(PublishError::RecordMismatch {
                index: leaf,
                reason: "no entry",
            })?;
        let record_cp = match SealRecord::from_bytes(&entry) {
            Ok(r) => r.checkpoint().clone(),
            Err(e) => return failed(e.to_string()),
        };
        if record_cp.origin != s_cp.origin
            || record_cp.size != size
            || record_cp.size == 0
            || record_cp.size > leaf
        {
            return failed("not a seal of this size of this log's tree before it".into());
        }
        self.log
            .fetch_tiles(
                &mut self.tiles,
                inclusion_tiles(leaf, s_cp.size).map_err(PublishError::Tiles)?,
            )
            .await?;
        let inclusion = self.tiles.inclusion_proof(s_cp, leaf).map_err(tile_error)?;
        self.log
            .fetch_tiles(
                &mut self.tiles,
                consistency_tiles(record_cp.size, s_cp.size).map_err(PublishError::Tiles)?,
            )
            .await?;
        // Authenticated tiles that don't prove the record's root are a verdict (the state is
        // wrong); a tile that doesn't authenticate is a read fault.
        let consistency = match self.tiles.prove_consistency(&record_cp, s_cp) {
            Ok(Some(p)) => p,
            Ok(None) => return failed("its root isn't the log's".into()),
            Err(e) => return Err(tile_error(e)),
        };
        Ok(
            match scan.reverify_counted(leaf, &entry, &inclusion, &consistency) {
                Ok(seal) => Ok(Some(SealSummary::of(&seal))),
                Err(e) => return failed(e.to_string()),
            },
        )
    }

    /// Steps 2 to 8 of [`seal_once`] for the log's checkpoint `s`.
    async fn attempt(
        &mut self,
        s: CosignedCheckpoint,
        recovered: Option<FloorRecovery>,
    ) -> Result<Attempt, PublishError> {
        // 2: S must extend H.
        let s_cp = s.checkpoint().clone();
        let proof_h_s = match &self.head {
            Some(h) => {
                self.log
                    .prove_extends(h.checkpoint(), &s_cp, &mut self.tiles)
                    .await?
            }
            None => Vec::new(),
        };

        // 3: the scan of S (resumed if there is a base), with no alarm; the state at H saved.
        let (scan_s, latest) = self.scan_s(&s, &proof_h_s).await?;
        let state_s = scan_s.state().map_err(PublishError::Scan)?;

        // 4: catch up the mirror with the latest counted seal.
        if let Some(c) = &latest
            && self
                .head
                .as_ref()
                .is_none_or(|h| h.checkpoint().size <= c.leaf_index)
        {
            publish(self.mirror, self.head.as_ref(), &s, &proof_h_s).await?;
            self.caught_up = Some(s_cp.clone());
            self.head = Some(s.clone());
            // S is mirrored now: its state can be saved.
            self.mirrored_scan(state_s.clone(), latest.clone()).await;
        }

        // 5: anything to seal?
        let floor = latest.as_ref().map_or(0, |c| c.checkpoint.size);
        let pending = self
            .log
            .entries(&s_cp, floor..s_cp.size, &mut self.tiles)
            .await?
            .iter()
            .any(|e| !is_reserved_entry(e));
        if !pending {
            return Ok(Attempt::Done(Box::new(
                match (self.caught_up.take(), latest) {
                    (Some(mirrored), Some(seal)) => SealOutcome::CaughtUp { mirrored, seal },
                    (_, last_seal) => SealOutcome::Idle {
                        log: s_cp,
                        mirrored: self.head.as_ref().map(|h| h.checkpoint().clone()),
                        last_seal,
                        head_repaired: self.head_repaired,
                    },
                },
            )));
        }

        // 6: tokens, the seal request, its receipt.
        let tokens = fetch_tokens(self.config, &s_cp, self.http, self.clock, self.entropy).await?;
        let request = SealRequest {
            checkpoint: s_cp.clone(),
            tokens: tokens.tokens.iter().map(|t| t.token.clone()).collect(),
        };
        let body = request
            .to_bytes()
            .map_err(|e| PublishError::BadReceipt(format!("the seal request: {e}")))?;
        let receipt = match self.log.post_seal(&body, self.config.seal_token()).await {
            Ok(r) => r,
            Err(
                error @ PublishError::SealRefused {
                    status: 409,
                    floor: Some(floor),
                    ..
                },
            ) if s_cp.size <= floor => {
                return Ok(Attempt::Floor {
                    floor,
                    refused: s_cp,
                    error,
                });
            }
            Err(e) => return Err(e),
        };
        let index = receipt.leaf_index();
        if index < s_cp.size {
            return Err(PublishError::BadReceipt(format!(
                "the record's index {index} is inside the sealed tree of size {}",
                s_cp.size
            )));
        }

        // 7: a checkpoint covering the record, consistent with H and S, in which it counts.
        let m = self.log.covering(index).await?;
        let (seal, proof_h_m, state_m) = verify_sealed(
            &self.log,
            self.head.as_ref(),
            (&s_cp, &state_s),
            &m,
            &receipt,
            &request,
            &mut self.tiles,
        )
        .await?;

        // 8: mirror M; only then is its state saved.
        publish(self.mirror, self.head.as_ref(), &m, &proof_h_m).await?;
        self.head = Some(m.clone());
        self.mirrored_scan(state_m, Some(seal.clone())).await;
        Ok(Attempt::Done(Box::new(SealOutcome::Sealed {
            seal,
            mirrored: m.checkpoint().clone(),
            tokens,
            caught_up: self.caught_up.take(),
            recovered,
        })))
    }

    /// The floor recovery of [`seal_once`]: a checkpoint `S'` above `floor` that extends
    /// `refused`, after at most one nudge.
    async fn recover(
        &mut self,
        refused: &Checkpoint,
        floor: u64,
    ) -> Result<(CosignedCheckpoint, FloorRecovery), PublishError> {
        let now = self.log.checkpoint().await?;
        // The log must still extend the refused `S` before anything is sent: a log seen to roll
        // back or fork gets no authenticated nudge (a safety stop instead).
        self.log
            .prove_extends(refused, now.checkpoint(), &mut self.tiles)
            .await?;
        let (next, nudged, nudge_index) = if now.checkpoint().size > floor {
            (now, false, None)
        } else {
            let index = self.log.post_nudge(self.config.seal_token()).await?;
            (self.log.past_floor(floor).await?, true, index)
        };
        self.log
            .prove_extends(refused, next.checkpoint(), &mut self.tiles)
            .await?;
        Ok((
            next,
            FloorRecovery {
                floor,
                refused: refused.clone(),
                nudged,
                nudge_index,
            },
        ))
    }
}

/// Step 7 of [`seal_once`]: `m` (a checkpoint covering the record at the receipt's index)
/// extends the mirror's head and `S`; the scan of `m` raises no alarm (resumed from `state_s`,
/// the complete scan of `S`, with the proof from `S` to `m`: the verdicts of a scan of `m` from
/// leaf 0, reading only the entries after `S`); the entry at the index hashes to the receipt's
/// entry hash, is a seal record of exactly `S` with the tokens sent, and **counts**. Returns the
/// counted seal, the consistency proof from the head to `m`, and the scan's state.
async fn verify_sealed<H: Http, C: Clock>(
    log: &LogClient<'_, H, C>,
    head: Option<&CosignedCheckpoint>,
    (s_cp, state_s): (&Checkpoint, &SealScanState),
    m: &CosignedCheckpoint,
    receipt: &Receipt,
    request: &SealRequest,
    tiles: &mut TileSet,
) -> Result<(SealSummary, Vec<Hash>, SealScanState), PublishError> {
    let index = receipt.leaf_index();
    let m_cp = m.checkpoint();
    let proof_h_m = match head {
        Some(h) => log.prove_extends(h.checkpoint(), m_cp, tiles).await?,
        None => Vec::new(),
    };
    let sealed_to_m = log.prove_extends(s_cp, m_cp, tiles).await?;
    let scan_m = log.scan_from(state_s, m, &sealed_to_m, tiles).await?;
    no_alarms(&scan_m)?;
    let entry = log
        .entries(m_cp, index..index + 1, tiles)
        .await?
        .pop()
        .ok_or(PublishError::RecordMismatch {
            index,
            reason: "no entry",
        })?;
    if record_hash(&entry) != receipt.entry_hash() {
        return Err(PublishError::RecordMismatch {
            index,
            reason: "its hash isn't the receipt's",
        });
    }
    let record = SealRecord::from_bytes(&entry).map_err(|_| PublishError::RecordMismatch {
        index,
        reason: "not a seal record",
    })?;
    let sent: Vec<[u8; 32]> = request.tokens.iter().map(|t| token_hash(t)).collect();
    if record.checkpoint() != s_cp || record.token_hashes() != sent.as_slice() {
        return Err(PublishError::RecordMismatch {
            index,
            reason: "another checkpoint or other tokens",
        });
    }
    // The record is after S (index ≥ size(S)), so a seal it counted is held by the resumed scan.
    if let Some(counted) = scan_m.counted().iter().find(|c| c.leaf_index() == index) {
        let state_m = scan_m.state().map_err(PublishError::Scan)?;
        return Ok((SealSummary::of(counted), proof_h_m, state_m));
    }
    // Not counted: say why, from the record's own validity against M.
    log.fetch_tiles(
        tiles,
        inclusion_tiles(index, m_cp.size).map_err(PublishError::Tiles)?,
    )
    .await?;
    let inclusion = tiles.inclusion_proof(m_cp, index).map_err(tile_error)?;
    let reason = record
        .verify(index, log.policy(), m, &inclusion, &sealed_to_m)
        .err();
    Err(PublishError::RecordNotCounted { index, reason })
}

/// What [`check_mirror`] verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorReport {
    /// The log's checkpoint the mirror was checked against.
    pub log: Checkpoint,
    /// Every mirrored checkpoint, in increasing size.
    pub mirrored: Vec<Checkpoint>,
    /// Every counted seal in the log, in log order.
    pub seals: Vec<SealSummary>,
}

/// The readers' copy of the head ([`Mirror::published_head`]) must be byte-identical to the
/// head (the last of `notes`, every one already verified): a missing copy, or one equal to an
/// earlier entry, is [`PublishError::StaleHeadCopy`] (an interrupted publish); anything else is
/// [`PublishError::BadHeadCopy`].
async fn check_published_head<M: Mirror>(
    mirror: &M,
    notes: &[Vec<u8>],
    mirrored: &[CosignedCheckpoint],
) -> Result<(), PublishError> {
    let copy = mirror.published_head().await.map_err(mirror_err)?;
    let (Some(last), Some(head)) = (notes.last(), mirrored.last()) else {
        return match copy {
            None => Ok(()),
            Some(_) => Err(PublishError::BadHeadCopy(
                "a published head, but no mirrored entry".into(),
            )),
        };
    };
    let head = head.checkpoint().size;
    match copy {
        Some(copy) if copy == *last => Ok(()),
        None => Err(PublishError::StaleHeadCopy { copy: None, head }),
        Some(copy) => match notes.iter().position(|n| *n == copy) {
            Some(i) => Err(PublishError::StaleHeadCopy {
                copy: Some(mirrored[i].checkpoint().size),
                head,
            }),
            None => Err(PublishError::BadHeadCopy(format!(
                "{} bytes, not byte-identical to any of the {} verified entries",
                copy.len(),
                notes.len()
            ))),
        },
    }
}

/// Re-verifies the mirror against the log: the options are in range; every mirrored note opens
/// under the genesis policy; sizes strictly increase; the head is the largest; the log's current
/// checkpoint `L` extends every mirrored checkpoint (so they are all prefixes of one tree, hence
/// consistent with each other), each proven from `L`'s tiles; a scan of `L` from leaf 0 raises
/// no alarm; every mirrored checkpoint covers a counted seal record; and the readers' copy of
/// the head ([`Mirror::published_head`]) is byte-identical to the head. Reads only.
///
/// # Errors
///
/// [`PublishError`]: a safety error for any inconsistency; a transient one
/// ([`PublishError::TileRead`]) for a tile that doesn't authenticate, which is no evidence about
/// the log or the mirror.
pub async fn check_mirror<H: Http, M: Mirror, C: Clock>(
    log_config: &LogConfig,
    options: &Options,
    http: &H,
    mirror: &M,
    clock: &C,
) -> Result<MirrorReport, PublishError> {
    check_mirror_with_state(log_config, options, http, mirror, clock)
        .await
        .map(|(report, _)| report)
}

/// [`check_mirror`], also returning the state of its scan from leaf 0 at the mirror's head
/// (`None` for an empty mirror): exactly what [`seal_once_with_state`] would save there, from a
/// complete scan with no alarm, of a mirror that verifies. A host whose saved state must be
/// (re)built without one long run (a first deployment on a large log, or after a verifier
/// upgrade) writes it from here (the CLI's `bootstrap-worker-state`).
///
/// # Errors
///
/// As [`check_mirror`].
pub async fn check_mirror_with_state<H: Http, M: Mirror, C: Clock>(
    log_config: &LogConfig,
    options: &Options,
    http: &H,
    mirror: &M,
    clock: &C,
) -> Result<(MirrorReport, Option<SealScanState>), PublishError> {
    verify_mirror(log_config, options, http, mirror, clock)
        .await
        .map(|v| (v.report, v.state_h))
}

/// What [`verify_mirror`] verified, and the scan and tiles it verified it with.
struct Verified<'a> {
    report: MirrorReport,
    state_h: Option<SealScanState>,
    scan: SealScanner<'a>,
    tiles: TileSet,
}

/// [`check_mirror`]'s whole verification, keeping the scan and the tiles it read.
async fn verify_mirror<'a, H: Http, M: Mirror, C: Clock>(
    log_config: &'a LogConfig,
    options: &'a Options,
    http: &'a H,
    mirror: &M,
    clock: &'a C,
) -> Result<Verified<'a>, PublishError> {
    options.check()?;
    let log = LogClient::new(log_config, options, http, clock);
    let notes = mirror.history().await.map_err(mirror_err)?;
    let mut mirrored: Vec<CosignedCheckpoint> = Vec::with_capacity(notes.len());
    for note in &notes {
        let cp = log_config
            .policy()
            .open(note)
            .map_err(PublishError::BadMirrorHead)?;
        if mirrored
            .last()
            .is_some_and(|p| p.checkpoint().size >= cp.checkpoint().size)
        {
            return Err(PublishError::MirrorCorrupt(
                "entries out of size order".into(),
            ));
        }
        mirrored.push(cp);
    }
    let head = mirror_head(log_config, mirror).await?;
    if head.as_ref().map(CosignedCheckpoint::checkpoint)
        != mirrored.last().map(CosignedCheckpoint::checkpoint)
    {
        return Err(PublishError::MirrorCorrupt(
            "the head isn't the largest entry".into(),
        ));
    }
    let l = log.checkpoint().await?;
    let mut tiles = TileSet::default();
    let mut proof_h_l = Vec::new();
    for cp in &mirrored {
        proof_h_l = log
            .prove_extends(cp.checkpoint(), l.checkpoint(), &mut tiles)
            .await?;
    }
    // One scan from leaf 0 of L, stopping at the head on the way for its state.
    let mut scan = SealScanner::new(log_config.policy(), &l).map_err(PublishError::Scan)?;
    let state_h = match &head {
        Some(h) => {
            log.scan_to(&mut scan, h.checkpoint().size, &mut tiles)
                .await?;
            no_alarms(&scan)?;
            Some(
                scan.state_at(h.checkpoint(), &proof_h_l)
                    .map_err(PublishError::Scan)?,
            )
        }
        None => None,
    };
    log.scan_to(&mut scan, l.checkpoint().size, &mut tiles)
        .await?;
    no_alarms(&scan)?;
    for cp in &mirrored {
        let size = cp.checkpoint().size;
        if !scan.counted().iter().any(|c| c.leaf_index() < size) {
            return Err(PublishError::MirroredWithoutSeal { size });
        }
    }
    check_published_head(mirror, &notes, &mirrored).await?;
    Ok(Verified {
        report: MirrorReport {
            log: l.checkpoint().clone(),
            mirrored: mirrored.iter().map(|c| c.checkpoint().clone()).collect(),
            seals: scan.counted().iter().map(SealSummary::of).collect(),
        },
        state_h,
        scan,
        tiles,
    })
}

/// What [`check_mirror_scan`] verified, with the scan from leaf 0 of the log's checkpoint and
/// that checkpoint's entries, for a relying party that reads them (`rpl-verify`).
pub struct MirrorScan<'a> {
    report: MirrorReport,
    scan: SealScanner<'a>,
    tiles: TileSet,
}

impl<'a> MirrorScan<'a> {
    /// What [`check_mirror`] reports.
    #[must_use]
    pub fn report(&self) -> &MirrorReport {
        &self.report
    }

    /// The complete scan from leaf 0 of the log's checkpoint ([`MirrorReport::log`]), with no
    /// alarm: its counted seals, [`SealScanner::first_seal_including`] and their attestations.
    #[must_use]
    pub fn scan(&self) -> &SealScanner<'a> {
        &self.scan
    }

    /// The mirror's head (`None` for an empty mirror): the largest mirrored checkpoint, of
    /// which the log's checkpoint is a verified extension.
    #[must_use]
    pub fn mirror_head(&self) -> Option<&Checkpoint> {
        self.report.mirrored.last()
    }

    /// The entries `range` of the log's checkpoint, from the tiles the scan read, each checked
    /// against that checkpoint's root ([`TileSet::entries`]). An empty range is empty.
    ///
    /// # Errors
    ///
    /// [`PublishError::Tiles`] for a range past the checkpoint (or a tile the scan didn't read),
    /// [`PublishError::TileRead`] for one that doesn't authenticate (neither happens for a range
    /// within the checkpoint: the scan read and checked every entry).
    pub fn entries(&self, range: core::ops::Range<u64>) -> Result<Vec<Vec<u8>>, PublishError> {
        if range.is_empty() {
            return Ok(Vec::new());
        }
        self.tiles
            .entries(&self.report.log, range)
            .map_err(tile_error)
    }
}

/// [`check_mirror`], keeping the scan from leaf 0 and the log's entries ([`MirrorScan`]): for a
/// relying party that reads the log's entries (records) and needs each one's first counted seal,
/// with exactly `check-mirror`'s verdicts. The tiles of the whole log stay in memory.
///
/// # Errors
///
/// As [`check_mirror`].
pub async fn check_mirror_scan<'a, H: Http, M: Mirror, C: Clock>(
    log_config: &'a LogConfig,
    options: &'a Options,
    http: &'a H,
    mirror: &M,
    clock: &'a C,
) -> Result<MirrorScan<'a>, PublishError> {
    let v = verify_mirror(log_config, options, http, mirror, clock).await?;
    Ok(MirrorScan {
        report: v.report,
        scan: v.scan,
        tiles: v.tiles,
    })
}
