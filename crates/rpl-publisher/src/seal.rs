//! One publisher run ([`seal_once`]) and the mirror's re-verification ([`check_mirror`]).

use rpl_tlog::{
    Checkpoint, CosignedCheckpoint, Hash, LeafIndex, Receipt, SealAttestedCheckpoint, SealRecord,
    SealRequest, SealScanState, SealScanner, TileError, WitnessPolicy, checkpoint_time,
    latest_time, record_hash,
    scan_state::scan_state_verifier,
    seal::{is_reserved_entry, token_hash},
    tiles::{TileSet, consistency_tiles, inclusion_tiles},
};

use crate::{
    config::{LogConfig, Options, PublisherConfig},
    error::{ErrorClass, PublishError},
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
///    after its head, exactly as strictly;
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
/// Step 3 resumes from the saved state, if it decodes and is this log's and this verifier's:
/// it proves that `S` extends the saved head from `S`'s tiles (else
/// [`PublishError::ScanStateFork`], a safety stop), reads only the entries after it, and
/// re-verifies the latest counted seal from its entry if it counted before (if that fails, the
/// state is discarded and the scan starts from leaf 0). Otherwise step 3 scans from leaf 0. At
/// the end of a run that hit no safety stop, the newest complete scan's state (of `M` after a
/// seal, else of `S`) is saved; a failed save is reported through [`ScanStateStore::event`],
/// not returned.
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
    let (state, loaded) = match load_state(config.log().policy(), store).await {
        Some((state, bytes)) => (Some(state), Some(bytes)),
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
        state,
    };
    let result = run.run().await;
    // Saved only after a run that hit no safety stop (so never after an alarm), and only if it
    // changed.
    if result
        .as_ref()
        .err()
        .is_none_or(|e| e.class() != ErrorClass::Safety)
        && let Some(state) = &run.state
    {
        let bytes = state.to_bytes();
        if loaded.as_ref() != Some(&bytes) {
            match store.save(&bytes).await {
                Ok(()) => store.event(&ScanStateEvent::Saved {
                    size: state.head().size,
                }),
                Err(e) => store.event(&ScanStateEvent::SaveFailed {
                    error: e.to_string(),
                }),
            }
        }
    }
    result
}

/// The saved state from `store`, with its bytes, if it decodes and is this log's and this
/// verifier's; otherwise `None`, reported through [`ScanStateStore::event`].
async fn load_state<S: ScanStateStore>(
    policy: &WitnessPolicy,
    store: &S,
) -> Option<(SealScanState, Vec<u8>)> {
    let discard = |reason: String| {
        store.event(&ScanStateEvent::Discarded { reason });
        None
    };
    let bytes = match store.load().await {
        Ok(Some(b)) => b,
        Ok(None) => return discard("nothing saved".into()),
        Err(e) => return discard(format!("it couldn't be read: {e}")),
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
    Some((state, bytes))
}

/// One run's state: the I/O, the tiles fetched so far, the mirror's head as it moves, and the
/// newest complete scan's state.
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
    /// The newest complete scan with no alarm: loaded, or of `S` or `M` in this run. The scan of
    /// `S` resumes from it, and the run saves it.
    state: Option<SealScanState>,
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

    /// Step 3: the scan of `s` (with no alarm), resumed from the newest saved state if there is
    /// one, and the latest counted seal. A state that fails ([`Run::latest_seal`]) is discarded
    /// and the scan restarts from leaf 0; a log that doesn't extend it is a safety stop.
    async fn scan_s(
        &mut self,
        s: &CosignedCheckpoint,
    ) -> Result<(SealScanner<'a>, Option<SealSummary>), PublishError> {
        let s_cp = s.checkpoint();
        if let Some(state) = self.state.clone() {
            let fork = || PublishError::ScanStateFork {
                saved: Box::new(state.head().clone()),
                served: Box::new(s_cp.clone()),
            };
            let proof = match self
                .log
                .prove_extends(state.head(), s_cp, &mut self.tiles)
                .await
            {
                Ok(p) => p,
                Err(PublishError::Rollback { .. } | PublishError::Inconsistent { .. }) => {
                    return Err(fork());
                }
                Err(e) => return Err(e),
            };
            let scan = self
                .log
                .scan_from(&state, s, &proof, &mut self.tiles)
                .await?;
            no_alarms(&scan)?;
            match self.latest_seal(&scan, s_cp).await? {
                Ok(latest) => {
                    self.store.event(&ScanStateEvent::Resumed {
                        from: state.head().size,
                        to: s_cp.size,
                    });
                    return Ok((scan, latest));
                }
                Err(reason) => {
                    self.store.event(&ScanStateEvent::Discarded { reason });
                    self.state = None;
                }
            }
        }
        let scan = self.log.scan(s, &mut self.tiles).await?;
        no_alarms(&scan)?;
        let latest = scan.counted().last().map(SealSummary::of);
        Ok((scan, latest))
    }

    /// The latest counted seal of a resumed scan of `s_cp`: held by the scan if it counted
    /// after the resume, else re-verified from its entry
    /// ([`SealScanner::reverify_counted`]). The inner `Err` says why the saved state can't be
    /// trusted (the record isn't what it says, or doesn't re-verify): the caller discards it.
    async fn latest_seal(
        &mut self,
        scan: &SealScanner<'_>,
        s_cp: &Checkpoint,
    ) -> Result<Result<Option<SealSummary>, String>, PublishError> {
        let Some((size, leaf)) = scan.latest_counted() else {
            return Ok(Ok(None));
        };
        if let Some(c) = scan.counted().last()
            && c.leaf_index() == leaf
        {
            return Ok(Ok(Some(SealSummary::of(c))));
        }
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
        if record_cp.origin != s_cp.origin || record_cp.size == 0 || record_cp.size > leaf {
            return failed("not a seal of this log's tree before it".into());
        }
        self.log
            .fetch_tiles(
                &mut self.tiles,
                inclusion_tiles(leaf, s_cp.size).map_err(PublishError::Tiles)?,
            )
            .await?;
        let inclusion = self
            .tiles
            .inclusion_proof(s_cp, leaf)
            .map_err(PublishError::Tiles)?;
        self.log
            .fetch_tiles(
                &mut self.tiles,
                consistency_tiles(record_cp.size, s_cp.size).map_err(PublishError::Tiles)?,
            )
            .await?;
        let consistency = match self.tiles.consistency_proof(&record_cp, s_cp) {
            Ok(p) => p,
            Err(TileError::InconsistentRoot) => {
                return failed("its root isn't the log's".into());
            }
            Err(e) => return Err(PublishError::Tiles(e)),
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

        // 3: the scan of S (resumed from the saved state if there is one), with no alarm.
        let (scan_s, latest) = self.scan_s(&s).await?;
        let state_s = scan_s.state().map_err(PublishError::Scan)?;
        self.state = Some(state_s.clone());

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
        self.state = Some(state_m);

        // 8: mirror M.
        publish(self.mirror, self.head.as_ref(), &m, &proof_h_m).await?;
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
    for cp in &mirrored {
        log.prove_extends(cp.checkpoint(), l.checkpoint(), &mut tiles)
            .await?;
    }
    let scan = log.scan(&l, &mut tiles).await?;
    no_alarms(&scan)?;
    for cp in &mirrored {
        let size = cp.checkpoint().size;
        if !scan.counted().iter().any(|c| c.leaf_index() < size) {
            return Err(PublishError::MirroredWithoutSeal { size });
        }
    }
    check_published_head(mirror, &notes, &mirrored).await?;
    Ok(MirrorReport {
        log: l.checkpoint().clone(),
        mirrored: mirrored.iter().map(|c| c.checkpoint().clone()).collect(),
        seals: scan.counted().iter().map(SealSummary::of).collect(),
    })
}
