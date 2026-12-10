//! One publisher run ([`seal_once`]) and the mirror's re-verification ([`check_mirror`]).

use rpl_tlog::{
    Checkpoint, CosignedCheckpoint, Hash, LeafIndex, Receipt, SealAttestedCheckpoint, SealRecord,
    SealRequest, SealScanner, checkpoint_time, latest_time, record_hash,
    seal::{is_reserved_entry, token_hash},
    tiles::TileSet,
};

use crate::{
    config::{LogConfig, PublisherConfig},
    error::PublishError,
    io::{Clock, Entropy, Http},
    log::LogClient,
    mirror::{HeadUpdate, Mirror},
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

/// What a run did.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealOutcome {
    /// Nothing to do: every entry but seal records is under the latest counted seal, and the
    /// mirror's head covers that seal's record. Nothing was sent or written.
    Idle {
        /// The log's checkpoint.
        log: Checkpoint,
        /// The mirror's head.
        mirrored: Option<Checkpoint>,
        /// The latest counted seal.
        last_seal: Option<SealSummary>,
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
        .map_err(|e| PublishError::Mirror(e.to_string()))
}

/// One publisher run (SPEC §7.1 Seals, §7.2, D57, D59). Each run:
///
/// 1. reads the mirror's head `H` and opens it under the genesis policy;
/// 2. `GET /checkpoint` and opens it: `S`; checks that `S` extends `H` (`size(S) ≥ size(H)`, a
///    consistency proof from `S`'s tiles), else stops with a safety error;
/// 3. scans every entry of `S` from leaf 0 ([`SealScanner`]; any alarm stops the run) and finds
///    the latest counted seal `C` (size `s`, record index `i`);
/// 4. if the mirror doesn't cover `C`'s record (`size(H) ≤ i`), mirrors `S` (which covers it;
///    every check of step 7 has already passed for `S`): a run that stopped after appending a
///    record is completed here;
/// 5. **skips** sealing unless some entry at an index `≥ s` is not a seal record (the first
///    run seals the genesis): sealing a tree whose only new entries are seal records would make
///    a seal record per run forever, and those entries need no seal (a record is final once a
///    mirrored checkpoint covers it);
/// 6. fetches the tokens ([`fetch_tokens`]; fewer than `P_k_tsa` sends nothing) and posts
///    `S` and the tokens to `POST /seal` with `SEAL_TOKEN`; a refusal (`409`, `422`, …) stops
///    the run, never retried; checks the receipt (it opens under the genesis, and its index `i'`
///    is at least `size(S)`);
/// 7. polls `GET /checkpoint` (bounded) until it covers `i'`: `M`; checks that `M` extends `H`
///    and `S`; scans every entry of `M` from leaf 0 (no alarm allowed), and requires the entry
///    at `i'` to hash to the receipt's entry hash, to be a seal record of exactly `S` with the
///    tokens sent, and to be **counted**;
/// 8. only then mirrors `M` over `H`.
///
/// The scan is redone from leaf 0 on every run (no scanner state is kept between runs): the
/// cost is reading every entry bundle of the log (about `size / 256` requests and the log's
/// bytes) once per run, with the tiles shared between the scans of `S` and `M`.
///
/// # Errors
///
/// [`PublishError`]; whatever the error, nothing was mirrored after it.
pub async fn seal_once<H: Http, M: Mirror, C: Clock, E: Entropy>(
    config: &PublisherConfig,
    http: &H,
    mirror: &M,
    clock: &C,
    entropy: &E,
) -> Result<SealOutcome, PublishError> {
    let log = LogClient::new(config.log(), config.options(), http, clock);
    let mut tiles = TileSet::default();

    // 1–2: the mirror's head and the log's checkpoint, which must extend it.
    let mut head = mirror_head(config.log(), mirror).await?;
    let s = log.checkpoint().await?;
    let s_cp = s.checkpoint().clone();
    let proof_h_s = match &head {
        Some(h) => log.prove_extends(h.checkpoint(), &s_cp, &mut tiles).await?,
        None => Vec::new(),
    };

    // 3: the scan of S.
    let scan_s = log.scan(&s, &mut tiles).await?;
    no_alarms(&scan_s)?;
    let latest = scan_s.counted().last().map(SealSummary::of);

    // 4: catch up the mirror with the latest counted seal.
    let mut caught_up = None;
    if let Some(c) = &latest
        && head
            .as_ref()
            .is_none_or(|h| h.checkpoint().size <= c.leaf_index)
    {
        publish(mirror, head.as_ref(), &s, &proof_h_s).await?;
        caught_up = Some(s_cp.clone());
        head = Some(s.clone());
    }

    // 5: anything to seal?
    let floor = latest.as_ref().map_or(0, |c| c.checkpoint.size);
    let pending = log
        .entries(&s_cp, floor..s_cp.size, &mut tiles)
        .await?
        .iter()
        .any(|e| !is_reserved_entry(e));
    if !pending {
        return Ok(match (caught_up, latest) {
            (Some(mirrored), Some(seal)) => SealOutcome::CaughtUp { mirrored, seal },
            (_, last_seal) => SealOutcome::Idle {
                log: s_cp,
                mirrored: head.map(|h| h.checkpoint().clone()),
                last_seal,
            },
        });
    }

    // 6: tokens, the seal request, its receipt.
    let tokens = fetch_tokens(config, &s_cp, http, clock, entropy).await?;
    let request = SealRequest {
        checkpoint: s_cp.clone(),
        tokens: tokens.tokens.iter().map(|t| t.token.clone()).collect(),
    };
    let body = request
        .to_bytes()
        .map_err(|e| PublishError::BadReceipt(format!("the seal request: {e}")))?;
    let receipt = log.post_seal(&body, config.seal_token()).await?;
    let index = receipt.leaf_index();
    if index < s_cp.size {
        return Err(PublishError::BadReceipt(format!(
            "the record's index {index} is inside the sealed tree of size {}",
            s_cp.size
        )));
    }

    // 7: a checkpoint covering the record, consistent with H and S, in which it counts.
    let m = log.covering(index).await?;
    let (seal, proof_h_m) = verify_sealed(
        &log,
        head.as_ref(),
        &s_cp,
        &m,
        &receipt,
        &request,
        &mut tiles,
    )
    .await?;

    // 8: mirror M.
    publish(mirror, head.as_ref(), &m, &proof_h_m).await?;
    Ok(SealOutcome::Sealed {
        seal,
        mirrored: m.checkpoint().clone(),
        tokens,
        caught_up,
    })
}

/// Step 7 of [`seal_once`]: `m` (a checkpoint covering the record at the receipt's index)
/// extends the mirror's head and `S`; a scan of every entry of `m` raises no alarm; the entry at
/// the index hashes to the receipt's entry hash, is a seal record of exactly `S` with the tokens
/// sent, and **counts**. Returns the counted seal and the consistency proof from the head to `m`.
async fn verify_sealed<H: Http, C: Clock>(
    log: &LogClient<'_, H, C>,
    head: Option<&CosignedCheckpoint>,
    s_cp: &Checkpoint,
    m: &CosignedCheckpoint,
    receipt: &Receipt,
    request: &SealRequest,
    tiles: &mut TileSet,
) -> Result<(SealSummary, Vec<Hash>), PublishError> {
    let index = receipt.leaf_index();
    let m_cp = m.checkpoint();
    let proof_h_m = match head {
        Some(h) => log.prove_extends(h.checkpoint(), m_cp, tiles).await?,
        None => Vec::new(),
    };
    log.prove_extends(s_cp, m_cp, tiles).await?;
    let scan_m = log.scan(m, tiles).await?;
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
    let counted = scan_m
        .counted()
        .iter()
        .find(|c| c.leaf_index() == index)
        .ok_or(PublishError::RecordNotCounted {
            index,
            verdict: None,
        })?;
    Ok((SealSummary::of(counted), proof_h_m))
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

/// Re-verifies the mirror against the log: every mirrored note opens under the genesis policy;
/// sizes strictly increase; the head is the largest; the log's current checkpoint `L` extends
/// every mirrored checkpoint (so they are all prefixes of one tree, hence consistent with each
/// other), each proven from `L`'s tiles; a scan of `L` from leaf 0 raises no alarm; and every
/// mirrored checkpoint covers a counted seal record. Reads only.
///
/// # Errors
///
/// [`PublishError`]: a safety error for any inconsistency.
pub async fn check_mirror<H: Http, M: Mirror, C: Clock>(
    log_config: &LogConfig,
    options: &crate::config::Options,
    http: &H,
    mirror: &M,
    clock: &C,
) -> Result<MirrorReport, PublishError> {
    let log = LogClient::new(log_config, options, http, clock);
    let notes = mirror
        .history()
        .await
        .map_err(|e| PublishError::Mirror(e.to_string()))?;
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
    Ok(MirrorReport {
        log: l.checkpoint().clone(),
        mirrored: mirrored.iter().map(|c| c.checkpoint().clone()).collect(),
        seals: scan.counted().iter().map(SealSummary::of).collect(),
    })
}
