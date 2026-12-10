//! Reading the log (checkpoints, tiles, receipts) and posting the seal request, over [`Http`].

use futures_util::future::join_all;
use rpl_tlog::{
    Checkpoint, CosignedCheckpoint, Hash, LeafIndex, Receipt, SealError, SealScanState,
    SealScanner, TileError, WitnessPolicy,
    api::{SEAL_FLOOR_HEADER, SEAL_NUDGE_PATH, SEAL_PATH},
    receipt::MAX_RECEIPT_WIRE_LEN,
    seal::ScanError,
    tiles::{TilePath, TileSet, consistency_tiles, entry_tiles},
    verify_extends,
};

use zeroize::Zeroizing;

use crate::{
    config::{LogConfig, Options, SecretToken},
    error::PublishError,
    io::{Clock, Http, HttpResponse, with_timeout},
};

/// The largest checkpoint note read: the log's composite signature line is about 17 KB.
pub const MAX_CHECKPOINT_NOTE_LEN: usize = 1 << 20;

/// The largest hash tile: 256 hashes.
const MAX_HASH_TILE_LEN: usize = 256 * 32;

/// The largest entry bundle: 256 entries of at most 65 535 bytes, each with a 2-byte length.
const MAX_BUNDLE_LEN: usize = 256 * (2 + rpl_tlog::api::MAX_ENTRY_LEN);

/// The largest error body kept from a refusal.
const MAX_MESSAGE_CHARS: usize = 200;

/// The header naming a sequenced entry's index (`crates/rpl-log-worker`).
const LEAF_INDEX_HEADER: &str = "rpl-leaf-index";

/// The most tile-fetch rounds one scan may need after its first fetch (each fetches a tile the
/// scan proved it needs and doesn't hold yet).
const MAX_SCAN_ROUNDS: usize = 100_000;

pub(crate) struct LogClient<'a, H, C> {
    log: &'a LogConfig,
    options: &'a Options,
    http: &'a H,
    clock: &'a C,
}

/// The first line of a refusal body, at most [`MAX_MESSAGE_CHARS`] characters, printable only.
fn message(body: &[u8]) -> String {
    String::from_utf8_lossy(body)
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_MESSAGE_CHARS)
        .collect()
}

fn tile_cap(path: &str) -> usize {
    if path.starts_with("tile/entries/") {
        MAX_BUNDLE_LEN
    } else {
        MAX_HASH_TILE_LEN
    }
}

/// A [`TileError`] from tiles the log served and the caller fetched. A tile that doesn't
/// authenticate against the signed root ([`TileError::InconsistentRoot`]) or a malformed entry
/// bundle is unauthenticated bytes, a read fault and no evidence about the log (any party on the
/// path can corrupt a tile): [`PublishError::TileRead`], transient. Anything else is a planning
/// bug: [`PublishError::Tiles`], a safety stop.
///
/// The one mapping for every call that reads fetched tile bytes (`prove_consistency`, the scan,
/// `entries`, `inclusion_proof`): it classifies by the error, never by the call site, so a
/// planning bug surfacing from a read stays a safety stop. Calls that only plan paths
/// (`consistency_tiles`, `entry_tiles`, `inclusion_tiles`) read no bytes and map straight to
/// [`PublishError::Tiles`].
pub(crate) fn tile_error(e: TileError) -> PublishError {
    match e {
        TileError::InconsistentRoot | TileError::MalformedBundle => PublishError::TileRead(e),
        e => PublishError::Tiles(e),
    }
}

impl<'a, H: Http, C: Clock> LogClient<'a, H, C> {
    pub(crate) fn new(log: &'a LogConfig, options: &'a Options, http: &'a H, clock: &'a C) -> Self {
        Self {
            log,
            options,
            http,
            clock,
        }
    }

    pub(crate) fn policy(&self) -> &'a WitnessPolicy {
        self.log.policy()
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{path}", self.log.url())
    }

    async fn get(&self, path: &str, cap: usize) -> Result<HttpResponse, PublishError> {
        let what = || format!("GET /{path}");
        let resp = with_timeout(
            self.clock,
            self.options.http_timeout_ms,
            self.http.get(&self.url(path), cap),
        )
        .await
        .ok_or_else(|| PublishError::Http {
            what: what(),
            error: crate::io::HttpError::Timeout,
        })?
        .map_err(|error| PublishError::Http {
            what: what(),
            error,
        })?;
        if resp.body.len() > cap {
            return Err(PublishError::Http {
                what: what(),
                error: crate::io::HttpError::TooLarge { max: cap },
            });
        }
        Ok(resp)
    }

    async fn get_ok(&self, path: &str, cap: usize) -> Result<Vec<u8>, PublishError> {
        let resp = self.get(path, cap).await?;
        if resp.status != 200 {
            return Err(PublishError::LogStatus {
                what: format!("GET /{path}"),
                status: resp.status,
            });
        }
        Ok(resp.body)
    }

    /// `GET /checkpoint`, opened under the genesis policy (the log's kind-1 signature).
    pub(crate) async fn checkpoint(&self) -> Result<CosignedCheckpoint, PublishError> {
        let note = self.get_ok("checkpoint", MAX_CHECKPOINT_NOTE_LEN).await?;
        self.policy()
            .open(&note)
            .map_err(PublishError::BadCheckpoint)
    }

    /// Fetches the tiles in `paths` that `set` doesn't hold, up to
    /// [`Options::tile_concurrency`] at a time.
    pub(crate) async fn fetch_tiles(
        &self,
        set: &mut TileSet,
        paths: Vec<TilePath>,
    ) -> Result<(), PublishError> {
        let mut missing: Vec<TilePath> = paths.into_iter().filter(|p| !set.contains(p)).collect();
        missing.sort();
        missing.dedup();
        // `Options::check` keeps it at 1 or more; `max(1)` keeps a library caller that skipped
        // the check from panicking.
        for chunk in missing.chunks(self.options.tile_concurrency.max(1)) {
            let fetched = join_all(
                chunk
                    .iter()
                    .map(|p| async move { (p.clone(), self.get_ok(p, tile_cap(p)).await) }),
            )
            .await;
            for (path, bytes) in fetched {
                set.insert(path, bytes?);
            }
        }
        Ok(())
    }

    /// The consistency proof from `old` to `new`, computed from `new`'s tiles (each checked
    /// against `new`'s signed root, [`TileSet::prove_consistency`]) and checked again with
    /// [`verify_extends`].
    ///
    /// # Errors
    ///
    /// [`PublishError::Rollback`] if `new` is smaller, [`PublishError::Inconsistent`] if no proof
    /// exists (a fork: tiles authenticated against `new`'s root show another root at `old`'s
    /// size, or different origins), [`PublishError::TileRead`] if a tile doesn't authenticate
    /// against `new`'s root (a read fault, no verdict: transient), [`PublishError::Tiles`] if
    /// the tiles can't be planned.
    pub(crate) async fn prove_extends(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
        set: &mut TileSet,
    ) -> Result<Vec<Hash>, PublishError> {
        let inconsistent = || PublishError::Inconsistent {
            old: Box::new(old.clone()),
            new: Box::new(new.clone()),
        };
        if old.origin != new.origin {
            return Err(inconsistent());
        }
        if new.size < old.size {
            return Err(PublishError::Rollback {
                mirrored: Box::new(old.clone()),
                served: Box::new(new.clone()),
            });
        }
        // Planning reads no tile bytes: its errors are the caller's (`Tiles`, a safety stop).
        let paths = consistency_tiles(old.size, new.size).map_err(PublishError::Tiles)?;
        self.fetch_tiles(set, paths).await?;
        // Only authenticated tiles give a verdict: a tile that doesn't authenticate against
        // `new.root` is `Err(InconsistentRoot)`, a read fault, never `Inconsistent`.
        let proof = match set.prove_consistency(old, new) {
            Ok(Some(p)) => p,
            Ok(None) => return Err(inconsistent()),
            Err(e) => return Err(tile_error(e)),
        };
        if !verify_extends(old, new, &proof) {
            return Err(inconsistent());
        }
        Ok(proof)
    }

    /// Scans every entry of `cp`'s tree from leaf 0 ([`SealScanner::scan_tiles`]): fetches all
    /// the entry bundles and their hash tiles, then whatever tiles the scan still asks for (the
    /// log's roots at seal records' sizes). (The unit tests' full scan; the publisher scans with
    /// [`LogClient::scan_to`].)
    #[cfg(test)]
    pub(crate) async fn scan(
        &self,
        cp: &CosignedCheckpoint,
        set: &mut TileSet,
    ) -> Result<SealScanner<'a>, PublishError> {
        let size = cp.checkpoint().size;
        if size > 0 {
            self.fetch_tiles(
                set,
                entry_tiles(0..size, size).map_err(PublishError::Tiles)?,
            )
            .await?;
        }
        self.scan_rounds(set, |policy, set| SealScanner::scan_tiles(policy, cp, set))
            .await
    }

    /// Resumes the scan saved in `state` to `cp` ([`SealScanner::scan_tiles_from`]), with
    /// `proof` the consistency proof from the saved head to `cp`: fetches only the entry bundles
    /// (and their hash tiles) from the saved head's size on, then whatever tiles the scan still
    /// asks for.
    ///
    /// # Errors
    ///
    /// [`PublishError::ScanStateFork`] if `proof` doesn't prove that `cp` extends the saved head
    /// (a safety stop); [`PublishError::Scan`] with [`SealError::ScanStateMismatch`] or
    /// [`SealError::ScanStatePolicyMismatch`] if the state is another log's, verifier's or
    /// policy's (the caller scans from leaf 0); otherwise as [`LogClient::scan_to`].
    pub(crate) async fn scan_from(
        &self,
        state: &SealScanState,
        cp: &CosignedCheckpoint,
        proof: &[Hash],
        set: &mut TileSet,
    ) -> Result<SealScanner<'a>, PublishError> {
        let (from, size) = (state.head().size, cp.checkpoint().size);
        if from < size {
            self.fetch_tiles(
                set,
                entry_tiles(from..size, size).map_err(PublishError::Tiles)?,
            )
            .await?;
        }
        self.scan_rounds(set, |policy, set| {
            SealScanner::scan_tiles_from(policy, state, cp, proof, set)
        })
        .await
    }

    /// Runs `scan` until it no longer asks for a missing tile, fetching each one it asks for
    /// (at most [`MAX_SCAN_ROUNDS`] times, and never a tile it already holds).
    async fn scan_rounds(
        &self,
        set: &mut TileSet,
        scan: impl Fn(&'a WitnessPolicy, &TileSet) -> Result<SealScanner<'a>, ScanError>,
    ) -> Result<SealScanner<'a>, PublishError> {
        for _ in 0..MAX_SCAN_ROUNDS {
            match scan(self.policy(), set) {
                Ok(scan) => return Ok(scan),
                Err(ScanError::Tile(TileError::MissingTile(path))) => {
                    if set.contains(&path) {
                        // The scan asked again for a tile it holds: never loop.
                        return Err(PublishError::Tiles(TileError::MissingTile(path)));
                    }
                    self.fetch_tiles(set, vec![path]).await?;
                }
                Err(ScanError::Tile(e)) => return Err(tile_error(e)),
                Err(ScanError::Seal(SealError::ResumeInconsistent { saved, new })) => {
                    return Err(PublishError::ScanStateFork { saved, served: new });
                }
                Err(ScanError::Seal(e)) => return Err(PublishError::Scan(e)),
                Err(e) => return Err(PublishError::ScanFailed(e.to_string())),
            }
        }
        Err(PublishError::ScanFailed("too many tile rounds".into()))
    }

    /// Fetches the entry bundles (and their hash tiles) of `scan`'s trusted checkpoint for the
    /// entries [`SealScanner::observed`]`..end`, then reads them into `scan`
    /// ([`SealScanner::scan_tiles_to`]), fetching each further tile it asks for (at most
    /// [`MAX_SCAN_ROUNDS`] times, never one it already holds). Each round goes on from the
    /// entry that asked.
    ///
    /// # Errors
    ///
    /// A tile that doesn't authenticate is [`PublishError::TileRead`].
    pub(crate) async fn scan_to(
        &self,
        scan: &mut SealScanner<'a>,
        end: u64,
        set: &mut TileSet,
    ) -> Result<(), PublishError> {
        let (from, size) = (scan.observed(), scan.head().size);
        if from < end && end <= size {
            self.fetch_tiles(
                set,
                entry_tiles(from..end, size).map_err(PublishError::Tiles)?,
            )
            .await?;
        }
        for _ in 0..MAX_SCAN_ROUNDS {
            match scan.scan_tiles_to(set, end) {
                Ok(()) => return Ok(()),
                Err(ScanError::Tile(TileError::MissingTile(path))) => {
                    if set.contains(&path) {
                        return Err(PublishError::Tiles(TileError::MissingTile(path)));
                    }
                    self.fetch_tiles(set, vec![path]).await?;
                }
                Err(ScanError::Tile(e)) => return Err(tile_error(e)),
                Err(ScanError::Seal(e)) => return Err(PublishError::Scan(e)),
                Err(e) => return Err(PublishError::ScanFailed(e.to_string())),
            }
        }
        Err(PublishError::ScanFailed("too many tile rounds".into()))
    }

    /// Entries `range` of `cp`, from tiles already fetched by a scan (fetching any
    /// that are missing).
    pub(crate) async fn entries(
        &self,
        cp: &Checkpoint,
        range: core::ops::Range<u64>,
        set: &mut TileSet,
    ) -> Result<Vec<Vec<u8>>, PublishError> {
        if range.is_empty() {
            return Ok(Vec::new());
        }
        self.fetch_tiles(
            set,
            entry_tiles(range.clone(), cp.size).map_err(PublishError::Tiles)?,
        )
        .await?;
        set.entries(cp, range).map_err(tile_error)
    }

    /// `POST <path>` with the operator's bearer token and `body`: the response, its body
    /// capped at [`MAX_RECEIPT_WIRE_LEN`] (checked here too, whatever the [`Http`] does).
    async fn post_operator(
        &self,
        path: &str,
        body: &[u8],
        token: &SecretToken,
    ) -> Result<HttpResponse, PublishError> {
        let what = || format!("POST /{path}");
        let auth = Zeroizing::new(format!("Bearer {}", token.expose()));
        let resp = with_timeout(
            self.clock,
            self.options.http_timeout_ms,
            self.http.post(
                &self.url(path),
                "application/octet-stream",
                &[("authorization", auth.as_str())],
                body,
                MAX_RECEIPT_WIRE_LEN,
            ),
        )
        .await
        .ok_or_else(|| PublishError::Http {
            what: what(),
            error: crate::io::HttpError::Timeout,
        })?
        .map_err(|error| PublishError::Http {
            what: what(),
            error,
        })?;
        if resp.body.len() > MAX_RECEIPT_WIRE_LEN {
            return Err(PublishError::Http {
                what: what(),
                error: crate::io::HttpError::TooLarge {
                    max: MAX_RECEIPT_WIRE_LEN,
                },
            });
        }
        Ok(resp)
    }

    /// `POST /seal` with the operator's bearer token. Returns the seal record's receipt, opened
    /// under the genesis policy: from the `200` body, or, after a `503` naming the record's
    /// index, from `GET /receipt/<index>` (bounded polling).
    ///
    /// Never retried here. A `4xx` other than `429` (`409`, `422`, `401`, …) is
    /// [`PublishError::SealRefused`], carrying the floor from the `rpl-seal-floor` header on a
    /// `409` that has one; a `429`, a `5xx` or a `503` without an index is
    /// [`PublishError::LogStatus`] (transient).
    pub(crate) async fn post_seal(
        &self,
        request: &[u8],
        token: &SecretToken,
    ) -> Result<Receipt, PublishError> {
        let what = || format!("POST /{SEAL_PATH}");
        let resp = self.post_operator(SEAL_PATH, request, token).await?;
        let header_index = match resp.header(LEAF_INDEX_HEADER) {
            None => None,
            Some(v) => Some(parse_index(v).ok_or_else(|| {
                PublishError::BadReceipt("malformed rpl-leaf-index header".into())
            })?),
        };
        let wire = match resp.status {
            200 => resp.body,
            503 => match header_index {
                Some(index) => self.receipt(index).await?,
                None => {
                    return Err(PublishError::LogStatus {
                        what: what(),
                        status: 503,
                    });
                }
            },
            status @ (429 | 500..=599) => {
                return Err(PublishError::LogStatus {
                    what: what(),
                    status,
                });
            }
            status => {
                // A malformed floor header is ignored: never act on a floor the log didn't
                // state canonically.
                let floor = (status == 409)
                    .then(|| resp.header(SEAL_FLOOR_HEADER).and_then(parse_index))
                    .flatten();
                return Err(PublishError::SealRefused {
                    status,
                    message: message(&resp.body),
                    floor,
                });
            }
        };
        let receipt = Receipt::from_wire(&wire, self.policy())?;
        if header_index.is_some_and(|i| i != receipt.leaf_index()) {
            return Err(PublishError::BadReceipt(
                "the receipt's index isn't the rpl-leaf-index header's".into(),
            ));
        }
        Ok(receipt)
    }

    /// `POST /seal/nudge` with the operator's bearer token (an empty body). Returns the nudge's
    /// leaf index if it was appended (`200`, whose receipt must open under the genesis policy,
    /// or `503` naming the index), or `None` on a `409` (the log is already past the floor, or
    /// another seal or nudge holds the gate: either way the caller polls for a checkpoint above
    /// the floor). Never retried.
    ///
    /// # Errors
    ///
    /// [`PublishError::NudgeRefused`] for another `4xx` but `429`; [`PublishError::LogStatus`]
    /// for a `429`, a `5xx` or a `503` without an index; [`PublishError::BadReceipt`] for a
    /// malformed `rpl-leaf-index` header, or one that isn't the `200` receipt's index.
    pub(crate) async fn post_nudge(
        &self,
        token: &SecretToken,
    ) -> Result<Option<LeafIndex>, PublishError> {
        let what = || format!("POST /{SEAL_NUDGE_PATH}");
        let resp = self.post_operator(SEAL_NUDGE_PATH, &[], token).await?;
        // As for `POST /seal`: a malformed `rpl-leaf-index`, or one that isn't the receipt's,
        // is a bad receipt.
        let header_index = match resp.header(LEAF_INDEX_HEADER) {
            None => None,
            Some(v) => Some(parse_index(v).ok_or_else(|| {
                PublishError::BadReceipt("the nudge's malformed rpl-leaf-index header".into())
            })?),
        };
        match (resp.status, header_index) {
            (200, _) => {
                let receipt = Receipt::from_wire(&resp.body, self.policy())?;
                if header_index.is_some_and(|i| i != receipt.leaf_index()) {
                    return Err(PublishError::BadReceipt(
                        "the nudge receipt's index isn't the rpl-leaf-index header's".into(),
                    ));
                }
                Ok(Some(receipt.leaf_index()))
            }
            (503, Some(index)) => Ok(Some(index)),
            (409, _) => Ok(None),
            (status @ (429 | 500..=599), _) => Err(PublishError::LogStatus {
                what: what(),
                status,
            }),
            (status, _) => Err(PublishError::NudgeRefused {
                status,
                message: message(&resp.body),
            }),
        }
    }

    /// `GET /receipt/<index>`, polling while it is `503`, at most [`Options::poll_attempts`]
    /// times.
    async fn receipt(&self, index: LeafIndex) -> Result<Vec<u8>, PublishError> {
        let path = format!("receipt/{index}");
        for attempt in 0..self.options.poll_attempts {
            if attempt > 0 {
                self.clock.sleep_ms(self.options.poll_interval_ms).await;
            }
            let resp = self.get(&path, MAX_RECEIPT_WIRE_LEN).await?;
            match resp.status {
                200 => return Ok(resp.body),
                503 => {}
                status => {
                    return Err(PublishError::LogStatus {
                        what: format!("GET /{path}"),
                        status,
                    });
                }
            }
        }
        Err(PublishError::NotCovered {
            index,
            attempts: self.options.poll_attempts,
        })
    }

    /// Polls `GET /checkpoint` until its size is above `n`, at most [`Options::poll_attempts`]
    /// times (`None` if it never is). Every checkpoint read must open under the policy.
    async fn size_above(&self, n: u64) -> Result<Option<CosignedCheckpoint>, PublishError> {
        for attempt in 0..self.options.poll_attempts {
            if attempt > 0 {
                self.clock.sleep_ms(self.options.poll_interval_ms).await;
            }
            let cp = self.checkpoint().await?;
            if cp.checkpoint().size > n {
                return Ok(Some(cp));
            }
        }
        Ok(None)
    }

    /// Polls `GET /checkpoint` (bounded) until it covers `index` (`size > index`).
    pub(crate) async fn covering(
        &self,
        index: LeafIndex,
    ) -> Result<CosignedCheckpoint, PublishError> {
        self.size_above(index)
            .await?
            .ok_or(PublishError::NotCovered {
                index,
                attempts: self.options.poll_attempts,
            })
    }

    /// Polls `GET /checkpoint` (bounded) until its size is above the seal floor `floor`.
    pub(crate) async fn past_floor(&self, floor: u64) -> Result<CosignedCheckpoint, PublishError> {
        self.size_above(floor)
            .await?
            .ok_or(PublishError::FloorNotPassed {
                floor,
                attempts: self.options.poll_attempts,
            })
    }
}

/// A leaf index header: decimal without leading zeros.
fn parse_index(v: &str) -> Option<LeafIndex> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    v.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(parse_index("0"), Some(0));
        assert_eq!(parse_index("42"), Some(42));
        assert_eq!(parse_index("042"), None);
        assert_eq!(parse_index(""), None);
        assert_eq!(parse_index("-1"), None);
        assert_eq!(
            message(b"size not above the floor\nmore"),
            "size not above the floor"
        );
        assert_eq!(message(&[b'x'; 500]).len(), MAX_MESSAGE_CHARS);
        assert_eq!(tile_cap("tile/entries/000"), MAX_BUNDLE_LEN);
        assert_eq!(tile_cap("tile/0/000"), MAX_HASH_TILE_LEN);
    }

    /// `tile_error` classifies by the `TileError`, not by the call: only a tile that doesn't
    /// authenticate and a malformed bundle are `TileRead` (transient, exit 2); a missing tile,
    /// an invalid range and a `tlog` error stay `Tiles` (safety, exit 4), even from a read.
    #[test]
    fn tile_error_classifies_by_variant() {
        use core::mem::discriminant;
        let read_faults: [fn() -> TileError; 2] = [
            || TileError::InconsistentRoot,
            || TileError::MalformedBundle,
        ];
        for make in read_faults {
            let err = tile_error(make());
            assert!(
                matches!(&err, PublishError::TileRead(inner) if discriminant(inner) == discriminant(&make())),
                "{err:?}"
            );
            assert_eq!(err.class(), crate::ErrorClass::Transient, "{err:?}");
            assert_eq!(err.class().exit_code(), 2);
        }
        let planning: [fn() -> TileError; 3] = [
            || TileError::MissingTile("tile/0/000".into()),
            || TileError::InvalidRange,
            || TileError::Tlog(rpl_tlog::TlogError::InvalidTile),
        ];
        for make in planning {
            let err = tile_error(make());
            assert!(
                matches!(&err, PublishError::Tiles(inner) if discriminant(inner) == discriminant(&make())),
                "{err:?}"
            );
            assert_eq!(err.class(), crate::ErrorClass::Safety, "{err:?}");
            assert_eq!(err.class().exit_code(), 4);
        }
    }

    /// The same tampered tile, the level-0 hash tile every read below needs, is
    /// [`PublishError::TileRead`] (transient) in each of the three paths that read tiles:
    /// `prove_extends`, `scan` and `entries`; never `Inconsistent`, `Tiles` or a scan alarm.
    /// A malformed entry bundle is `TileRead` too. With the tiles intact, each path succeeds.
    mod tile_reads {
        use std::{cell::RefCell, collections::BTreeMap};

        use rand::{SeedableRng, rngs::StdRng};
        use rpl_tlog::{
            BootstrapPhase, Genesis, GenesisParams, LogSigner, TimestampAuthority,
            memlog::MemLog,
            rpl_sig::{Algorithm, SigningKey},
        };

        use super::*;
        use crate::{ErrorClass, io::HttpError};

        const ORIGIN: &str = "example.org/rpl-publisher-unit";
        const URL: &str = "https://log.test";

        struct Tiles(RefCell<BTreeMap<String, Vec<u8>>>);

        impl Http for Tiles {
            fn get(
                &self,
                url: &str,
                _max_len: usize,
            ) -> impl Future<Output = Result<HttpResponse, HttpError>> {
                let path = url.strip_prefix(URL).unwrap().strip_prefix('/').unwrap();
                let (status, body) = match self.0.borrow().get(path) {
                    Some(b) => (200, b.clone()),
                    None => (404, Vec::new()),
                };
                core::future::ready(Ok(HttpResponse {
                    status,
                    headers: Vec::new(),
                    body,
                }))
            }

            fn post(
                &self,
                _url: &str,
                _content_type: &str,
                _headers: &[(&str, &str)],
                _body: &[u8],
                _max_len: usize,
            ) -> impl Future<Output = Result<HttpResponse, HttpError>> {
                // These reads never post; if one did, it fails.
                core::future::ready(Err(HttpError::Timeout))
            }
        }

        struct NeverTimesOut;

        impl Clock for NeverTimesOut {
            fn now_ms(&self) -> u64 {
                0
            }

            async fn sleep_ms(&self, _ms: u64) {
                std::future::pending::<()>().await;
            }
        }

        fn key() -> SigningKey {
            let alg = Algorithm::MlDsa87SlhDsaSha2_128f;
            let n = alg.slh_dsa_n();
            SigningKey::from_seeds(alg, &[5; 32], &vec![6; n], &vec![7; n], &vec![8; n]).unwrap()
        }

        fn assert_tile_read(err: &PublishError, expected: &TileError, what: &str) {
            assert!(
                matches!(
                    (err, expected),
                    (
                        PublishError::TileRead(TileError::InconsistentRoot),
                        TileError::InconsistentRoot
                    ) | (
                        PublishError::TileRead(TileError::MalformedBundle),
                        TileError::MalformedBundle
                    )
                ),
                "{what}: {err:?}"
            );
            assert_eq!(err.class(), ErrorClass::Transient, "{what}");
            assert_eq!(err.class().exit_code(), 2, "{what}");
        }

        #[tokio::test]
        async fn the_same_tampered_tile_is_a_tile_read_in_every_path() {
            // The genesis's authority pins are never checked here: nothing is sealed.
            let genesis = Genesis::new(GenesisParams {
                origin: ORIGIN.into(),
                log_keys: vec![key().public_key().clone()],
                witnesses: Vec::new(),
                k: 0,
                timestamp_authorities: ["a", "b", "c"]
                    .iter()
                    .map(|c| TimestampAuthority::single(format!("tsa-{c}"), [c.as_bytes()[0]; 32]))
                    .collect(),
                k_tsa: 3,
                bootstrap: BootstrapPhase::TimestampAuthority,
            })
            .unwrap();
            let signer = LogSigner::new(&genesis, key(), StdRng::seed_from_u64(1)).unwrap();
            let log_config = LogConfig::new(URL, ORIGIN, genesis.as_bytes()).unwrap();
            let options = Options::default();
            let mut log = MemLog::new(ORIGIN);
            log.append(genesis.as_bytes());
            for i in 1..10u8 {
                log.append(format!("entry {i}").as_bytes());
            }
            let size = log.size();
            let h = log.checkpoint_at(4);
            let s = log.checkpoint_at(size).clone();
            let s_cosigned = log_config
                .policy()
                .open(&signer.sign_checkpoint(&s).unwrap())
                .unwrap();
            let http = Tiles(RefCell::new(log.tiles_for(size).into_iter().collect()));
            let client = LogClient::new(&log_config, &options, &http, &NeverTimesOut);

            // Intact: every path succeeds.
            client
                .prove_extends(&h, &s, &mut TileSet::default())
                .await
                .unwrap();
            assert_eq!(
                client
                    .scan(&s_cosigned, &mut TileSet::default())
                    .await
                    .unwrap()
                    .alarms(),
                []
            );
            assert_eq!(
                client
                    .entries(&s, 1..3, &mut TileSet::default())
                    .await
                    .unwrap(),
                [b"entry 1".to_vec(), b"entry 2".to_vec()]
            );

            // A planning error (a range past the checkpoint) reads no bytes: `Tiles`, safety.
            let err = client
                .entries(&s, 5..size + 3, &mut TileSet::default())
                .await
                .unwrap_err();
            assert!(
                matches!(err, PublishError::Tiles(TileError::InvalidRange)),
                "{err:?}"
            );
            assert_eq!(err.class(), ErrorClass::Safety);

            // The one level-0 hash tile, which all three read, tampered.
            let hash_tile = consistency_tiles(h.size, s.size).unwrap();
            assert_eq!(hash_tile, [format!("tile/0/000.p/{size}")]);
            let bundle = format!("tile/entries/000.p/{size}");
            for (path, expected) in [
                (&hash_tile[0], TileError::InconsistentRoot),
                (&bundle, TileError::MalformedBundle),
            ] {
                let original = http.0.borrow()[path].clone();
                let mut bad = original.clone();
                if path.starts_with("tile/entries/") {
                    bad.push(0);
                } else {
                    bad[0] ^= 0x01;
                }
                http.0.borrow_mut().insert(path.clone(), bad);

                if matches!(expected, TileError::InconsistentRoot) {
                    // prove_extends reads hash tiles only.
                    let err = client
                        .prove_extends(&h, &s, &mut TileSet::default())
                        .await
                        .unwrap_err();
                    assert_tile_read(&err, &expected, &format!("prove_extends, {path}"));
                }
                let Err(err) = client.scan(&s_cosigned, &mut TileSet::default()).await else {
                    panic!("scan over {path} succeeded");
                };
                assert_tile_read(&err, &expected, &format!("scan, {path}"));
                let err = client
                    .entries(&s, 1..3, &mut TileSet::default())
                    .await
                    .unwrap_err();
                assert_tile_read(&err, &expected, &format!("entries, {path}"));

                http.0.borrow_mut().insert(path.clone(), original);
            }
        }
    }
}
