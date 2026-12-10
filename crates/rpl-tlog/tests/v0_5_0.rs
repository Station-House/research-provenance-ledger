//! Tests for v0.5.0: a seal scan's saved progress (`SealScanState`, `rpl-seal-scan-state/v1`)
//! and resuming from it (`SealScanner::state`, `resume`, `scan_tiles_from`,
//! `reverify_counted`, `latest_counted`, and `seal_for` and `first_seal_including`, which now
//! answer a `Result`).
//!
//! The core is **equivalence**: for every split point `N` of several logs, a full scan of `M`
//! and a split scan (a full scan of `N`, `state()`, the encoding, decoding, `resume` to `M`, then
//! the rest) give the same verdict on every entry after `N`, the same floor, counted sizes and
//! alarms, and the same saved state.
//!
//! The timestamp tokens are TEST-ONLY tokens signed with the fixture authorities in
//! `tests/fixtures/tsa` (`common::tsa`).

mod common;

use std::{collections::BTreeMap, fmt::Write as _};

use base64::{Engine, prelude::BASE64_STANDARD};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use rpl_tlog::{
    BootstrapPhase, Checkpoint, CosignedCheckpoint, EMPTY_HASH, Genesis, GenesisParams, Hash,
    LogBinding, LogSigner, SealAlarm, SealError, SealRecord, SealRequest, SealScanState,
    SealScanner, SealVerdict, SignatureKind, TileError, TimestampAuthority, WitnessPolicy,
    memlog::MemLog,
    rpl_sig::SigningKey,
    scan_state::{SCAN_STATE_MAGIC, scan_state_verifier},
    seal::{ScanError, seal_nudge_entry, token_hash},
    tiles::{TileSet, entry_bundles, entry_tiles},
};
use signed_note::Note;

use common::{CODE3, composite_key, rng, tsa};

const ORIGIN: &str = "resume.example/log";
/// A `genTime` base inside the fixture certificates' validity.
const T0: u64 = 1_800_000_000;
const ABC: &[(&str, u64)] = &[("a", 30), ("b", 10), ("c", 20)];

fn tsa_genesis(key: &SigningKey, origin: &str) -> Genesis {
    Genesis::new(GenesisParams {
        origin: origin.into(),
        log_keys: vec![key.public_key().clone()],
        witnesses: vec![],
        k: 0,
        timestamp_authorities: tsa::authorities(),
        k_tsa: 3,
        bootstrap: BootstrapPhase::TimestampAuthority,
    })
    .unwrap()
}

/// A log in the timestamp-authority phase (code-3 key, the fixture authorities, `k_tsa = 3`)
/// holding its genesis, with the entries kept for the tests.
struct World {
    policy: WitnessPolicy,
    signer: LogSigner<StdRng>,
    log: MemLog,
    entries: Vec<Vec<u8>>,
}

impl World {
    fn new() -> Self {
        Self::with(ORIGIN, 71)
    }

    fn with(origin: &str, seed: u8) -> Self {
        let key = composite_key(CODE3, seed);
        let genesis = tsa_genesis(&key, origin);
        let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
        let signer = LogSigner::new(&genesis, key, rng(u64::from(seed))).unwrap();
        let mut w = Self {
            policy,
            signer,
            log: MemLog::new(origin),
            entries: Vec::new(),
        };
        w.push(genesis.as_bytes());
        w
    }

    fn size(&self) -> u64 {
        self.log.size()
    }

    fn push(&mut self, entry: &[u8]) -> u64 {
        self.entries.push(entry.to_vec());
        self.log.append(entry)
    }

    fn entry(&mut self, text: &str) -> u64 {
        self.push(text.as_bytes())
    }

    fn entries(&mut self, n: usize) {
        for _ in 0..n {
            let i = self.size();
            self.entry(&format!("entry {i}"));
        }
    }

    fn cp(&self, size: u64) -> Checkpoint {
        self.log.checkpoint_at(size)
    }

    fn tokens(cp: &Checkpoint, spec: &[(&str, u64)]) -> Vec<Vec<u8>> {
        let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
        spec.iter()
            .map(|(cert, dt)| tsa::token(cert, &imprint, T0 + dt))
            .collect()
    }

    /// A signed record for `size` with tokens `spec`.
    fn record(&self, size: u64, spec: &[(&str, u64)]) -> SealRecord {
        let checkpoint = self.cp(size);
        SealRequest {
            tokens: Self::tokens(&checkpoint, spec),
            checkpoint,
        }
        .sign(&self.signer)
        .unwrap()
    }

    /// Appends a valid record for `size`, with three authorities.
    fn seal(&mut self, size: u64) -> u64 {
        let r = self.record(size, ABC);
        self.push(r.as_bytes())
    }

    /// Appends a structurally sound record for `size` with only two authorities: ignored, no
    /// alarm, the floor doesn't move.
    fn weak_seal(&mut self, size: u64) -> u64 {
        let r = self.record(size, &[("a", 1), ("b", 1)]);
        self.push(r.as_bytes())
    }

    /// Appends a record for `size` signed by a key that isn't the log's: ignored, no alarm.
    fn unsigned_seal(&mut self, size: u64) -> u64 {
        let other = LogSigner::with_binding(
            self.policy.binding().clone(),
            composite_key(CODE3, 99),
            rng(99),
        );
        let cp = self.cp(size);
        let r = SealRequest {
            tokens: Self::tokens(&cp, ABC),
            checkpoint: cp,
        }
        .sign(&other)
        .unwrap();
        self.push(r.as_bytes())
    }

    /// Appends a record signed by the log for `size` with a root that isn't the log's: alarm.
    fn inconsistent_seal(&mut self, size: u64) -> u64 {
        let cp = Checkpoint {
            root: Hash([0x5a; 32]),
            ..self.cp(size)
        };
        let tokens = Self::tokens(&cp, ABC);
        let hashes: Vec<String> = tokens
            .iter()
            .map(|t| BASE64_STANDARD.encode(token_hash(t)))
            .collect();
        let text = format!(
            "rpl-seal/v1\n{}\n{}\n{}\n{}\n{}\n",
            cp.origin,
            cp.size,
            BASE64_STANDARD.encode(cp.root.0),
            tokens.len(),
            hashes.join("\n")
        );
        let line = self
            .signer
            .sign_line(SignatureKind::SealRecord, text.as_bytes())
            .unwrap();
        let note = Note::new(text.as_bytes(), &[line]).unwrap().to_bytes();
        let r = SealRecord::from_parts(&note, &tokens).unwrap();
        self.push(r.as_bytes())
    }

    fn nudge(&mut self, floor: u64) -> u64 {
        self.push(&seal_nudge_entry(floor))
    }

    /// The log's checkpoint at `size`, signed and opened: a trusted `M`.
    fn mirror_at(&self, size: u64) -> CosignedCheckpoint {
        let note = self.signer.sign_checkpoint(&self.cp(size)).unwrap();
        self.policy.open(&note).unwrap()
    }

    fn consistency(&self, old: u64, new: u64) -> Vec<Hash> {
        if old == 0 || old >= new {
            return Vec::new();
        }
        tlog_core::consistency_proof(new, old, &self.log).unwrap()
    }

    fn tile_map(&self, size: u64) -> BTreeMap<String, Vec<u8>> {
        self.log.tiles_for(size).into_iter().collect()
    }

    fn tiles(&self, size: u64) -> TileSet {
        let mut set = TileSet::default();
        for (p, b) in self.log.tiles_for(size) {
            set.insert(p, b);
        }
        set
    }

    /// Observes entry `i` with honest proofs against a checkpoint of `size`.
    fn observe(
        &self,
        scanner: &mut SealScanner<'_>,
        size: u64,
        i: u64,
    ) -> Result<SealVerdict, SealError> {
        let entry = &self.entries[usize::try_from(i).unwrap()];
        let inclusion = self.log.inclusion_proof(i, size).unwrap();
        let root = SealRecord::from_bytes(entry).ok().and_then(|r| {
            let s = r.checkpoint().size;
            (s > 0 && s <= size).then(|| (self.cp(s).root, self.consistency(s, size)))
        });
        scanner.observe(
            i,
            entry,
            &inclusion,
            root.as_ref().map(|(r, p)| (*r, p.as_slice())),
        )
    }
}

/// The full scan of `w`'s whole log, by `observe` (every verdict) and by tiles (which agree).
struct Full<'p> {
    verdicts: Vec<SealVerdict>,
    scan: SealScanner<'p>,
}

fn full_scan(w: &World) -> Full<'_> {
    let size = w.size();
    let m = w.mirror_at(size);
    let mut scan = SealScanner::new(&w.policy, &m).unwrap();
    let verdicts = (0..size)
        .map(|i| w.observe(&mut scan, size, i).unwrap())
        .collect();
    let by_tiles = SealScanner::scan_tiles(&w.policy, &m, &w.tiles(size)).unwrap();
    assert_eq!(by_tiles.counted(), scan.counted());
    assert_eq!(by_tiles.alarms(), scan.alarms());
    assert_eq!(by_tiles.counted_at(), scan.counted_at());
    assert_eq!(by_tiles.floor(), scan.floor());
    Full { verdicts, scan }
}

/// Resumes `state` to `w`'s whole log by tiles, starting with only the tiles of the entries
/// after the saved head and fetching what the scan asks for; returns the scan and every tile
/// path it fetched. No entry bundle wholly before the saved head is ever read.
fn resume_by_tiles<'p>(
    w: &'p World,
    state: &SealScanState,
) -> Result<(SealScanner<'p>, Vec<String>), ScanError> {
    let (from, size) = (state.head().size, w.size());
    let m = w.mirror_at(size);
    let proof = w.consistency(from, size);
    let all = w.tile_map(size);
    let mut set = TileSet::default();
    let mut fetched = Vec::new();
    if from < size {
        for p in entry_tiles(from..size, size).unwrap() {
            set.insert(p.clone(), all[&p].clone());
            fetched.push(p);
        }
    }
    for _ in 0..1000 {
        match SealScanner::scan_tiles_from(&w.policy, state, &m, &proof, &set) {
            Err(ScanError::Tile(TileError::MissingTile(p))) => {
                assert!(!set.contains(&p), "asked again for {p}");
                set.insert(p.clone(), all[&p].clone());
                fetched.push(p);
            }
            other => {
                let allowed = if from < size {
                    entry_bundles(from..size, size).unwrap()
                } else {
                    Vec::new()
                };
                for p in &fetched {
                    assert!(
                        !p.starts_with("tile/entries/") || allowed.contains(p),
                        "read the old entry bundle {p}"
                    );
                }
                return other.map(|s| (s, fetched));
            }
        }
    }
    panic!("too many rounds");
}

/// The split scan at `n` of `w`'s whole log, checked against `full` on everything; `None` if
/// the prefix raised an alarm (its export is refused, which is checked).
fn split<'p>(w: &'p World, full: &Full<'_>, n: u64) -> Option<SealScanner<'p>> {
    let size = w.size();
    assert!((1..=size).contains(&n));
    // A full scan to N.
    let mn = w.mirror_at(n);
    let prefix = SealScanner::scan_tiles(&w.policy, &mn, &w.tiles(n)).unwrap();
    if !prefix.alarms().is_empty() {
        assert_eq!(
            prefix.state().unwrap_err(),
            SealError::ScanAlarmed {
                alarms: prefix.alarms().len()
            }
        );
        return None;
    }
    // state(), encoded, decoded (byte-identical round trip).
    let state = prefix.state().unwrap();
    let bytes = state.to_bytes();
    let decoded = SealScanState::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, state);
    assert_eq!(decoded.to_bytes(), bytes);
    assert_eq!(decoded.head(), mn.checkpoint());
    assert_eq!(decoded.floor(), prefix.floor());
    assert_eq!(decoded.counted_at(), prefix.counted_at());

    // Resumed to M by observe: the same verdict on every entry from N on.
    let m = w.mirror_at(size);
    let proof = w.consistency(n, size);
    let mut by_observe = SealScanner::resume(&w.policy, &decoded, &m, &proof).unwrap();
    assert_eq!(by_observe.observed(), n);
    assert_eq!(by_observe.started_at(), n);
    for i in n..size {
        let v = w.observe(&mut by_observe, size, i).unwrap();
        assert_eq!(
            v,
            full.verdicts[usize::try_from(i).unwrap()],
            "split {n}, entry {i}"
        );
    }
    // Resumed to M by tiles, reading only the new entries.
    let (by_tiles, _) = resume_by_tiles(w, &decoded).unwrap();
    for scan in [&by_observe, &by_tiles] {
        assert_eq!(scan.observed(), size);
        assert_eq!(scan.started_at(), n);
        assert_eq!(scan.floor(), full.scan.floor(), "split {n}");
        assert_eq!(scan.counted_at(), full.scan.counted_at(), "split {n}");
        assert_eq!(scan.latest_counted(), full.scan.latest_counted());
        // The prefix had none, so every alarm of the full scan is after N.
        assert_eq!(scan.alarms(), full.scan.alarms(), "split {n}");
        let after: Vec<_> = full
            .scan
            .counted()
            .iter()
            .filter(|c| c.leaf_index() >= n)
            .cloned()
            .collect();
        assert_eq!(scan.counted(), after.as_slice());
        match full.scan.state() {
            Ok(f) => assert_eq!(scan.state().unwrap().to_bytes(), f.to_bytes()),
            Err(e) => assert_eq!(scan.state().unwrap_err(), e),
        }
        check_lookups(w, full, scan, n);
    }
    Some(by_tiles)
}

/// `seal_for`, `first_seal_including` and `reverify_counted` on a scanner resumed at `n`.
fn check_lookups(w: &World, full: &Full<'_>, scan: &SealScanner<'_>, n: u64) {
    let size = w.size();
    for (&s, &leaf) in full.scan.counted_at() {
        let held = full.scan.seal_for(s).unwrap().unwrap();
        if leaf >= n {
            assert_eq!(scan.seal_for(s).unwrap(), Some(held));
        } else {
            assert_eq!(
                scan.seal_for(s).unwrap_err(),
                SealError::CountedBeforeResume {
                    size: s,
                    leaf_index: leaf
                }
            );
            // Re-verified from its entry, it is the full scan's seal.
            let entry = &w.entries[usize::try_from(leaf).unwrap()];
            let inclusion = w.log.inclusion_proof(leaf, size).unwrap();
            let consistency = w.consistency(s, size);
            assert_eq!(
                &scan
                    .reverify_counted(leaf, entry, &inclusion, &consistency)
                    .unwrap(),
                held
            );
        }
    }
    for s in 0..=size {
        if !full.scan.counted_at().contains_key(&s) {
            assert_eq!(scan.seal_for(s).unwrap(), None);
        }
    }
    for i in 0..size {
        match full.scan.first_seal_including(i).unwrap() {
            None => assert_eq!(scan.first_seal_including(i).unwrap(), None),
            Some(seal) if seal.leaf_index() >= n => {
                assert_eq!(scan.first_seal_including(i).unwrap(), Some(seal));
            }
            Some(seal) => assert_eq!(
                scan.first_seal_including(i).unwrap_err(),
                SealError::CountedBeforeResume {
                    size: seal.checkpoint().size,
                    leaf_index: seal.leaf_index()
                }
            ),
        }
    }
}

/// Every split point of `w`'s log; returns the number of splits that exported a state.
fn every_split(w: &World) -> usize {
    let full = full_scan(w);
    (1..=w.size())
        .filter(|&n| split(w, &full, n).is_some())
        .count()
}

/// A log with no alarm: records, an ignored one, a nudge, an unsigned one.
fn clean_log() -> World {
    let mut w = World::new();
    w.entries(3);
    w.seal(3);
    w.entries(2);
    w.weak_seal(5);
    w.nudge(3);
    let s = w.size();
    w.seal(s);
    w.unsigned_seal(4);
    w.entries(1);
    let s = w.size();
    w.seal(s);
    w.entry("cover");
    w
}

// =========================================================================
// Equivalence
// =========================================================================

#[test]
fn every_split_of_a_clean_log_is_equivalent() {
    let w = clean_log();
    let full = full_scan(&w);
    assert_eq!(full.scan.alarms(), []);
    assert_eq!(full.scan.counted().len(), 3);
    assert_eq!(every_split(&w), usize::try_from(w.size()).unwrap());
}

#[test]
fn records_before_and_after_the_split() {
    let mut w = World::new();
    w.entries(2);
    let r1 = w.seal(2);
    w.entries(2);
    let r2 = w.seal(5);
    w.entry("cover");
    let full = full_scan(&w);
    let scan = split(&w, &full, r1 + 2).unwrap();
    assert_eq!(scan.counted_at(), &BTreeMap::from([(2, r1), (5, r2)]));
    assert_eq!(scan.counted().len(), 1);
    assert_eq!(scan.counted()[0].leaf_index(), r2);
    assert_eq!(scan.latest_counted(), Some((5, r2)));
}

#[test]
fn a_record_exactly_at_the_split() {
    let mut w = World::new();
    w.entries(2);
    let r = w.seal(3);
    w.entry("cover");
    let full = full_scan(&w);
    // The record is the last entry the saved scan read...
    let before = split(&w, &full, r + 1).unwrap();
    assert_eq!(before.counted(), []);
    assert_eq!(before.latest_counted(), Some((3, r)));
    // ...or the first one the resumed scan reads.
    let after = split(&w, &full, r).unwrap();
    assert_eq!(after.counted().len(), 1);
    assert_eq!(after.counted()[0].leaf_index(), r);
}

#[test]
fn a_duplicate_after_the_split_alarms_with_the_old_counted_at() {
    let mut w = World::new();
    w.entries(3);
    let twin = w.seal(3);
    w.entries(2);
    let n = w.size();
    let dup = {
        let r = w.record(3, &[("a", 500), ("b", 500), ("c", 500)]);
        w.push(r.as_bytes())
    };
    w.entry("cover");
    let full = full_scan(&w);
    let scan = split(&w, &full, n).unwrap();
    assert_eq!(
        scan.alarms(),
        [SealAlarm::DuplicateSize {
            leaf_index: dup,
            checkpoint: w.cp(3),
            counted_at: twin,
        }]
    );
    assert_eq!(
        scan.state().unwrap_err(),
        SealError::ScanAlarmed { alarms: 1 }
    );
}

#[test]
fn a_non_increasing_record_after_the_split_alarms() {
    let mut w = World::new();
    w.entries(4);
    w.seal(5);
    let n = w.size();
    let low = w.seal(4);
    w.entry("cover");
    let full = full_scan(&w);
    let scan = split(&w, &full, n).unwrap();
    assert_eq!(
        scan.alarms(),
        [SealAlarm::NonIncreasing {
            leaf_index: low,
            checkpoint: w.cp(4),
            floor: 5,
        }]
    );
}

#[test]
fn an_inconsistent_root_after_the_split_alarms_on_the_new_heads_roots() {
    let mut w = World::new();
    w.entries(3);
    w.seal(4);
    let n = w.size();
    let bad = w.inconsistent_seal(5);
    w.entry("cover");
    let full = full_scan(&w);
    let scan = split(&w, &full, n).unwrap();
    assert!(matches!(
        scan.alarms(),
        [SealAlarm::InconsistentRoot { leaf_index, .. }] if *leaf_index == bad
    ));
}

#[test]
fn insufficient_tokens_and_a_nudge_after_the_split_change_nothing() {
    let mut w = World::new();
    w.entries(3);
    let first = w.seal(3);
    let n = w.size();
    let weak = w.weak_seal(4);
    let nudge = w.nudge(3);
    let good = w.seal(4);
    w.entry("cover");
    let full = full_scan(&w);
    let v = |i: u64| full.verdicts[usize::try_from(i).unwrap()].clone();
    assert_eq!(
        v(weak),
        SealVerdict::Ignored(SealError::InsufficientAuthorities { have: 2, need: 3 })
    );
    assert_eq!(v(nudge), SealVerdict::NotASealRecord);
    let scan = split(&w, &full, n).unwrap();
    assert_eq!(scan.counted_at(), &BTreeMap::from([(3, first), (4, good)]));
    assert_eq!(scan.alarms(), []);
}

#[test]
fn a_split_at_the_genesis_alone() {
    let w = clean_log();
    let full = full_scan(&w);
    let scan = split(&w, &full, 1).unwrap();
    assert_eq!(scan.counted(), full.scan.counted());
}

#[test]
fn resuming_at_the_same_size_reads_nothing() {
    let w = clean_log();
    let full = full_scan(&w);
    let size = w.size();
    let scan = split(&w, &full, size).unwrap();
    assert_eq!(scan.counted(), []);
    let (_, fetched) = resume_by_tiles(&w, &full.scan.state().unwrap()).unwrap();
    assert_eq!(fetched, Vec::<String>::new());
}

#[test]
fn a_state_of_an_empty_tree_resumes_from_the_genesis() {
    let w = clean_log();
    let full = full_scan(&w);
    let empty = w.mirror_at(0);
    let scan = SealScanner::scan_tiles(&w.policy, &empty, &TileSet::default()).unwrap();
    let state = scan.state().unwrap();
    assert_eq!(state.head().size, 0);
    let decoded = SealScanState::from_bytes(&state.to_bytes()).unwrap();
    let (resumed, _) = resume_by_tiles(&w, &decoded).unwrap();
    assert_eq!(resumed.counted(), full.scan.counted());
    assert_eq!(
        resumed.state().unwrap().to_bytes(),
        full.scan.state().unwrap().to_bytes()
    );
    // Same origin, another genesis: refused as another log's before any entry is read.
    let other = World::with(ORIGIN, 72);
    let m = other.mirror_at(other.size());
    assert_eq!(
        SealScanner::resume(&other.policy, &decoded, &m, &[]).unwrap_err(),
        SealError::ScanStateMismatch("log")
    );
}

#[test]
fn a_resumed_scan_reads_only_the_new_entry_bundles() {
    // Over two full bundles, so the old ones are distinct tiles.
    let mut w = World::new();
    w.entries(300);
    w.seal(300);
    w.entries(260);
    let n = w.size();
    w.entries(5);
    let s = w.size();
    let last = w.seal(s);
    w.entry("cover");
    let size = w.size();
    let full = full_scan(&w);
    let prefix = SealScanner::scan_tiles(&w.policy, &w.mirror_at(n), &w.tiles(n)).unwrap();
    let (scan, fetched) = resume_by_tiles(&w, &prefix.state().unwrap()).unwrap();
    let bundles: Vec<&String> = fetched
        .iter()
        .filter(|p| p.starts_with("tile/entries/"))
        .collect();
    assert_eq!(
        bundles,
        entry_bundles(n..size, size)
            .unwrap()
            .iter()
            .collect::<Vec<_>>()
    );
    assert!(bundles.len() < entry_bundles(0..size, size).unwrap().len());
    assert_eq!(scan.counted_at(), full.scan.counted_at());
    assert_eq!(scan.counted()[0].leaf_index(), last);
}

/// Random logs (fixed seeds): every split point.
#[test]
fn random_logs_every_split() {
    let (mut counted, mut alarms) = (0, 0);
    for seed in 0..3u64 {
        let mut r = StdRng::seed_from_u64(seed);
        let mut w = World::new();
        let mut floor = 0;
        for _ in 0..22 {
            let size = w.size();
            match r.random_range(0..100u32) {
                0..55 => {
                    w.entry(&format!("entry {size}"));
                }
                55..72 => {
                    w.seal(size);
                    floor = size;
                }
                72..78 => {
                    // Any earlier size: a duplicate or non-increasing record, or a new one.
                    let s = r.random_range(1..=size);
                    w.seal(s);
                    floor = floor.max(s);
                }
                78..88 => {
                    let s = r.random_range(1..=size);
                    w.weak_seal(s);
                }
                88..94 => {
                    w.nudge(floor);
                }
                _ => {
                    let s = r.random_range(1..=size);
                    w.unsigned_seal(s);
                }
            }
        }
        w.entry("cover");
        let full = full_scan(&w);
        counted += full.scan.counted().len();
        alarms += full.scan.alarms().len();
        let exported = every_split(&w);
        assert!(exported >= 1, "seed {seed}");
    }
    // The logs exercise both sides.
    assert!(counted >= 3, "{counted} counted");
    assert!(alarms >= 1, "{alarms} alarms");
}

// =========================================================================
// Refusals
// =========================================================================

#[test]
fn a_state_from_another_genesis_is_refused() {
    let w = clean_log();
    let state = full_scan(&w).scan.state().unwrap();
    // Another origin, and the same origin under another genesis (another key).
    for other in [
        World::with("other.example/log", 71),
        World::with(ORIGIN, 72),
    ] {
        let mut other = other;
        other.entries(30);
        let m = other.mirror_at(other.size());
        assert_eq!(
            SealScanner::resume(&other.policy, &state, &m, &[]).unwrap_err(),
            SealError::ScanStateMismatch("log")
        );
        assert!(matches!(
            SealScanner::scan_tiles_from(
                &other.policy,
                &state,
                &m,
                &[],
                &other.tiles(other.size())
            )
            .unwrap_err(),
            ScanError::Seal(SealError::ScanStateMismatch("log"))
        ));
    }
}

#[test]
fn a_state_from_another_verifier_is_refused() {
    let w = clean_log();
    let state = full_scan(&w).scan.state().unwrap();
    assert_eq!(state.verifier(), scan_state_verifier());
    let text = String::from_utf8(state.to_bytes()).unwrap();
    let other = text.replacen(&scan_state_verifier(), "rpl-tlog/0.4.2 rpl-tsa/0.1.0", 1);
    let other = SealScanState::from_bytes(other.as_bytes()).unwrap();
    let size = w.size();
    assert_eq!(
        SealScanner::resume(&w.policy, &other, &w.mirror_at(size), &[]).unwrap_err(),
        SealError::ScanStateMismatch("verifier")
    );
}

#[test]
fn a_fork_or_a_rollback_is_a_distinct_error() {
    let w = clean_log();
    let n = w.size() - 2;
    let prefix = SealScanner::scan_tiles(&w.policy, &w.mirror_at(n), &w.tiles(n)).unwrap();
    let state = prefix.state().unwrap();
    let saved = Box::new(w.cp(n));
    let inconsistent = |new: Checkpoint| SealError::ResumeInconsistent {
        saved: saved.clone(),
        new: Box::new(new),
    };

    // A fork: the same entries but entry 1 rewritten, longer than the saved head. Its own
    // consistency proof from N proves its own root at N, not the saved one.
    let mut fork_log = MemLog::new(ORIGIN);
    for (i, e) in w.entries.iter().enumerate() {
        fork_log.append(if i == 1 { b"rewritten" } else { e });
    }
    fork_log.append(b"more");
    let fork_m = {
        let note = w.signer.sign_checkpoint(&fork_log.checkpoint()).unwrap();
        w.policy.open(&note).unwrap()
    };
    let fork_proof = tlog_core::consistency_proof(fork_log.size(), n, &fork_log).unwrap();
    assert_eq!(
        SealScanner::resume(&w.policy, &state, &fork_m, &fork_proof).unwrap_err(),
        inconsistent(fork_log.checkpoint())
    );
    let mut fork_tiles = TileSet::default();
    for (p, b) in fork_log.tiles_for(fork_log.size()) {
        fork_tiles.insert(p, b);
    }
    assert!(matches!(
        SealScanner::scan_tiles_from(&w.policy, &state, &fork_m, &fork_proof, &fork_tiles)
            .unwrap_err(),
        ScanError::Seal(SealError::ResumeInconsistent { .. })
    ));

    // A fork in place: the same size, another root.
    let in_place = fork_log.truncated(n);
    let in_place_m = w
        .policy
        .open(&w.signer.sign_checkpoint(&in_place.checkpoint()).unwrap())
        .unwrap();
    assert_eq!(
        SealScanner::resume(&w.policy, &state, &in_place_m, &[]).unwrap_err(),
        inconsistent(in_place.checkpoint())
    );

    // A rollback: a smaller checkpoint of the same log.
    assert_eq!(
        SealScanner::resume(&w.policy, &state, &w.mirror_at(n - 1), &[]).unwrap_err(),
        inconsistent(w.cp(n - 1))
    );

    // A missing or wrong proof is the same error (it proves nothing).
    let size = w.size();
    assert_eq!(
        SealScanner::resume(&w.policy, &state, &w.mirror_at(size), &[]).unwrap_err(),
        inconsistent(w.cp(size))
    );
    let mut wrong = w.consistency(n, size);
    wrong[0].0[0] ^= 1;
    assert_eq!(
        SealScanner::resume(&w.policy, &state, &w.mirror_at(size), &wrong).unwrap_err(),
        inconsistent(w.cp(size))
    );
    // And the honest proof resumes.
    assert!(
        SealScanner::resume(
            &w.policy,
            &state,
            &w.mirror_at(size),
            &w.consistency(n, size)
        )
        .is_ok()
    );
}

#[test]
fn export_is_refused_after_an_alarm_or_before_the_scan_is_complete() {
    let mut w = World::new();
    w.entries(3);
    w.seal(3);
    w.seal(2);
    w.entry("cover");
    let size = w.size();
    let scan = SealScanner::scan_tiles(&w.policy, &w.mirror_at(size), &w.tiles(size)).unwrap();
    assert_eq!(scan.alarms().len(), 1);
    assert_eq!(
        scan.state().unwrap_err(),
        SealError::ScanAlarmed { alarms: 1 }
    );

    let w = clean_log();
    let size = w.size();
    let m = w.mirror_at(size);
    let mut scanner = SealScanner::new(&w.policy, &m).unwrap();
    assert_eq!(
        scanner.state().unwrap_err(),
        SealError::ScanIncomplete { observed: 0, size }
    );
    for i in 0..3 {
        w.observe(&mut scanner, size, i).unwrap();
    }
    assert_eq!(
        scanner.state().unwrap_err(),
        SealError::ScanIncomplete { observed: 3, size }
    );
    for i in 3..size {
        w.observe(&mut scanner, size, i).unwrap();
    }
    assert!(scanner.state().is_ok());
}

#[test]
fn a_resumed_observe_starts_at_the_saved_head() {
    let w = clean_log();
    let n = 5;
    let state = SealScanner::scan_tiles(&w.policy, &w.mirror_at(n), &w.tiles(n))
        .unwrap()
        .state()
        .unwrap();
    let size = w.size();
    let m = w.mirror_at(size);
    let mut scanner = SealScanner::resume(&w.policy, &state, &m, &w.consistency(n, size)).unwrap();
    for i in [0, n - 1, n + 1] {
        assert_eq!(
            w.observe(&mut scanner, size, i).unwrap_err(),
            SealError::OutOfOrder {
                leaf_index: i,
                expected: n
            }
        );
    }
    w.observe(&mut scanner, size, n).unwrap();
    assert_eq!(scanner.observed(), n + 1);
}

#[test]
fn reverify_counted_refuses_what_the_scan_did_not_count() {
    let mut w = World::new();
    w.entries(3);
    let first = w.seal(3);
    let weak = w.weak_seal(4);
    let dup_index = {
        let r = w.record(3, &[("a", 9), ("b", 9), ("c", 9)]);
        w.push(r.as_bytes())
    };
    w.entry("cover");
    let size = w.size();
    let scan = SealScanner::scan_tiles(&w.policy, &w.mirror_at(size), &w.tiles(size)).unwrap();
    let proof = |i: u64| w.log.inclusion_proof(i, size).unwrap();
    let entry = |i: u64| w.entries[usize::try_from(i).unwrap()].clone();
    // The counted one re-verifies on a full scan too.
    let seal = scan
        .reverify_counted(first, &entry(first), &proof(first), &w.consistency(3, size))
        .unwrap();
    assert_eq!(Some(&seal), scan.seal_for(3).unwrap());
    // The duplicate: valid, but not the one counted for its size.
    assert_eq!(
        scan.reverify_counted(
            dup_index,
            &entry(dup_index),
            &proof(dup_index),
            &w.consistency(3, size)
        )
        .unwrap_err(),
        SealError::NotCounted {
            size: 3,
            leaf_index: dup_index
        }
    );
    // An ignored one.
    assert_eq!(
        scan.reverify_counted(weak, &entry(weak), &proof(weak), &w.consistency(4, size))
            .unwrap_err(),
        SealError::NotCounted {
            size: 4,
            leaf_index: weak
        }
    );
    // Not a record, a wrong inclusion proof, a wrong consistency proof.
    assert!(matches!(
        scan.reverify_counted(1, &entry(1), &proof(1), &[])
            .unwrap_err(),
        SealError::Malformed(_)
    ));
    assert_eq!(
        scan.reverify_counted(first, &entry(first), &proof(1), &w.consistency(3, size))
            .unwrap_err(),
        SealError::InvalidInclusion
    );
    assert_eq!(
        scan.reverify_counted(first, &entry(first), &proof(first), &[])
            .unwrap_err(),
        SealError::InconsistentRoot
    );
}

// =========================================================================
// The encoding
// =========================================================================

#[test]
fn the_encoding() {
    let w = clean_log();
    let full = full_scan(&w);
    let state = full.scan.state().unwrap();
    let b = w.policy.binding();
    let mut expected = format!(
        "rpl-seal-scan-state/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        scan_state_verifier(),
        BASE64_STANDARD.encode(w.policy.policy_digest().0),
        BASE64_STANDARD.encode(b.ctx_prefix()),
        BASE64_STANDARD.encode(b.key_id_domain()),
        ORIGIN,
        BASE64_STANDARD.encode(b.genesis_pin().0),
        w.size(),
        BASE64_STANDARD.encode(w.cp(w.size()).root.0),
        full.scan.floor(),
        full.scan.counted_at().len(),
    );
    for (s, i) in full.scan.counted_at() {
        writeln!(expected, "{s} {i}").unwrap();
    }
    assert_eq!(String::from_utf8(state.to_bytes()).unwrap(), expected);
    assert!(state.to_bytes().starts_with(SCAN_STATE_MAGIC));
    assert_eq!(state.binding(), w.policy.binding());
    assert_eq!(state.policy().0, w.policy.policy_digest().0);
    assert_eq!(
        scan_state_verifier(),
        format!(
            "rpl-tlog/{} rpl-tsa/{}",
            env!("CARGO_PKG_VERSION"),
            rpl_tlog::rpl_tsa::VERSION
        )
    );
}

/// The lines of a valid state's encoding, to tamper with.
fn lines_of(state: &SealScanState) -> Vec<String> {
    String::from_utf8(state.to_bytes())
        .unwrap()
        .split_inclusive('\n')
        .map(str::to_owned)
        .collect()
}

fn refused(bytes: &[u8]) -> &'static str {
    match SealScanState::from_bytes(bytes) {
        Err(SealError::MalformedScanState(what)) => what,
        other => panic!("{:?}: {other:?}", String::from_utf8_lossy(bytes)),
    }
}

/// A state with lines `l` replaced as `edit` says.
fn edited(lines: &[String], edit: impl Fn(&mut Vec<String>)) -> Vec<u8> {
    let mut l = lines.to_vec();
    edit(&mut l);
    l.concat().into_bytes()
}

#[test]
fn inconsistent_states_are_refused() {
    let mut w = World::new();
    w.entries(3);
    w.seal(3);
    w.entries(2);
    w.seal(6);
    w.entry("cover");
    let state = full_scan(&w).scan.state().unwrap();
    let lines = lines_of(&state);
    // Lines: 0 magic, 1 verifier, 2 policy, 3 ctx, 4 domain, 5 origin, 6 pin, 7 size, 8 root,
    // 9 floor, 10 count, 11.. counted.
    assert_eq!(lines[7], "9\n");
    assert_eq!(lines[9], "6\n");
    assert_eq!(lines[10], "2\n");
    assert_eq!(lines[11], "3 4\n");
    assert_eq!(lines[12], "6 7\n");
    assert_eq!(
        SealScanState::from_bytes(&lines.concat().into_bytes()).unwrap(),
        state
    );

    let set = |i: usize, v: &'static str| move |l: &mut Vec<String>| l[i] = v.to_owned();
    for (bytes, why) in [
        // Counted sizes not strictly increasing.
        (
            edited(&lines, set(12, "3 7\n")),
            "counted sizes not strictly increasing",
        ),
        (
            edited(&lines, set(12, "2 7\n")),
            "counted sizes not strictly increasing",
        ),
        // Leaf indices not strictly increasing.
        (
            edited(&lines, set(12, "4 4\n")),
            "counted leaf indices not strictly increasing",
        ),
        (
            edited(&lines, set(12, "6 3\n")),
            "a counted seal outside 1 <= size <= leaf index < head size",
        ),
        // Out of 1 ≤ size ≤ leaf index < head size.
        (
            edited(&lines, set(11, "0 4\n")),
            "a counted seal outside 1 <= size <= leaf index < head size",
        ),
        (
            edited(&lines, set(11, "5 4\n")),
            "a counted seal outside 1 <= size <= leaf index < head size",
        ),
        (
            edited(&lines, set(12, "6 9\n")),
            "a counted seal outside 1 <= size <= leaf index < head size",
        ),
        (
            edited(&lines, set(7, "7\n")),
            "a counted seal outside 1 <= size <= leaf index < head size",
        ),
        // The floor isn't the largest counted size.
        (
            edited(&lines, set(9, "5\n")),
            "the floor isn't the largest counted size",
        ),
        (
            edited(&lines, set(9, "7\n")),
            "the floor isn't the largest counted size",
        ),
        (
            edited(&lines, |l| {
                l[10] = "0\n".into();
                l.truncate(11);
            }),
            "the floor isn't the largest counted size",
        ),
        (
            edited(&lines, |l| {
                l[9] = "0\n".into();
                l[10] = "0\n".into();
                l.truncate(11);
            }),
            "ok",
        ),
        // Trailing bytes.
        (edited(&lines, |l| l.push("x".into())), "trailing bytes"),
        (edited(&lines, |l| l.push("\n".into())), "trailing bytes"),
        (edited(&lines, |l| l.push("7 8\n".into())), "trailing bytes"),
        // An empty head must have the empty tree's root.
        (
            edited(&lines, |l| {
                l[7] = "0\n".into();
                l[9] = "0\n".into();
                l[10] = "0\n".into();
                l.truncate(11);
            }),
            "an empty head with a root other than the empty tree's",
        ),
    ] {
        if why == "ok" {
            assert!(SealScanState::from_bytes(&bytes).is_ok());
        } else {
            assert_eq!(
                refused(&bytes),
                why,
                "{:?}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }
}

#[test]
fn an_empty_head_with_the_empty_root_parses() {
    let (lines, _) = clean_lines();
    let empty = edited(&lines, |l| {
        l[7] = "0\n".into();
        l[8] = format!("{}\n", BASE64_STANDARD.encode(EMPTY_HASH.0));
        l[9] = "0\n".into();
        l[10] = "0\n".into();
        l.truncate(11);
    });
    assert_eq!(SealScanState::from_bytes(&empty).unwrap().head().size, 0);
}

/// The lines and bytes of the clean log's full scan's state.
fn clean_lines() -> (Vec<String>, Vec<u8>) {
    let w = clean_log();
    let state = full_scan(&w).scan.state().unwrap();
    (lines_of(&state), state.to_bytes())
}

fn check_refused(cases: Vec<(Vec<u8>, &str)>) {
    for (bytes, why) in cases {
        assert_eq!(
            refused(&bytes),
            why,
            "{:?}",
            String::from_utf8_lossy(&bytes)
        );
    }
}

#[test]
fn non_canonical_headers_are_refused() {
    let (lines, bytes) = clean_lines();
    let ctx = lines[3].trim_end();
    let b64 = |b: &[u8]| format!("{}\n", BASE64_STANDARD.encode(b));
    check_refused(vec![
        (Vec::new(), "magic"),
        (b"rpl-seal-scan-state/v2\n".to_vec(), "magic"),
        (bytes[..SCAN_STATE_MAGIC.len()].to_vec(), "verifier"),
        (edited(&lines, |l| l[1] = "\n".into()), "verifier"),
        (edited(&lines, |l| l[1] = format!(" {}", l[1])), "verifier"),
        (
            edited(&lines, |l| l[1] = l[1].replace('\n', " \n")),
            "verifier",
        ),
        (edited(&lines, |l| l[1] = "rpl-tlög\n".into()), "verifier"),
        (edited(&lines, |l| l[1] = "rpl\ttlog\n".into()), "verifier"),
        (
            edited(&lines, |l| l[1] = format!("{}\n", "x".repeat(129))),
            "verifier",
        ),
        (edited(&lines, |l| l[3] = "\n".into()), "context prefix"),
        (
            edited(&lines, |l| l[3] = format!("{}\n", &ctx[..ctx.len() - 1])),
            "context prefix",
        ),
        (edited(&lines, |l| l[3] = b64(b"no-slash")), "binding"),
        (edited(&lines, |l| l[4] = b64(b"a\0b")), "binding"),
        (edited(&lines, |l| l[5] = "bad origin\n".into()), "binding"),
        (edited(&lines, |l| l[5] = "\n".into()), "binding"),
        (edited(&lines, |l| l[6] = "AAAA\n".into()), "genesis pin"),
    ]);
}

#[test]
fn non_canonical_numbers_are_refused() {
    let (lines, bytes) = clean_lines();
    let n = lines.len();
    // A non-canonical base64 of the same root: an unused bit of the last character flipped.
    let noncanonical_root = {
        let mut r = lines[8].trim_end().to_owned().into_bytes();
        let last = r.len() - 2; // before the padding '='
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let pos = alphabet.iter().position(|&c| c == r[last]).unwrap();
        r[last] = alphabet[pos ^ 1];
        format!("{}\n", String::from_utf8(r).unwrap())
    };
    let cap = 1 + lines[11..].concat().len() / 4;
    check_refused(vec![
        (edited(&lines, |l| l[7] = format!("0{}", l[7])), "head size"),
        (edited(&lines, |l| l[7] = format!("+{}", l[7])), "head size"),
        (
            edited(&lines, |l| l[7] = l[7].replace('\n', "\r\n")),
            "head size",
        ),
        (
            edited(&lines, |l| l[8].clone_from(&noncanonical_root)),
            "head root",
        ),
        (edited(&lines, |l| l[9] = format!("0{}", l[9])), "floor"),
        (edited(&lines, |l| l[9] = " 0\n".into()), "floor"),
        (edited(&lines, |l| l[10] = format!("0{}", l[10])), "count"),
        (
            edited(&lines, |l| l[10] = "18446744073709551615\n".into()),
            "count",
        ),
        (
            edited(&lines, |l| l[10] = "99999999999999999999\n".into()),
            "count",
        ),
        // More than the rest can hold.
        (edited(&lines, |l| l[10] = format!("{cap}\n")), "count"),
        // One more than there are lines: refused by the cap here.
        (
            edited(&lines, |l| l[10] = format!("{}\n", n - 11 + 1)),
            "count",
        ),
        // A line missing with a count the rest could hold.
        (
            edited(&lines, |l| {
                l[10] = "1\n".into();
                l[11] = "13 4".into();
                l.truncate(12);
            }),
            "counted seal",
        ),
        (
            edited(&lines, |l| l[11] = l[11].replace(' ', "  ")),
            "counted seal",
        ),
        (
            edited(&lines, |l| l[11] = l[11].replace(' ', "\t")),
            "counted seal",
        ),
        (
            edited(&lines, |l| l[11] = format!("0{}", l[11])),
            "counted seal",
        ),
        (
            edited(&lines, |l| l[11] = l[11].replace(' ', " 0")),
            "counted seal",
        ),
        (
            edited(&lines, |l| l[11] = l[11].replace('\n', " \n")),
            "counted seal",
        ),
        (
            edited(&lines, |l| l[11] = l[11].replace('\n', "\r\n")),
            "counted seal",
        ),
        // The last line without its newline.
        (bytes[..bytes.len() - 1].to_vec(), "counted seal"),
    ]);
}

#[test]
fn a_count_is_capped_by_the_input_before_anything_is_allocated() {
    let w = clean_log();
    let state = full_scan(&w).scan.state().unwrap();
    let lines = lines_of(&state);
    // A huge count with a short input: refused at the count, not after allocating.
    let mut huge = lines[..10].concat();
    huge.push_str("4611686018427387903\n");
    huge.push_str("1 1\n");
    assert_eq!(refused(huge.as_bytes()), "count");
}

// =========================================================================
// Review fixes: chained resumes, every refusal of `resume`, the policy digest, `scan_tiles_to`
// and `state_at`, and the export refusals
// =========================================================================

/// The state of a scan of `w`'s log from leaf 0 to `n`.
fn state_at_size(w: &World, n: u64) -> SealScanState {
    SealScanner::scan_tiles(&w.policy, &w.mirror_at(n), &w.tiles(n))
        .unwrap()
        .state()
        .unwrap()
}

/// `w`'s policy rebuilt from its parts with `authorities` and `k_tsa` (the same binding and
/// log key).
fn policy_with(w: &World, authorities: &[TimestampAuthority], k_tsa: u16) -> WitnessPolicy {
    WitnessPolicy::from_parts(
        w.policy.binding().clone(),
        &[composite_key(CODE3, 71).public_key().clone()],
        &[],
        0,
        authorities,
        k_tsa,
        BootstrapPhase::TimestampAuthority,
    )
    .unwrap()
    .with_tsa_pin_kind(rpl_tlog::TsaPinKind::IssuingCa)
}

/// The fixture authorities with `tsa-d`'s second pin (`d2`) distrusted.
fn without_d2() -> Vec<TimestampAuthority> {
    let mut a = tsa::authorities();
    a[3].pins.truncate(1);
    a
}

/// A state's encoding with line `i` replaced by `with`.
fn with_state_line(state: &SealScanState, i: usize, with: &str) -> SealScanState {
    let lines = lines_of(state);
    SealScanState::from_bytes(&edited(&lines, |l| l[i] = format!("{with}\n"))).unwrap()
}

#[test]
fn chained_resumes_are_equivalent_to_a_full_scan() {
    let mut w = World::new();
    w.entries(2);
    w.seal(3);
    w.entries(3);
    let n1 = w.size();
    w.seal(5);
    w.weak_seal(6);
    w.entries(2);
    let n2 = w.size();
    w.nudge(5);
    let s = w.size();
    w.seal(s);
    w.entry("cover");
    let full = full_scan(&w);
    let size = w.size();
    assert_eq!(full.scan.counted().len(), 3);
    // 0 -> N1 -> N2 -> M, each hop by tiles against its own head, every state round-tripped.
    let mut state = state_at_size(&w, n1);
    for (from, to) in [(n1, n2), (n2, size)] {
        let bytes = state.to_bytes();
        state = SealScanState::from_bytes(&bytes).unwrap();
        assert_eq!(state.to_bytes(), bytes);
        let hop = SealScanner::scan_tiles_from(
            &w.policy,
            &state,
            &w.mirror_at(to),
            &w.consistency(from, to),
            &w.tiles(to),
        )
        .unwrap();
        assert_eq!(hop.started_at(), from);
        assert_eq!(hop.alarms(), []);
        state = hop.state().unwrap();
        assert_eq!(state.to_bytes(), state_at_size(&w, to).to_bytes());
    }
    assert_eq!(state.to_bytes(), full.scan.state().unwrap().to_bytes());
    // And by observe, hop by hop: the full scan's verdict on every entry.
    let mut state = state_at_size(&w, n1);
    for (from, to) in [(n1, n2), (n2, size)] {
        let m = w.mirror_at(to);
        let mut hop = SealScanner::resume(&w.policy, &state, &m, &w.consistency(from, to)).unwrap();
        for i in from..to {
            let v = w.observe(&mut hop, to, i).unwrap();
            // A record's verdict reads only roots at sizes up to its index: the same under
            // any head that covers it.
            assert_eq!(v, full.verdicts[usize::try_from(i).unwrap()], "entry {i}");
        }
        state = hop.state().unwrap();
    }
    assert_eq!(state.to_bytes(), full.scan.state().unwrap().to_bytes());
}

#[test]
fn resume_refuses_another_phase_or_another_logs_checkpoint() {
    let w = clean_log();
    let n = 5;
    let state = state_at_size(&w, n);
    let size = w.size();
    let proof = w.consistency(n, size);
    // The same binding and key in the unattested phase: no seal scan there.
    let unattested = WitnessPolicy::from_parts(
        w.policy.binding().clone(),
        &[composite_key(CODE3, 71).public_key().clone()],
        &[],
        0,
        &[],
        0,
        BootstrapPhase::Unattested,
    )
    .unwrap();
    let note = w.signer.sign_checkpoint(&w.cp(size)).unwrap();
    let m = unattested.open(&note).unwrap();
    assert_eq!(
        SealScanner::resume(&unattested, &state, &m, &proof).unwrap_err(),
        SealError::NotTimestampAuthorityPhase
    );
    // Another log's checkpoint under this log's policy.
    let mut other = World::with("other.example/log", 71);
    other.entries(10);
    assert_eq!(
        SealScanner::resume(&w.policy, &state, &other.mirror_at(other.size()), &proof).unwrap_err(),
        SealError::BindingMismatch
    );
}

#[test]
fn resume_refuses_a_state_of_another_context_prefix_or_key_id_domain() {
    let w = clean_log();
    let n = 5;
    let state = state_at_size(&w, n);
    let size = w.size();
    let m = w.mirror_at(size);
    let proof = w.consistency(n, size);
    let b64 = |b: &[u8]| BASE64_STANDARD.encode(b);
    for (line, value) in [(3, b64(b"other-tenant/")), (4, b64(b"other-key-id-domain"))] {
        let other = with_state_line(&state, line, &value);
        assert_ne!(other.binding(), w.policy.binding());
        assert_eq!(
            SealScanner::resume(&w.policy, &other, &m, &proof).unwrap_err(),
            SealError::ScanStateMismatch("log"),
            "line {line}"
        );
    }
    // The untouched state resumes.
    SealScanner::resume(&w.policy, &state, &m, &proof).unwrap();
}

#[test]
fn resume_refuses_a_non_empty_proof_where_there_is_nothing_to_prove() {
    let w = clean_log();
    let size = w.size();
    let m = w.mirror_at(size);
    let extra = w.consistency(5, size);
    assert_ne!(extra, []);
    // Equal sizes: only the empty proof.
    let state = state_at_size(&w, size);
    let inconsistent = |saved: Checkpoint| SealError::ResumeInconsistent {
        saved: Box::new(saved),
        new: Box::new(w.cp(size)),
    };
    assert_eq!(
        SealScanner::resume(&w.policy, &state, &m, &extra[..1]).unwrap_err(),
        inconsistent(w.cp(size))
    );
    SealScanner::resume(&w.policy, &state, &m, &[]).unwrap();
    // From an empty tree: only the empty proof.
    let (lines, _) = clean_lines();
    let empty = SealScanState::from_bytes(&edited(&lines, |l| {
        l[7] = "0\n".into();
        l[8] = format!("{}\n", BASE64_STANDARD.encode(EMPTY_HASH.0));
        l[9] = "0\n".into();
        l[10] = "0\n".into();
        l.truncate(11);
    }))
    .unwrap();
    assert_eq!(
        SealScanner::resume(&w.policy, &empty, &m, &extra[..1]).unwrap_err(),
        inconsistent(empty.head().clone())
    );
    SealScanner::resume(&w.policy, &empty, &m, &[]).unwrap();
}

#[test]
fn the_policy_digest_binds_every_verdict_parameter() {
    let w = World::new();
    let d = w.policy.policy_digest().0;
    // The same parameters, from the parts: the same digest.
    assert_eq!(policy_with(&w, &tsa::authorities(), 3).policy_digest().0, d);
    let mut reordered_pins = tsa::authorities();
    reordered_pins[3].pins.reverse();
    let mut reordered = tsa::authorities();
    reordered.swap(0, 1);
    let mut renamed = tsa::authorities();
    renamed[0].name = "tsa-z".into();
    // Under the genesis's pin kind, so each row below differs from it in its named parameter
    // only (the pin kind has its own row).
    let other_key = WitnessPolicy::from_parts(
        w.policy.binding().clone(),
        &[composite_key(CODE3, 72).public_key().clone()],
        &[],
        0,
        &tsa::authorities(),
        3,
        BootstrapPhase::TimestampAuthority,
    )
    .unwrap()
    .with_tsa_pin_kind(w.policy.tsa_pin_kind());
    let two_keys = WitnessPolicy::from_parts(
        w.policy.binding().clone(),
        &[
            composite_key(CODE3, 71).public_key().clone(),
            composite_key(CODE3, 72).public_key().clone(),
        ],
        &[],
        0,
        &tsa::authorities(),
        3,
        BootstrapPhase::TimestampAuthority,
    )
    .unwrap()
    .with_tsa_pin_kind(w.policy.tsa_pin_kind());
    let digests = [
        ("a pin distrusted", policy_with(&w, &without_d2(), 3)),
        ("k_tsa", policy_with(&w, &tsa::authorities(), 4)),
        (
            "an authority dropped",
            policy_with(&w, &tsa::authorities()[..3], 3),
        ),
        ("pins reordered", policy_with(&w, &reordered_pins, 3)),
        ("authorities reordered", policy_with(&w, &reordered, 3)),
        ("an authority renamed", policy_with(&w, &renamed, 3)),
        ("another log key", other_key),
        ("a second log key", two_keys),
        ("another log", World::with("other.example/log", 71).policy),
        (
            "the pin kind",
            policy_with(&w, &tsa::authorities(), 3)
                .with_tsa_pin_kind(rpl_tlog::TsaPinKind::SigningCertificate),
        ),
    ];
    for (what, p) in &digests {
        assert_ne!(p.policy_digest().0, d, "{what}");
    }
}

/// Distrusting one pin locally (a policy built from its parts): the saved state is refused, and
/// a full scan under the new policy gives its own verdicts.
#[test]
fn a_state_under_another_policy_is_refused_and_a_full_scan_decides() {
    let mut w = World::new();
    w.entries(2);
    // Counted under the genesis policy through `d2`, a pin the stricter policy distrusts.
    let r = w.record(3, &[("a", 1), ("b", 2), ("d2", 3)]);
    let leaf = w.push(r.as_bytes());
    w.entry("cover");
    let n = w.size();
    w.entries(2);
    let size = w.size();
    let state = state_at_size(&w, n);
    assert_eq!(state.counted_at(), &BTreeMap::from([(3, leaf)]));
    let stricter = policy_with(&w, &without_d2(), 3);
    let note = w.signer.sign_checkpoint(&w.cp(size)).unwrap();
    let m = stricter.open(&note).unwrap();
    let proof = w.consistency(n, size);
    assert_eq!(
        SealScanner::resume(&stricter, &state, &m, &proof).unwrap_err(),
        SealError::ScanStatePolicyMismatch
    );
    assert!(matches!(
        SealScanner::scan_tiles_from(&stricter, &state, &m, &proof, &w.tiles(size)).unwrap_err(),
        ScanError::Seal(SealError::ScanStatePolicyMismatch)
    ));
    // The full scan under the stricter policy counts nothing.
    let full = SealScanner::scan_tiles(&stricter, &m, &w.tiles(size)).unwrap();
    assert_eq!(full.counted_at(), &BTreeMap::new());
    assert_eq!(full.alarms(), []);
}

/// A state whose policy line claims the stricter policy (a tampered state, the only way to
/// resume across it): re-verifying the record counted under the old one is an error, never an
/// alarm.
#[test]
fn reverify_counted_under_a_stricter_policy_is_an_error_not_an_alarm() {
    let mut w = World::new();
    w.entries(2);
    let r = w.record(3, &[("a", 1), ("b", 2), ("d2", 3)]);
    let leaf = w.push(r.as_bytes());
    w.entry("cover");
    let n = w.size();
    w.entries(1);
    let size = w.size();
    let stricter = policy_with(&w, &without_d2(), 3);
    let state = with_state_line(
        &state_at_size(&w, n),
        2,
        &BASE64_STANDARD.encode(stricter.policy_digest().0),
    );
    let note = w.signer.sign_checkpoint(&w.cp(size)).unwrap();
    let m = stricter.open(&note).unwrap();
    let scan = SealScanner::scan_tiles_from(
        &stricter,
        &state,
        &m,
        &w.consistency(n, size),
        &w.tiles(size),
    )
    .unwrap();
    assert_eq!(scan.latest_counted(), Some((3, leaf)));
    let entry = &w.entries[usize::try_from(leaf).unwrap()];
    let err = scan
        .reverify_counted(
            leaf,
            entry,
            &w.log.inclusion_proof(leaf, size).unwrap(),
            &w.consistency(3, size),
        )
        .unwrap_err();
    assert!(
        matches!(err, SealError::InsufficientAuthorities { have: 2, need: 3 }),
        "{err:?}"
    );
    assert_eq!(scan.alarms(), []);
    // Under the genesis policy it re-verifies.
    let scan = SealScanner::scan_tiles(&w.policy, &w.mirror_at(size), &w.tiles(size)).unwrap();
    scan.reverify_counted(
        leaf,
        entry,
        &w.log.inclusion_proof(leaf, size).unwrap(),
        &w.consistency(3, size),
    )
    .unwrap();
}

#[test]
fn a_partially_observed_resumed_scanner_exports_nothing() {
    // Incomplete: ScanIncomplete.
    let w = clean_log();
    let n = 5;
    let state = state_at_size(&w, n);
    let size = w.size();
    let m = w.mirror_at(size);
    let mut scan = SealScanner::resume(&w.policy, &state, &m, &w.consistency(n, size)).unwrap();
    assert_eq!(
        scan.state().unwrap_err(),
        SealError::ScanIncomplete { observed: n, size }
    );
    w.observe(&mut scan, size, n).unwrap();
    assert_eq!(
        scan.state().unwrap_err(),
        SealError::ScanIncomplete {
            observed: n + 1,
            size
        }
    );
    // An alarm on a resumed scanner, before the scan is complete: ScanAlarmed comes first.
    let mut w = World::new();
    w.entries(3);
    w.seal(3);
    w.entry("x");
    let n = w.size();
    let dup = w.seal(3);
    w.entries(3);
    let size = w.size();
    let state = state_at_size(&w, n);
    let m = w.mirror_at(size);
    let mut scan = SealScanner::resume(&w.policy, &state, &m, &w.consistency(n, size)).unwrap();
    for i in n..=dup {
        w.observe(&mut scan, size, i).unwrap();
    }
    assert_eq!(scan.alarms().len(), 1);
    assert!(scan.observed() < size);
    assert_eq!(
        scan.state().unwrap_err(),
        SealError::ScanAlarmed { alarms: 1 }
    );
}

#[test]
fn a_binding_that_cannot_round_trip_is_not_exported() {
    for (len, refused) in [(255, false), (256, true)] {
        let key = composite_key(CODE3, 81);
        let genesis = b"a tenant's leaf 0".to_vec();
        let binding = LogBinding::new(
            b"tenant/",
            &vec![b'k'; len],
            "tenant.example/log",
            rpl_tlog::record_hash(&genesis),
        )
        .unwrap();
        let policy = WitnessPolicy::from_parts(
            binding.clone(),
            &[key.public_key().clone()],
            &[],
            0,
            &tsa::authorities(),
            3,
            BootstrapPhase::TimestampAuthority,
        )
        .unwrap();
        let signer = LogSigner::with_binding(binding, key, rng(81));
        let mut log = MemLog::new("tenant.example/log");
        log.append(&genesis);
        log.append(b"entry 1");
        let m = policy
            .open(&signer.sign_checkpoint(&log.checkpoint()).unwrap())
            .unwrap();
        let mut set = TileSet::default();
        for (p, b) in log.tiles_for(log.size()) {
            set.insert(p, b);
        }
        let scan = SealScanner::scan_tiles(&policy, &m, &set).unwrap();
        if refused {
            assert_eq!(
                scan.state().unwrap_err(),
                SealError::UnencodableScanState("key-ID domain")
            );
            assert_eq!(
                scan.state_at(m.checkpoint(), &[]).unwrap_err(),
                SealError::UnencodableScanState("key-ID domain")
            );
        } else {
            let state = scan.state().unwrap();
            assert_eq!(SealScanState::from_bytes(&state.to_bytes()).unwrap(), state);
        }
    }
}

#[test]
fn an_overlong_origin_is_refused_before_the_binding_is_built() {
    let (lines, _) = clean_lines();
    assert_eq!(
        refused(&edited(&lines, |l| l[5] = format!("{}\n", "o".repeat(256)))),
        "origin"
    );
    assert_eq!(
        refused(&edited(&lines, |l| l[5] = format!("{}\n", "o".repeat(1 << 20)))),
        "origin"
    );
}

#[test]
fn a_state_line_that_is_not_a_digest_is_refused() {
    let (lines, _) = clean_lines();
    check_refused(vec![
        (edited(&lines, |l| l[2] = "\n".into()), "policy digest"),
        (edited(&lines, |l| l[2] = "AAAA\n".into()), "policy digest"),
    ]);
}

/// `scan_tiles_to` and `state_at`: one scanner against `M`'s tiles stops at an earlier
/// checkpoint `N`, exports exactly the state of a full scan of `N`, and goes on to `M` with the
/// full scan's results; a missing tile mid-way is fetched and the scan goes on from the entry
/// that asked.
#[test]
fn a_scan_against_m_exports_the_state_of_an_earlier_checkpoint() {
    let w = clean_log();
    let full = full_scan(&w);
    let size = w.size();
    let m = w.mirror_at(size);
    let all = w.tile_map(size);
    for n in 1..=size {
        let mut scan = SealScanner::new(&w.policy, &m).unwrap();
        // Only the entry bundles: every root tile is fetched when asked for.
        let mut set = TileSet::default();
        for p in entry_tiles(0..size, size).unwrap() {
            set.insert(p.clone(), all[&p].clone());
        }
        for end in [n, size] {
            loop {
                match scan.scan_tiles_to(&set, end) {
                    Ok(()) => break,
                    Err(ScanError::Tile(TileError::MissingTile(p))) => {
                        assert!(!set.contains(&p));
                        let before = scan.observed();
                        set.insert(p.clone(), all[&p].clone());
                        assert!(before < end);
                    }
                    Err(e) => panic!("{e:?}"),
                }
            }
            assert_eq!(scan.observed(), end);
            if end == n {
                let proof = w.consistency(n, size);
                let at_n = scan.state_at(&w.cp(n), &proof).unwrap();
                assert_eq!(at_n.to_bytes(), state_at_size(&w, n).to_bytes(), "n {n}");
                // The caller's errors.
                if n < size {
                    let wrong = w.cp(n - 1);
                    assert_eq!(
                        scan.state_at(&wrong, &w.consistency(n - 1, size))
                            .unwrap_err(),
                        SealError::ScanIncomplete {
                            observed: n,
                            size: n - 1
                        }
                    );
                    assert!(matches!(
                        scan.state_at(&w.cp(n), &[]).unwrap_err(),
                        SealError::ResumeInconsistent { .. }
                    ));
                }
            }
        }
        assert_eq!(scan.counted(), full.scan.counted());
        assert_eq!(
            scan.state().unwrap().to_bytes(),
            full.scan.state().unwrap().to_bytes()
        );
        // Out of range.
        assert!(matches!(
            scan.scan_tiles_to(&set, size + 1).unwrap_err(),
            ScanError::Seal(SealError::NotCovered { .. })
        ));
        if size > 1 {
            assert!(matches!(
                scan.scan_tiles_to(&set, size - 1).unwrap_err(),
                ScanError::Seal(SealError::OutOfOrder { .. })
            ));
        }
        scan.scan_tiles_to(&set, size).unwrap();
    }
}
