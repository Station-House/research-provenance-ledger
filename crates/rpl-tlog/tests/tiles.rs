//! Integration tests for `rpl_tlog::tiles` and `MemLog::tiles_for`.

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, prelude::BASE64_STANDARD};
use ed25519_dalek::SigningKey;
use rpl_tlog::{
    Alarm, Checkpoint, ClientState, CompareVerdict, ConsistencyProofs, CosignedCheckpoint,
    EMPTY_HASH, Gate, Hash, KeyName, ServeOutcome, TileError, WitnessPolicy,
    api::MAX_ENTRY_LEN,
    checkpoint::verify_extends,
    memlog::MemLog,
    tiles::{TilePath, TileSet, consistency_tiles, entry_bundles, entry_tiles, inclusion_tiles},
};
use signed_note::{Note, SignatureType, compute_key_id, new_encoded_ed25519_verifier_key};
use tlog_checkpoint::{CheckpointSigner, CheckpointText, Ed25519CheckpointSigner};
use tlog_core::verify_inclusion_proof;
use tlog_cosignature::CosignatureV1CheckpointSigner;

const ORIGIN: &str = "example.org/rpl-tiles-test";
const OTHER_ORIGIN: &str = "other.example/log";

fn make_entry(i: u64) -> Vec<u8> {
    if i == 0 {
        return Vec::new();
    }
    format!("entry-{i:06}-payload").into_bytes()
}

fn build_log(origin: &str, count: u64) -> MemLog {
    let mut log = MemLog::new(origin);
    for i in 0..count {
        log.append(&make_entry(i));
    }
    log
}

fn tile_map(log: &MemLog, size: u64) -> BTreeMap<TilePath, Vec<u8>> {
    log.tiles_for(size).into_iter().collect()
}

fn tileset_with(all: &BTreeMap<TilePath, Vec<u8>>, paths: &[TilePath]) -> TileSet {
    let mut set = TileSet::default();
    for path in paths {
        let bytes = all
            .get(path)
            .unwrap_or_else(|| panic!("planned tile {path} missing from MemLog::tiles_for"));
        set.insert(path.clone(), bytes.clone());
    }
    set
}

fn assert_unique(paths: &[TilePath]) {
    let unique: BTreeSet<&str> = paths.iter().map(String::as_str).collect();
    assert_eq!(unique.len(), paths.len(), "duplicate paths in {paths:?}");
}

fn assert_missing_tile(res: Result<impl std::fmt::Debug, TileError>, expected: &str) {
    match res {
        Err(TileError::MissingTile(got)) => assert_eq!(got, expected),
        other => panic!("expected MissingTile({expected}), got {other:?}"),
    }
}

struct TestKeys {
    origin: String,
    log: Ed25519CheckpointSigner,
    log_vkey: String,
    witnesses: Vec<CosignatureV1CheckpointSigner>,
    witness_vkeys: Vec<String>,
}

impl TestKeys {
    fn new(origin: &str, n: usize, seed_base: u8) -> Self {
        let log_name = KeyName::new(origin.into()).unwrap();
        let log_sk = SigningKey::from_bytes(&[seed_base; 32]);
        let log_vkey = new_encoded_ed25519_verifier_key(&log_name, &log_sk.verifying_key());
        let log = Ed25519CheckpointSigner::new(log_name, log_sk);

        let mut witnesses = Vec::with_capacity(n);
        let mut witness_vkeys = Vec::with_capacity(n);
        for i in 0..n {
            let name = KeyName::new(format!("w{i}.example")).unwrap();
            let sk = SigningKey::from_bytes(&[seed_base + 10 + u8::try_from(i).unwrap(); 32]);
            let pk = sk.verifying_key().to_bytes();
            let id = compute_key_id(&name, &[SignatureType::CosignatureV1 as u8], pk.as_slice());
            let mut raw = vec![SignatureType::CosignatureV1 as u8];
            raw.extend_from_slice(&pk);
            witness_vkeys.push(format!("{name}+{id:08x}+{}", BASE64_STANDARD.encode(raw)));
            witnesses.push(CosignatureV1CheckpointSigner::new(name, sk));
        }

        Self {
            origin: origin.to_owned(),
            log,
            log_vkey,
            witnesses,
            witness_vkeys,
        }
    }

    fn policy(&self, k: usize) -> WitnessPolicy {
        let w: Vec<&str> = self.witness_vkeys.iter().map(String::as_str).collect();
        WitnessPolicy::from_vkeys(&self.origin, &[&self.log_vkey], &w, k).unwrap()
    }

    fn cosigned(&self, cp: &Checkpoint, cosigners: &[usize], time_ms: u64) -> CosignedCheckpoint {
        let text = CheckpointText::new(&cp.origin, cp.size, cp.root, &[]).unwrap();
        let mut sigs = vec![self.log.sign(time_ms, &text).unwrap()];
        for &i in cosigners {
            sigs.push(self.witnesses[i].sign(time_ms, &text).unwrap());
        }
        let bytes = Note::new(&text.to_bytes(), &sigs).unwrap().to_bytes();
        self.policy(cosigners.len()).open(&bytes).unwrap()
    }
}

#[test]
fn tile_path_formatting_and_partial_tiles() {
    let empty_log = MemLog::new(ORIGIN);
    assert_eq!(empty_log.tiles_for(0), Vec::<(TilePath, Vec<u8>)>::new());

    // Partial and full entry bundle paths across boundaries.
    assert_eq!(
        entry_bundles(0..1, 1).unwrap(),
        vec!["tile/entries/000.p/1"]
    );
    assert_eq!(
        entry_bundles(0..255, 255).unwrap(),
        vec!["tile/entries/000.p/255"]
    );
    assert_eq!(
        entry_bundles(0..256, 256).unwrap(),
        vec!["tile/entries/000"]
    );
    assert_eq!(
        entry_bundles(255..257, 257).unwrap(),
        vec!["tile/entries/000", "tile/entries/001.p/1"]
    );
    // N >= 1000 uses xNNN/NNN grouping.
    assert_eq!(
        entry_bundles(256_000..256_001, 256_001).unwrap(),
        vec!["tile/entries/x001/000.p/1"]
    );

    // Inclusion tiles at size 1 need no hash tiles; at size 2 need the partial level-0 tile.
    let no_paths: Vec<TilePath> = Vec::new();
    assert_eq!(inclusion_tiles(0, 1).unwrap(), no_paths);
    assert_eq!(inclusion_tiles(0, 2).unwrap(), vec!["tile/0/000.p/2"]);

    // Consistency tiles at old == 0 or old == new need no tiles.
    assert_eq!(consistency_tiles(0, 0).unwrap(), no_paths);
    assert_eq!(consistency_tiles(0, 10).unwrap(), no_paths);
    assert_eq!(consistency_tiles(10, 10).unwrap(), no_paths);
    assert_eq!(consistency_tiles(1, 2).unwrap(), vec!["tile/0/000.p/2"]);

    // Level-1 partial tile at size 257.
    let tiles_257 = inclusion_tiles(0, 257).unwrap();
    assert!(tiles_257.contains(&"tile/1/000.p/1".to_owned()));
    assert!(tiles_257.contains(&"tile/0/001.p/1".to_owned()));
    assert!(tiles_257.contains(&"tile/0/000".to_owned()));

    // Level-2 partial tile at size 65_537.
    let tiles_65537 = inclusion_tiles(0, 65_537).unwrap();
    assert!(tiles_65537.contains(&"tile/2/000.p/1".to_owned()));
    assert!(tiles_65537.contains(&"tile/1/000".to_owned()));
    assert!(tiles_65537.contains(&"tile/0/256.p/1".to_owned()));
    assert!(tiles_65537.contains(&"tile/0/000".to_owned()));
}

#[test]
fn planners_proofs_and_entries_for_sizes_up_to_1000() {
    let sizes = [1_u64, 2, 3, 255, 256, 257, 511, 513, 1000];
    let log = build_log(ORIGIN, 1000);

    for &size in &sizes {
        let all = tile_map(&log, size);
        let cp = log.checkpoint_at(size);

        // Consistency proofs from representative smaller sizes.
        let mut old_sizes = BTreeSet::from([0, 1, size / 2, size - 1, size]);
        for boundary in [2, 255, 256, 257, 511, 512, 513] {
            if boundary <= size {
                old_sizes.insert(boundary);
            }
        }
        for old_size in old_sizes {
            let old_cp = log.checkpoint_at(old_size);
            let planned = consistency_tiles(old_size, size).unwrap();
            assert_unique(&planned);

            let set = tileset_with(&all, &planned);
            let proof = set.consistency_proof(&old_cp, &cp).unwrap();
            assert!(verify_extends(&old_cp, &cp, &proof));

            if old_size > 0 && old_size < size {
                let expected = log.consistency_proof(&old_cp, &cp).unwrap().unwrap();
                assert_eq!(
                    proof, expected,
                    "consistency proof mismatch {old_size}->{size}"
                );
            } else {
                assert_eq!(proof, Vec::<Hash>::new());
            }

            // Leaving out any single planned tile yields MissingTile with that exact path.
            for omitted in &planned {
                let partial: Vec<TilePath> =
                    planned.iter().filter(|p| *p != omitted).cloned().collect();
                let partial_set = tileset_with(&all, &partial);
                assert_missing_tile(partial_set.consistency_proof(&old_cp, &cp), omitted);
            }
        }

        // Inclusion proofs for representative leaves.
        let mut leaf_indexes = BTreeSet::from([0, size / 2, size - 1]);
        for boundary in [1, 2, 254, 255, 256, 511, 512] {
            if boundary < size {
                leaf_indexes.insert(boundary);
            }
        }
        for index in leaf_indexes {
            let planned = inclusion_tiles(index, size).unwrap();
            assert_unique(&planned);

            let set = tileset_with(&all, &planned);
            let proof = set.inclusion_proof(&cp, index).unwrap();
            let expected = log.inclusion_proof(index, size).unwrap();
            assert_eq!(
                proof, expected,
                "inclusion proof mismatch leaf {index} in {size}"
            );
            verify_inclusion_proof(&proof, size, cp.root, index, log.leaf_hash(index)).unwrap();

            for omitted in &planned {
                let partial: Vec<TilePath> =
                    planned.iter().filter(|p| *p != omitted).cloned().collect();
                let partial_set = tileset_with(&all, &partial);
                assert_missing_tile(partial_set.inclusion_proof(&cp, index), omitted);
            }
        }

        // Entries round-trip for single-entry, cross-bundle, and full-tree ranges.
        let mut ranges = vec![0..1, (size - 1)..size, 0..size];
        if size > 257 {
            ranges.push(254..258);
        }
        if size > 512 {
            ranges.push(510..513);
        }
        for range in ranges {
            let bundles = entry_bundles(range.clone(), size).unwrap();
            let planned = entry_tiles(range.clone(), size).unwrap();
            assert_unique(&bundles);
            assert_unique(&planned);
            for b in &bundles {
                assert!(planned.contains(b), "entry_tiles missing bundle {b}");
            }

            let set = tileset_with(&all, &planned);
            let got = set.entries(&cp, range.clone()).unwrap();
            let expected: Vec<Vec<u8>> = range.clone().map(make_entry).collect();
            assert_eq!(
                got, expected,
                "entries mismatch for {range:?} at size {size}"
            );

            for omitted in &planned {
                let partial: Vec<TilePath> =
                    planned.iter().filter(|p| *p != omitted).cloned().collect();
                let partial_set = tileset_with(&all, &partial);
                assert_missing_tile(partial_set.entries(&cp, range.clone()), omitted);
            }
        }
    }
}

#[test]
fn level_two_tree_size_65537() {
    const SIZE: u64 = 65_537;
    let log = build_log(ORIGIN, SIZE);
    let all = tile_map(&log, SIZE);
    let cp = log.checkpoint_at(SIZE);

    // Confirm level-2 tile, full level-1 tile, and partial level-0 / entry tiles exist.
    assert!(all.contains_key("tile/2/000.p/1"));
    assert!(all.contains_key("tile/1/000"));
    assert!(all.contains_key("tile/0/256.p/1"));
    assert!(all.contains_key("tile/entries/256.p/1"));

    // Consistency proofs at level-2 scale.
    for old_size in [1_u64, 256, 65_536] {
        let old_cp = log.checkpoint_at(old_size);
        let planned = consistency_tiles(old_size, SIZE).unwrap();
        assert_unique(&planned);
        assert!(planned.contains(&"tile/2/000.p/1".to_owned()));

        let set = tileset_with(&all, &planned);
        let proof = set.consistency_proof(&old_cp, &cp).unwrap();
        let expected = log.consistency_proof(&old_cp, &cp).unwrap().unwrap();
        assert_eq!(proof, expected);

        for omitted in &planned {
            let partial: Vec<TilePath> =
                planned.iter().filter(|p| *p != omitted).cloned().collect();
            let partial_set = tileset_with(&all, &partial);
            assert_missing_tile(partial_set.consistency_proof(&old_cp, &cp), omitted);
        }
    }

    // Inclusion proofs at level-2 scale.
    for index in [0_u64, 255, 256, 65_535, 65_536] {
        let planned = inclusion_tiles(index, SIZE).unwrap();
        assert_unique(&planned);
        assert!(planned.contains(&"tile/2/000.p/1".to_owned()));

        let set = tileset_with(&all, &planned);
        let proof = set.inclusion_proof(&cp, index).unwrap();
        let expected = log.inclusion_proof(index, SIZE).unwrap();
        assert_eq!(proof, expected);

        for omitted in &planned {
            let partial: Vec<TilePath> =
                planned.iter().filter(|p| *p != omitted).cloned().collect();
            let partial_set = tileset_with(&all, &partial);
            assert_missing_tile(partial_set.inclusion_proof(&cp, index), omitted);
        }
    }

    // Entries across bundle boundaries and at the level-2 right edge.
    for range in [0..2, 255..257, 65_535..65_537, 65_536..65_537] {
        let planned = entry_tiles(range.clone(), SIZE).unwrap();
        assert_unique(&planned);
        assert!(planned.contains(&"tile/2/000.p/1".to_owned()));

        let set = tileset_with(&all, &planned);
        let got = set.entries(&cp, range.clone()).unwrap();
        let expected: Vec<Vec<u8>> = range.clone().map(make_entry).collect();
        assert_eq!(got, expected);

        for omitted in &planned {
            let partial: Vec<TilePath> =
                planned.iter().filter(|p| *p != omitted).cloned().collect();
            let partial_set = tileset_with(&all, &partial);
            assert_missing_tile(partial_set.entries(&cp, range.clone()), omitted);
        }
    }
}

#[test]
fn failure_corrupted_hash_tiles_and_forked_roots() {
    let log = build_log(ORIGIN, 300);
    let all = tile_map(&log, 300);
    let old_cp = log.checkpoint_at(10);
    let cp = log.checkpoint_at(300);

    // Flipping one byte in any planned hash tile gives InconsistentRoot for consistency_proof.
    let c_planned = consistency_tiles(10, 300).unwrap();
    for target in &c_planned {
        let mut set = tileset_with(&all, &c_planned);
        let mut corrupt = all[target].clone();
        corrupt[0] ^= 0x01;
        set.insert(target.clone(), corrupt);
        assert!(
            matches!(
                set.consistency_proof(&old_cp, &cp),
                Err(TileError::InconsistentRoot)
            ),
            "expected InconsistentRoot when flipping {target}"
        );
    }

    // Flipping one byte in any planned hash tile gives InconsistentRoot for inclusion_proof.
    let i_planned = inclusion_tiles(5, 300).unwrap();
    for target in &i_planned {
        let mut set = tileset_with(&all, &i_planned);
        let mut corrupt = all[target].clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0x80;
        set.insert(target.clone(), corrupt);
        assert!(
            matches!(
                set.inclusion_proof(&cp, 5),
                Err(TileError::InconsistentRoot)
            ),
            "expected InconsistentRoot when flipping {target}"
        );
    }

    // Flipping one byte in any planned hash tile gives InconsistentRoot for entries.
    let e_planned = entry_tiles(5..8, 300).unwrap();
    for target in e_planned.iter().filter(|p| !p.starts_with("tile/entries/")) {
        let mut set = tileset_with(&all, &e_planned);
        let mut corrupt = all[target].clone();
        corrupt[0] ^= 0x40;
        set.insert(target.clone(), corrupt);
        assert!(
            matches!(set.entries(&cp, 5..8), Err(TileError::InconsistentRoot)),
            "expected InconsistentRoot when flipping {target}"
        );
    }

    // Truncated or overlong hash tile gives InconsistentRoot.
    let mut set_short = tileset_with(&all, &i_planned);
    set_short.insert(i_planned[0].clone(), vec![0u8; 10]);
    assert!(matches!(
        set_short.inclusion_proof(&cp, 5),
        Err(TileError::InconsistentRoot)
    ));
    let mut set_long = tileset_with(&all, &i_planned);
    let mut overlong = all[&i_planned[0]].clone();
    overlong.push(0);
    set_long.insert(i_planned[0].clone(), overlong);
    assert!(matches!(
        set_long.inclusion_proof(&cp, 5),
        Err(TileError::InconsistentRoot)
    ));

    // Forked old checkpoint against valid tiles for new gives InconsistentRoot (and Ok(None) via
    // ConsistencyProofs).
    let mut forked_old = old_cp.clone();
    forked_old.root.0[0] ^= 0xFF;
    let valid_set = tileset_with(&all, &c_planned);
    assert!(matches!(
        valid_set.consistency_proof(&forked_old, &cp),
        Err(TileError::InconsistentRoot)
    ));
    assert_eq!(
        ConsistencyProofs::consistency_proof(&valid_set, &forked_old, &cp).unwrap(),
        None
    );

    // Same size with mismatched root gives InconsistentRoot.
    let mut wrong_same = cp.clone();
    wrong_same.root.0[0] ^= 0x01;
    assert!(matches!(
        valid_set.consistency_proof(&cp, &wrong_same),
        Err(TileError::InconsistentRoot)
    ));

    // Size 0 with non-EMPTY_HASH root gives InconsistentRoot.
    let bad_genesis = Checkpoint {
        origin: ORIGIN.into(),
        size: 0,
        root: Hash([0xAA; 32]),
    };
    let genesis = Checkpoint::genesis(ORIGIN);
    assert!(matches!(
        valid_set.consistency_proof(&bad_genesis, &cp),
        Err(TileError::InconsistentRoot)
    ));
    assert!(matches!(
        valid_set.consistency_proof(&genesis, &bad_genesis),
        Err(TileError::InconsistentRoot)
    ));
    assert_eq!(
        valid_set.consistency_proof(&genesis, &genesis).unwrap(),
        vec![]
    );
}

#[test]
fn failure_corrupted_and_malformed_entry_bundles() {
    let mut log = MemLog::new(ORIGIN);
    for i in 0..5_u64 {
        log.append(format!("record-{i}").as_bytes());
    }
    let all = tile_map(&log, 5);
    let cp = log.checkpoint();
    let planned = entry_tiles(1..4, 5).unwrap();
    let bundle_path = "tile/entries/000.p/5".to_owned();
    let orig_bundle = &all[&bundle_path];

    // 1. Flip a payload byte inside an entry in the requested range -> InconsistentRoot.
    // Entry 0 is [0, 8, b'r', b'e', b'c', b'o', b'r', b'd', b'-', b'0'] (10 bytes).
    // Entry 1 starts at byte 10; byte 12 is inside entry 1's payload.
    let mut set_payload = tileset_with(&all, &planned);
    let mut bad_payload = orig_bundle.clone();
    bad_payload[12] ^= 0x01;
    set_payload.insert(bundle_path.clone(), bad_payload);
    assert!(matches!(
        set_payload.entries(&cp, 1..4),
        Err(TileError::InconsistentRoot)
    ));

    // 2. Flip a payload byte in entry 0 (outside requested subrange 1..4) -> InconsistentRoot.
    let mut set_outer = tileset_with(&all, &planned);
    let mut bad_outer = orig_bundle.clone();
    bad_outer[2] ^= 0x01;
    set_outer.insert(bundle_path.clone(), bad_outer);
    assert!(matches!(
        set_outer.entries(&cp, 1..4),
        Err(TileError::InconsistentRoot)
    ));

    // 3. Flip a length prefix byte (increasing length beyond remaining bytes) -> MalformedBundle.
    let mut set_len = tileset_with(&all, &planned);
    let mut bad_len = orig_bundle.clone();
    bad_len[0] ^= 0x01; // len jumps from 8 to 264
    set_len.insert(bundle_path.clone(), bad_len);
    assert!(matches!(
        set_len.entries(&cp, 1..4),
        Err(TileError::MalformedBundle)
    ));

    // 4. Truncate bundle at several cut points (empty, mid-prefix, mid-payload, missing entry).
    for cut in [0, 1, 5, 10, orig_bundle.len() - 1] {
        let mut set_trunc = tileset_with(&all, &planned);
        set_trunc.insert(bundle_path.clone(), orig_bundle[..cut].to_vec());
        assert!(
            matches!(
                set_trunc.entries(&cp, 1..4),
                Err(TileError::MalformedBundle)
            ),
            "expected MalformedBundle for truncation at {cut}"
        );
    }

    // 5. Trailing garbage byte after all entries -> MalformedBundle.
    let mut set_extra = tileset_with(&all, &planned);
    let mut extra = orig_bundle.clone();
    extra.push(0x00);
    set_extra.insert(bundle_path, extra);
    assert!(matches!(
        set_extra.entries(&cp, 1..4),
        Err(TileError::MalformedBundle)
    ));
}

#[test]
fn failure_invalid_ranges() {
    let log = build_log(ORIGIN, 5);
    let cp5 = log.checkpoint();
    let cp3 = log.checkpoint_at(3);
    let other_cp = Checkpoint {
        origin: OTHER_ORIGIN.into(),
        size: 5,
        root: cp5.root,
    };
    let empty_set = TileSet::default();

    assert!(matches!(
        consistency_tiles(6, 5),
        Err(TileError::InvalidRange)
    ));
    assert!(matches!(
        consistency_tiles(1, 0),
        Err(TileError::InvalidRange)
    ));
    assert!(matches!(
        inclusion_tiles(0, 0),
        Err(TileError::InvalidRange)
    ));
    assert!(matches!(
        inclusion_tiles(5, 5),
        Err(TileError::InvalidRange)
    ));
    assert!(matches!(
        inclusion_tiles(6, 5),
        Err(TileError::InvalidRange)
    ));

    let inverted = std::ops::Range { start: 4, end: 2 };
    for bad_range in [0..0, 3..3, inverted, 0..6, 5..6] {
        assert!(
            matches!(
                entry_bundles(bad_range.clone(), 5),
                Err(TileError::InvalidRange)
            ),
            "entry_bundles({bad_range:?}, 5)"
        );
        assert!(
            matches!(
                entry_tiles(bad_range.clone(), 5),
                Err(TileError::InvalidRange)
            ),
            "entry_tiles({bad_range:?}, 5)"
        );
        assert!(
            matches!(
                empty_set.entries(&cp5, bad_range.clone()),
                Err(TileError::InvalidRange)
            ),
            "entries({bad_range:?}, 5)"
        );
    }
    assert!(matches!(
        entry_bundles(0..1, 0),
        Err(TileError::InvalidRange)
    ));
    assert!(matches!(entry_tiles(0..1, 0), Err(TileError::InvalidRange)));

    assert!(matches!(
        empty_set.consistency_proof(&cp5, &cp3),
        Err(TileError::InvalidRange)
    ));
    assert!(matches!(
        empty_set.consistency_proof(&cp3, &other_cp),
        Err(TileError::InvalidRange)
    ));
    assert!(matches!(
        empty_set.inclusion_proof(&cp5, 5),
        Err(TileError::InvalidRange)
    ));
    assert!(matches!(
        empty_set.inclusion_proof(&Checkpoint::genesis(ORIGIN), 0),
        Err(TileError::InvalidRange)
    ));
}

#[test]
fn failure_overflow_tree_sizes() {
    let empty_set = TileSet::default();
    assert!(matches!(
        consistency_tiles(0, u64::MAX),
        Err(TileError::Tlog(_))
    ));
    assert!(matches!(
        consistency_tiles(1, u64::MAX),
        Err(TileError::Tlog(_))
    ));
    assert!(matches!(
        inclusion_tiles(0, u64::MAX),
        Err(TileError::Tlog(_))
    ));
    assert!(matches!(
        entry_tiles(0..1, u64::MAX),
        Err(TileError::Tlog(_))
    ));

    let huge_cp = Checkpoint {
        origin: ORIGIN.into(),
        size: u64::MAX,
        root: EMPTY_HASH,
    };
    assert!(matches!(
        empty_set.inclusion_proof(&huge_cp, 0),
        Err(TileError::Tlog(_))
    ));
    assert!(matches!(
        empty_set.entries(&huge_cp, 0..1),
        Err(TileError::Tlog(_))
    ));
}

#[test]
fn entry_edge_cases_empty_and_max_len() {
    let mut log = MemLog::new(ORIGIN);
    let max_entry = vec![0xAB; MAX_ENTRY_LEN];
    log.append(b"");
    log.append(&max_entry);
    log.append(b"tail");

    let all = tile_map(&log, 3);
    let cp = log.checkpoint();
    let planned = entry_tiles(0..3, 3).unwrap();
    let set = tileset_with(&all, &planned);
    let got = set.entries(&cp, 0..3).unwrap();
    assert_eq!(got, vec![Vec::new(), max_entry, b"tail".to_vec()]);
}

#[test]
fn client_state_end_to_end_with_tileset() {
    let keys = TestKeys::new(ORIGIN, 3, 1);
    let log = build_log(ORIGIN, 600);

    let cp10 = keys.cosigned(&log.checkpoint_at(10), &[0, 1], 10_000);
    let cp300 = keys.cosigned(&log.checkpoint_at(300), &[0, 1], 20_000);
    let cp600 = keys.cosigned(&log.checkpoint_at(600), &[0, 1], 30_000);

    let tiles_300 = tile_map(&log, 300);
    let tiles_600 = tile_map(&log, 600);

    let mut client = ClientState::new(ORIGIN);
    let mut tile_set = TileSet::default();

    // 1. Serve first checkpoint (from genesis, needs no tiles).
    assert_eq!(
        client.serve(&cp10, 10_500, &tile_set).unwrap(),
        ServeOutcome::Accepted
    );

    // 2. Serve second checkpoint (size 300): empty TileSet reports MissingTile and leaves client
    // unchanged; fetching the planned tiles lets serve succeed.
    assert!(matches!(
        client.serve(&cp300, 20_500, &tile_set),
        Err(TileError::MissingTile(_))
    ));
    assert_eq!(client.latest().size, 10);

    for mp in client.serve_plan(&cp300) {
        for path in consistency_tiles(mp.old.size, mp.new.size).unwrap() {
            tile_set.insert(path.clone(), tiles_300[&path].clone());
        }
    }
    assert_eq!(
        client.serve(&cp300, 20_500, &tile_set).unwrap(),
        ServeOutcome::Accepted
    );
    assert_eq!(client.latest().size, 300);

    // 3. Compare against a mirror containing [cp10, cp300, cp600].
    let mirror = vec![cp10, cp300.clone(), cp600];
    let plan = client.compare_plan(0, &mirror);
    assert_eq!(plan.len(), 2);

    // Fetch all planned tiles for the mirror checkpoints (each proof reads at mp.new.size).
    let mut mirror_tiles = TileSet::default();
    for mp in &plan {
        let source = match mp.new.size {
            300 => &tiles_300,
            600 => &tiles_600,
            other => panic!("unexpected proof target size {other}"),
        };
        for path in consistency_tiles(mp.old.size, mp.new.size).unwrap() {
            mirror_tiles.insert(path.clone(), source[&path].clone());
        }
    }
    assert_eq!(
        client.compare(0, &mirror, &mirror_tiles).unwrap(),
        CompareVerdict::Verified
    );
    assert!(!client.is_alarmed());
    assert_eq!(client.gate(&cp300, &mirror_tiles).unwrap(), Gate::Act);

    // 4. A genuinely forked log with valid tiles for the fork maps InconsistentRoot -> Ok(None)
    // through ConsistencyProofs, so ClientState raises Alarm::Rollback.
    let mut divergent_log = log.truncated(200);
    for i in 200..305_u64 {
        divergent_log.append(format!("fork-entry-{i}").as_bytes());
    }
    let cp_divergent = keys.cosigned(&divergent_log.checkpoint(), &[0, 1], 40_000);
    let all_divergent = tile_map(&divergent_log, 305);
    let divergent_tiles = tileset_with(&all_divergent, &consistency_tiles(300, 305).unwrap());
    let mut fork_client = client.clone();
    assert!(matches!(
        fork_client
            .serve(&cp_divergent, 40_500, &divergent_tiles)
            .unwrap(),
        ServeOutcome::Alarm(Alarm::Rollback { .. })
    ));
    assert!(fork_client.is_alarmed());

    // 5. Corrupting a tile on an honest extension also maps InconsistentRoot -> Ok(None), raising
    // an alarm rather than a transport error.
    let mut honest_ext = log.truncated(300);
    honest_ext.append(b"honest-entry");
    let cp_ext = keys.cosigned(&honest_ext.checkpoint(), &[0, 1], 40_000);
    let mut bad_tiles = TileSet::default();
    let all_ext = tile_map(&honest_ext, 301);
    for path in consistency_tiles(300, 301).unwrap() {
        let mut bytes = all_ext[&path].clone();
        bytes[0] ^= 0x01; // tamper with hash tile
        bad_tiles.insert(path, bytes);
    }
    assert!(matches!(
        client.serve(&cp_ext, 40_500, &bad_tiles).unwrap(),
        ServeOutcome::Alarm(Alarm::Rollback { .. })
    ));
    assert!(client.is_alarmed());
}
