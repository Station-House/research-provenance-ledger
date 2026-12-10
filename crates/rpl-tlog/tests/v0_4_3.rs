//! Tests for v0.4.3 (additive): a tile that doesn't authenticate against the newer checkpoint's
//! root is a read error, never a verdict about the log. `TileSet::prove_consistency` separates
//! it from authenticated tiles showing a fork; `impl ConsistencyProofs for TileSet` answers
//! "no proof" (`Ok(None)`, so a client alarms) only for the latter, and the seal scan raises no
//! alarm from an unauthenticated tile.
//!
//! The timestamp tokens are TEST-ONLY tokens signed with the fixture authorities in
//! `tests/fixtures/tsa` (`common::tsa`).

mod common;

use std::collections::BTreeMap;

use rpl_tlog::{
    Alarm, BootstrapPhase, Checkpoint, ClientState, CompareError, ConsistencyProofs, EMPTY_HASH,
    Genesis, GenesisParams, Hash, LogSigner, SealAlarm, SealRequest, SealScanner, ServeOutcome,
    TileError, WitnessPolicy,
    memlog::MemLog,
    seal::ScanError,
    tiles::{TilePath, TileSet, consistency_tiles, entry_bundles},
};

use common::{CODE3, TestKeys, composite_key, rng, tsa};

const ORIGIN: &str = "example.org/rpl-tile-auth-test";
/// A `genTime` inside the fixture certificates' validity.
const T0: u64 = 1_800_000_000;

fn build_log(count: u64) -> MemLog {
    let mut log = MemLog::new(ORIGIN);
    for i in 0..count {
        log.append(format!("entry-{i:06}").as_bytes());
    }
    log
}

fn tile_map(log: &MemLog, size: u64) -> BTreeMap<TilePath, Vec<u8>> {
    log.tiles_for(size).into_iter().collect()
}

fn tileset_with(all: &BTreeMap<TilePath, Vec<u8>>, paths: &[TilePath]) -> TileSet {
    let mut set = TileSet::default();
    for path in paths {
        set.insert(path.clone(), all[path].clone());
    }
    set
}

/// A named way to corrupt a tile's bytes.
type Tamper = (&'static str, fn(&mut Vec<u8>));

/// `set` with the tile at `path` corrupted by `tamper`.
fn tampered(set: &TileSet, path: &str, tamper: impl FnOnce(&mut Vec<u8>)) -> TileSet {
    let mut bytes = set.get(path).unwrap().to_vec();
    tamper(&mut bytes);
    let mut out = set.clone();
    out.insert(path.to_owned(), bytes);
    out
}

/// Every tampered hash tile a consistency proof reads (a flipped byte, a truncated tile, an
/// overlong one) is `Err(InconsistentRoot)` from `prove_consistency` and from the
/// `ConsistencyProofs` impl: a read error, not "no proof". The old `consistency_proof` keeps
/// its documented behaviour.
#[test]
fn a_tampered_hash_tile_is_a_read_error_not_a_verdict() {
    let log = build_log(600);
    for (old_size, new_size) in [(10, 300), (10, 600), (255, 257), (300, 600), (599, 600)] {
        let old = log.checkpoint_at(old_size);
        let new = log.checkpoint_at(new_size);
        let all = tile_map(&log, new_size);
        let planned = consistency_tiles(old_size, new_size).unwrap();
        assert_ne!(planned.len(), 0);
        let good = tileset_with(&all, &planned);
        let proof = good.prove_consistency(&old, &new).unwrap().unwrap();
        assert_eq!(good.consistency_proof(&old, &new).unwrap(), proof);
        assert_eq!(
            ConsistencyProofs::consistency_proof(&good, &old, &new).unwrap(),
            Some(proof)
        );

        let tampers: [Tamper; 4] = [
            ("first byte", |b| b[0] ^= 0x01),
            ("last byte", |b| {
                let last = b.len() - 1;
                b[last] ^= 0x80;
            }),
            ("truncated", |b| b.truncate(b.len() - 1)),
            ("overlong", |b| b.push(0)),
        ];
        for target in &planned {
            for (what, tamper) in tampers {
                let bad = tampered(&good, target, tamper);
                let ctx = format!("{old_size}->{new_size}, {target}, {what}");
                assert!(
                    matches!(
                        bad.prove_consistency(&old, &new),
                        Err(TileError::InconsistentRoot)
                    ),
                    "{ctx}"
                );
                assert!(
                    matches!(
                        ConsistencyProofs::consistency_proof(&bad, &old, &new),
                        Err(TileError::InconsistentRoot)
                    ),
                    "{ctx}"
                );
                // Unchanged (documented conflation).
                assert!(
                    matches!(
                        bad.consistency_proof(&old, &new),
                        Err(TileError::InconsistentRoot)
                    ),
                    "{ctx}"
                );
            }
        }
    }
}

/// A tampered tile for a genuinely forked `new` is still no verdict: an alarm needs tiles that
/// authenticate against `new.root`.
#[test]
fn a_tampered_tile_on_a_fork_is_still_no_verdict() {
    let log = build_log(300);
    let mut fork = log.truncated(200);
    for i in 200..305_u64 {
        fork.append(format!("fork-entry-{i}").as_bytes());
    }
    let old = log.checkpoint();
    let new = fork.checkpoint();
    let all = tile_map(&fork, 305);
    let planned = consistency_tiles(300, 305).unwrap();
    let good = tileset_with(&all, &planned);
    assert_eq!(good.prove_consistency(&old, &new).unwrap(), None);
    for target in &planned {
        let bad = tampered(&good, target, |b| b[0] ^= 0x01);
        assert!(
            matches!(
                bad.prove_consistency(&old, &new),
                Err(TileError::InconsistentRoot)
            ),
            "{target}"
        );
    }
}

/// The verdicts: authenticated tiles that don't prove `old`, equal sizes with different roots,
/// and empty trees with a root other than `EMPTY_HASH` are `Ok(None)`; the trivial extensions
/// are `Ok(Some([]))`; the caller's range errors and missing tiles are unchanged.
#[test]
fn prove_consistency_verdicts_and_errors() {
    let log = build_log(300);
    let all = tile_map(&log, 300);
    let old = log.checkpoint_at(10);
    let new = log.checkpoint();
    let planned = consistency_tiles(10, 300).unwrap();
    let good = tileset_with(&all, &planned);

    // A forked `old` against `new`'s authenticated tiles.
    let mut forked_old = old.clone();
    forked_old.root.0[0] ^= 0xFF;
    assert_eq!(good.prove_consistency(&forked_old, &new).unwrap(), None);
    assert_eq!(
        ConsistencyProofs::consistency_proof(&good, &forked_old, &new).unwrap(),
        None
    );
    assert!(matches!(
        good.consistency_proof(&forked_old, &new),
        Err(TileError::InconsistentRoot)
    ));

    // Equal sizes.
    let mut wrong_same = new.clone();
    wrong_same.root.0[0] ^= 0x01;
    assert_eq!(good.prove_consistency(&new, &wrong_same).unwrap(), None);
    assert_eq!(
        TileSet::default().prove_consistency(&new, &new).unwrap(),
        Some(vec![])
    );

    // Empty trees.
    let genesis = Checkpoint::genesis(ORIGIN);
    let bad_empty = Checkpoint {
        origin: ORIGIN.into(),
        size: 0,
        root: Hash([0xAA; 32]),
    };
    assert_eq!(genesis.root, EMPTY_HASH);
    assert_eq!(good.prove_consistency(&bad_empty, &new).unwrap(), None);
    assert_eq!(good.prove_consistency(&genesis, &bad_empty).unwrap(), None);
    assert_eq!(
        good.prove_consistency(&genesis, &genesis).unwrap(),
        Some(vec![])
    );
    assert_eq!(
        good.prove_consistency(&genesis, &new).unwrap(),
        Some(vec![])
    );

    // Errors as before.
    assert!(matches!(
        good.prove_consistency(&new, &old),
        Err(TileError::InvalidRange)
    ));
    let other_origin = Checkpoint {
        origin: "other.example/log".into(),
        ..new.clone()
    };
    assert!(matches!(
        good.prove_consistency(&old, &other_origin),
        Err(TileError::InvalidRange)
    ));
    let mut partial = TileSet::default();
    for path in &planned[1..] {
        partial.insert(path.clone(), all[path].clone());
    }
    match partial.prove_consistency(&old, &new) {
        Err(TileError::MissingTile(p)) => assert_eq!(p, planned[0]),
        other => panic!("expected MissingTile, got {other:?}"),
    }
}

/// `ClientState` over a `TileSet`: a tampered tile on an honest extension returns the error and
/// leaves the state as it was (no alarm, nothing accepted), and the same for a mirror
/// comparison; a genuine fork and an equal-size root mismatch still raise `Alarm::Rollback`.
#[test]
fn client_state_alarms_only_on_authenticated_evidence() {
    let keys = TestKeys::new(ORIGIN, 3, 1);
    let log = build_log(301);
    let cp300 = log.checkpoint_at(300);
    let cosigned300 = keys.cosigned(&cp300, &[0, 1], 10_000);
    let mut client = ClientState::new(ORIGIN);
    assert_eq!(
        client
            .serve(&cosigned300, 10_500, &TileSet::default())
            .unwrap(),
        ServeOutcome::Accepted
    );
    let before = client.snapshot();

    // An honest extension, with each of its tiles tampered in turn.
    let cp301 = log.checkpoint_at(301);
    let cosigned301 = keys.cosigned(&cp301, &[0, 1], 20_000);
    let all = tile_map(&log, 301);
    let planned = consistency_tiles(300, 301).unwrap();
    let good = tileset_with(&all, &planned);
    for target in &planned {
        let bad = tampered(&good, target, |b| b[0] ^= 0x01);
        assert!(
            matches!(
                client.serve(&cosigned301, 20_500, &bad),
                Err(TileError::InconsistentRoot)
            ),
            "{target}"
        );
        assert_eq!(client.snapshot(), before, "{target}");
        assert!(!client.is_alarmed());

        // A mirror holding the extension: the comparison's proof read fails the same way.
        let mut comparing = client.clone();
        assert!(
            matches!(
                comparing.compare(0, &[cosigned300.clone(), cosigned301.clone()], &bad),
                Err(CompareError::Proof(TileError::InconsistentRoot))
            ),
            "{target}"
        );
        assert_eq!(comparing.snapshot(), before, "{target}");
    }
    // The untampered tiles accept it.
    let mut honest = client.clone();
    assert_eq!(
        honest.serve(&cosigned301, 20_500, &good).unwrap(),
        ServeOutcome::Accepted
    );
    assert!(!honest.is_alarmed());

    // A genuine fork, with tiles authenticated against its own root: Alarm::Rollback.
    let mut fork = log.truncated(200);
    for i in 200..305_u64 {
        fork.append(format!("fork-entry-{i}").as_bytes());
    }
    let cp_fork = keys.cosigned(&fork.checkpoint(), &[0, 1], 30_000);
    let fork_tiles = tileset_with(&tile_map(&fork, 305), &consistency_tiles(300, 305).unwrap());
    let mut forked = client.clone();
    assert!(matches!(
        forked.serve(&cp_fork, 30_500, &fork_tiles).unwrap(),
        ServeOutcome::Alarm(Alarm::Rollback { .. })
    ));
    assert!(forked.is_alarmed());

    // Equal sizes, different roots: Alarm::Rollback (no tiles needed).
    let mut same_size = cp300.clone();
    same_size.root.0[0] ^= 0x01;
    let cp_same = keys.cosigned(&same_size, &[0, 1], 40_000);
    let mut split = client.clone();
    assert!(matches!(
        split.serve(&cp_same, 40_500, &TileSet::default()).unwrap(),
        ServeOutcome::Alarm(Alarm::Rollback { .. })
    ));
    assert!(split.is_alarmed());
}

/// The seal scan: a log-signed seal record whose root isn't the log's raises
/// `SealAlarm::InconsistentRoot` from authenticated tiles, but the same record spliced into
/// another log's entry bundle (a tampered bundle), or any tampered hash tile, is
/// `ScanError::Tile`: the scan returns no scanner, so no alarm.
#[test]
fn the_seal_scan_alarms_only_on_authenticated_tiles() {
    let key = composite_key(CODE3, 97);
    let genesis = Genesis::new(GenesisParams {
        origin: ORIGIN.into(),
        log_keys: vec![key.public_key().clone()],
        witnesses: vec![],
        k: 0,
        timestamp_authorities: tsa::authorities(),
        k_tsa: 3,
        bootstrap: BootstrapPhase::TimestampAuthority,
    })
    .unwrap();
    let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
    let signer = LogSigner::new(&genesis, key, rng(97)).unwrap();
    let mut base = MemLog::new(ORIGIN);
    base.append(genesis.as_bytes());
    for i in 1..4u8 {
        base.append(format!("entry {i}").as_bytes());
    }
    // A seal record signed by the log key for size 3 with a root that isn't the log's.
    let bad_cp = Checkpoint {
        root: Hash([5; 32]),
        ..base.checkpoint_at(3)
    };
    let imprint =
        rpl_tlog::rpl_tsa::checkpoint_imprint(&bad_cp.origin, bad_cp.size, &bad_cp.root.0);
    let bad_record = SealRequest {
        checkpoint: bad_cp.clone(),
        tokens: ["a", "b", "c"]
            .iter()
            .map(|c| tsa::token(c, &imprint, T0))
            .collect(),
    }
    .sign(&signer)
    .unwrap();

    let scan = |log: &MemLog, tiles: &TileSet| {
        let m = policy
            .open(&signer.sign_checkpoint(&log.checkpoint()).unwrap())
            .unwrap();
        SealScanner::scan_tiles(&policy, &m, tiles)
    };
    let all_tiles = |log: &MemLog| {
        let mut set = TileSet::default();
        for (p, b) in log.tiles_for(log.size()) {
            set.insert(p, b);
        }
        set
    };

    // The log that holds the record: authenticated evidence, an alarm.
    let mut evil = base.clone();
    let i_bad = evil.append(bad_record.as_bytes());
    evil.append(b"cover");
    let evil_tiles = all_tiles(&evil);
    let alarmed = scan(&evil, &evil_tiles).unwrap();
    assert_eq!(
        alarmed.alarms(),
        [SealAlarm::InconsistentRoot {
            leaf_index: i_bad,
            checkpoint: bad_cp,
        }]
    );

    // An honest log of the same size; a party on the path serves it the evil log's bundle.
    let mut honest = base.clone();
    honest.append(b"an ordinary entry");
    honest.append(b"cover");
    let honest_tiles = all_tiles(&honest);
    assert_eq!(scan(&honest, &honest_tiles).unwrap().alarms(), []);
    let bundle = entry_bundles(0..honest.size(), honest.size()).unwrap();
    assert_eq!(bundle.len(), 1);
    let mut spliced = honest_tiles.clone();
    spliced.insert(
        bundle[0].clone(),
        evil_tiles.get(&bundle[0]).unwrap().to_vec(),
    );
    assert!(matches!(
        scan(&honest, &spliced),
        Err(ScanError::Tile(TileError::InconsistentRoot))
    ));
    // A bundle broken in framing is malformed: also an error, no scanner.
    let broken = tampered(&honest_tiles, &bundle[0], |b| b.push(0));
    assert!(matches!(
        scan(&honest, &broken),
        Err(ScanError::Tile(TileError::MalformedBundle))
    ));

    // Every hash tile of the evil log tampered in turn: an error, never a scanner (or an alarm).
    let hash_tiles: Vec<TilePath> = evil
        .tiles_for(evil.size())
        .into_iter()
        .map(|(p, _)| p)
        .filter(|p| !p.starts_with("tile/entries/"))
        .collect();
    assert_ne!(hash_tiles.len(), 0);
    for target in &hash_tiles {
        let bad = tampered(&evil_tiles, target, |b| b[0] ^= 0x01);
        assert!(
            matches!(
                scan(&evil, &bad),
                Err(ScanError::Tile(TileError::InconsistentRoot))
            ),
            "{target}"
        );
    }
}
