//! A tile that doesn't authenticate against the log's signed root (a corrupted or tampered tile
//! from any party on the path) is a read fault, never a fork: `PublishError::TileRead`, transient
//! (exit 2), with nothing fetched, sealed or mirrored after it. Tiles that authenticate and show
//! another root at the mirror head's size are still `PublishError::Inconsistent`, a safety stop
//! (exit 4). A malformed entry bundle is `TileRead` too; `PublishError::Tiles` (a tile that
//! can't be planned or read as planned) stays a safety stop.

mod common;

use common::{MemMirror, MockClock, MockHttp, World, config, run};
use rpl_publisher::{ErrorClass, PublishError, SealOutcome, check_mirror};
use rpl_tlog::{
    TileError, TlogError,
    memlog::MemLog,
    tiles::{consistency_tiles, entry_bundles},
};

/// Flips one byte of the tile the log serves at `path`; returns the original bytes.
fn tamper(world: &World, path: &str) -> Vec<u8> {
    let mut st = world.state.borrow_mut();
    let tile = st.tiles.get_mut(path).unwrap();
    let original = tile.clone();
    tile[0] ^= 0x01;
    original
}

fn restore(world: &World, path: &str, bytes: Vec<u8>) {
    world
        .state
        .borrow_mut()
        .tiles
        .insert(path.to_owned(), bytes);
}

fn assert_read_fault(err: &PublishError) {
    assert!(
        matches!(err, PublishError::TileRead(TileError::InconsistentRoot)),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Transient, "{err:?}");
    assert_eq!(err.class().exit_code(), 2);
}

/// Step 1's proof that the log's `S` extends the mirror's head, with each tile it reads
/// tampered in turn: a transient read fault, not a fork; no token is fetched and nothing is
/// mirrored. With the tiles restored, the next run seals.
#[tokio::test]
async fn a_tampered_tile_in_the_head_proof_is_a_read_fault_not_a_fork() {
    let world = World::new();
    world.add_entries(3);
    let mirror = MemMirror::default();
    run(&world, &config(&world), &mirror).await.unwrap();
    let head = mirror.head_checkpoint().unwrap();
    let publishes = mirror.publishes.get();
    world.add_entries(2);
    let s = world.checkpoint();
    let paths = consistency_tiles(head.size, s.size).unwrap();
    assert_ne!(paths.len(), 0);
    let (tsa, seals) = (world.tsa_posts.get(), world.seal_posts.get());
    for path in &paths {
        let original = tamper(&world, path);
        let err = run(&world, &config(&world), &mirror).await.unwrap_err();
        assert_read_fault(&err);
        assert_eq!(world.tsa_posts.get(), tsa, "{path}: no token fetched");
        assert_eq!(world.seal_posts.get(), seals, "{path}: no seal posted");
        assert_eq!(
            mirror.publishes.get(),
            publishes,
            "{path}: nothing mirrored"
        );
        assert_eq!(mirror.head_checkpoint().unwrap(), head);
        restore(&world, path, original);
    }
    run(&world, &config(&world), &mirror).await.unwrap();
    assert!(mirror.head_checkpoint().unwrap().size > s.size);
}

/// A mirror head on another branch: with the log's tiles intact, `Inconsistent` (a fork, exit
/// 4); with one of them tampered, no verdict (exit 2), since only authenticated tiles prove a
/// fork.
#[tokio::test]
async fn a_fork_needs_authenticated_tiles() {
    let world = World::new();
    world.add_entries(4);
    let mut fork = MemLog::new(common::ORIGIN);
    fork.append(world.genesis.as_bytes());
    fork.append(b"entry 1");
    fork.append(b"forked entry 2");
    let fork_cp = fork.checkpoint();
    let mirror = MemMirror::default();
    mirror.notes.borrow_mut().push(world.sign(&fork_cp));

    let paths = consistency_tiles(fork_cp.size, world.checkpoint().size).unwrap();
    assert_ne!(paths.len(), 0);
    for path in &paths {
        let original = tamper(&world, path);
        let err = run(&world, &config(&world), &mirror).await.unwrap_err();
        assert_read_fault(&err);
        restore(&world, path, original);
    }
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::Inconsistent { .. }), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(err.class().exit_code(), 4);
    assert_eq!(world.tsa_posts.get(), 0, "stopped before any token");
    assert_eq!(world.seal_posts.get(), 0);
    assert_eq!(mirror.publishes.get(), 0);
}

/// `check_mirror`'s proof that the log extends each mirrored checkpoint: a tampered tile is a
/// read fault, and the mirror verifies once the tile is restored.
#[tokio::test]
async fn check_mirror_treats_a_tampered_tile_as_a_read_fault() {
    let world = World::new();
    world.add_entries(3);
    let mirror = MemMirror::default();
    run(&world, &config(&world), &mirror).await.unwrap();
    let head = mirror.head_checkpoint().unwrap();
    world.add_entries(2);
    let check = || async {
        let cfg = config(&world);
        check_mirror(
            cfg.log(),
            cfg.options(),
            &MockHttp(&world),
            &mirror,
            &MockClock(&world),
        )
        .await
    };
    let paths = consistency_tiles(head.size, world.checkpoint().size).unwrap();
    assert_ne!(paths.len(), 0);
    for path in &paths {
        let original = tamper(&world, path);
        assert_read_fault(&check().await.unwrap_err());
        restore(&world, path, original);
    }
    check().await.unwrap();
}

/// A malformed entry bundle (framing broken: an extra byte) is a read fault: `TileRead`, exit 2,
/// with no token fetched, no seal posted and nothing mirrored. With the bundle restored, the next
/// run seals.
#[tokio::test]
async fn a_malformed_bundle_is_a_read_fault() {
    let world = World::new();
    world.add_entries(3);
    let mirror = MemMirror::default();
    run(&world, &config(&world), &mirror).await.unwrap();
    let head = mirror.head_checkpoint().unwrap();
    let publishes = mirror.publishes.get();
    world.add_entries(2);
    let size = world.checkpoint().size;
    let bundles = entry_bundles(0..size, size).unwrap();
    let path = bundles.last().unwrap();
    let original = {
        let mut st = world.state.borrow_mut();
        let tile = st.tiles.get_mut(path).unwrap();
        let original = tile.clone();
        tile.push(0);
        original
    };
    let (tsa, seals) = (world.tsa_posts.get(), world.seal_posts.get());
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(
        matches!(err, PublishError::TileRead(TileError::MalformedBundle)),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Transient);
    assert_eq!(err.class().exit_code(), 2);
    assert_eq!(world.tsa_posts.get(), tsa, "no token fetched");
    assert_eq!(world.seal_posts.get(), seals, "no seal posted");
    assert_eq!(mirror.publishes.get(), publishes, "nothing mirrored");
    assert_eq!(mirror.head_checkpoint().unwrap(), head);

    restore(&world, path, original);
    assert!(matches!(
        run(&world, &config(&world), &mirror).await.unwrap(),
        SealOutcome::Sealed { .. }
    ));
    assert!(mirror.head_checkpoint().unwrap().size > size);
}

/// Step 7: the seal is posted and appended, then the tiles of `M` (every tile the append
/// wrote) are served corrupted. The run stops with `TileRead`, exit 2, before mirroring `M`. With
/// the tiles intact, the next run's step 4 catches up: it mirrors the log's checkpoint, which
/// covers the record, and posts no second seal.
#[tokio::test]
async fn a_tampered_tile_after_the_seal_stops_before_mirroring_and_the_next_run_catches_up() {
    let world = World::new();
    world.add_entries(3);
    let mirror = MemMirror::default();
    run(&world, &config(&world), &mirror).await.unwrap();
    let head = mirror.head_checkpoint().unwrap();
    let publishes = mirror.publishes.get();
    world.add_entries(2);
    let s = world.checkpoint();
    let seals = world.seal_posts.get();
    world.state.borrow_mut().corrupt_tiles_after_seal = true;

    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert_read_fault(&err);
    assert_eq!(world.seal_posts.get(), seals + 1, "the seal was posted");
    let m = world.checkpoint();
    assert!(m.size > s.size, "the record was appended");
    assert_eq!(mirror.publishes.get(), publishes, "M wasn't mirrored");
    assert_eq!(mirror.head_checkpoint().unwrap(), head);

    world.publish(); // The intact tiles again.
    match run(&world, &config(&world), &mirror).await.unwrap() {
        SealOutcome::CaughtUp { mirrored, seal } => {
            assert_eq!(mirrored, m);
            assert_eq!(seal.leaf_index, s.size);
            assert_eq!(seal.checkpoint, s);
        }
        other => panic!("expected CaughtUp, got {other:?}"),
    }
    assert_eq!(world.seal_posts.get(), seals + 1, "no second seal");
    assert_eq!(mirror.head_checkpoint().unwrap(), m);
}

/// The classes: `TileRead` (a tile that doesn't authenticate, a malformed bundle) is transient,
/// exit 2; `Tiles` (a tile still missing after its fetch, an invalid range, a `tlog` error) is a
/// safety stop, exit 4, whatever its payload.
#[test]
fn tiles_and_tile_read_classes() {
    for err in [
        PublishError::TileRead(TileError::InconsistentRoot),
        PublishError::TileRead(TileError::MalformedBundle),
    ] {
        assert_eq!(err.class(), ErrorClass::Transient, "{err:?}");
        assert_eq!(err.class().exit_code(), 2);
        assert!(
            err.to_string().starts_with("unauthenticated tile: "),
            "{err}"
        );
    }
    for err in [
        PublishError::Tiles(TileError::MissingTile("tile/0/000".into())),
        PublishError::Tiles(TileError::InvalidRange),
        PublishError::Tiles(TileError::Tlog(TlogError::InvalidTile)),
        PublishError::Tiles(TileError::InconsistentRoot),
        PublishError::Tiles(TileError::MalformedBundle),
    ] {
        assert_eq!(err.class(), ErrorClass::Safety, "{err:?}");
        assert_eq!(err.class().exit_code(), 4);
        assert!(err.to_string().starts_with("tiles: "), "{err}");
    }
}
