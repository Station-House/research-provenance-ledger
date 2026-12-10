//! A tile that doesn't authenticate against the log's signed root (a corrupted or tampered tile
//! from any party on the path) is a read fault, never a fork: `PublishError::TileRead`, transient
//! (exit 2), with nothing fetched, sealed or mirrored after it. Tiles that authenticate and show
//! another root at the mirror head's size are still `PublishError::Inconsistent`, a safety stop
//! (exit 4).

mod common;

use common::{MemMirror, MockClock, MockHttp, World, config, run};
use rpl_publisher::{ErrorClass, PublishError, check_mirror};
use rpl_tlog::{TileError, memlog::MemLog, tiles::consistency_tiles};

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
