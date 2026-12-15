//! `check_mirror`'s refusals (m4, M3, M5): an entry without a seal, out-of-order entries, a head
//! that isn't the largest entry, a forked entry, a stale, missing or foreign readers' copy of the
//! head, and options out of range. No network.

mod common;

use common::{MemMirror, MockClock, MockHttp, PublishedCopy, World, config, options, run};
use rpl_publisher::{ConfigError, ErrorClass, Options, PublishError, check_mirror};
use rpl_tlog::memlog::MemLog;

async fn check(
    world: &World,
    mirror: &MemMirror,
) -> Result<rpl_publisher::MirrorReport, PublishError> {
    check_with(world, mirror, &options()).await
}

async fn check_with(
    world: &World,
    mirror: &MemMirror,
    options: &Options,
) -> Result<rpl_publisher::MirrorReport, PublishError> {
    let cfg = config(world);
    check_mirror(
        cfg.log(),
        options,
        &MockHttp(world),
        mirror,
        &MockClock(world),
    )
    .await
}

#[tokio::test]
async fn an_entry_without_a_counted_seal_is_refused() {
    let world = World::new();
    world.add_entries(3);
    let mirror = MemMirror::default();
    mirror.notes.borrow_mut().push(world.note_at(3));
    let err = check(&world, &mirror).await.unwrap_err();
    assert!(
        matches!(err, PublishError::MirroredWithoutSeal { size: 3 }),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Safety);
}

#[tokio::test]
async fn entries_out_of_order_and_a_head_that_is_not_the_largest_are_refused() {
    let world = World::new();
    world.add_entries(5);
    let mirror = MemMirror::default();
    mirror
        .notes
        .borrow_mut()
        .extend([world.note_at(5), world.note_at(3)]);
    let err = check(&world, &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::MirrorCorrupt(_)), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);

    let mirror = MemMirror::default();
    mirror
        .notes
        .borrow_mut()
        .extend([world.note_at(3), world.note_at(5)]);
    *mirror.head_override.borrow_mut() = Some(world.note_at(3));
    let err = check(&world, &mirror).await.unwrap_err();
    assert!(
        matches!(&err, PublishError::MirrorCorrupt(m) if m.contains("largest")),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_forked_entry_is_refused() {
    let world = World::new();
    world.add_entries(4);
    let mut fork = MemLog::new(common::ORIGIN);
    fork.append(world.genesis.as_bytes());
    fork.append(b"forked entry 1");
    let mirror = MemMirror::default();
    mirror
        .notes
        .borrow_mut()
        .push(world.sign(&fork.checkpoint()));
    let err = check(&world, &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::Inconsistent { .. }), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);
}

/// M3: the readers' copy of the head must be byte-identical to the head. Missing, or an
/// earlier entry (an interrupted publish), is a mirror error (exit 5); anything else, including
/// the head's checkpoint with a changed signature, is a safety alarm (exit 4).
#[tokio::test]
async fn the_published_head_must_be_the_head() {
    let world = World::new();
    world.add_entries(2);
    let mirror = MemMirror::default();
    let cfg = config(&world);
    run(&world, &cfg, &mirror).await.unwrap();
    let first = mirror.notes.borrow().last().cloned().unwrap();
    let first_size = mirror.head_checkpoint().unwrap().size;
    world.add_entries(1);
    run(&world, &cfg, &mirror).await.unwrap();
    let head = mirror.notes.borrow().last().cloned().unwrap();
    let head_size = mirror.head_checkpoint().unwrap().size;
    check(&world, &mirror).await.unwrap();

    *mirror.published.borrow_mut() = Some(PublishedCopy::Missing);
    let err = check(&world, &mirror).await.unwrap_err();
    assert!(
        matches!(err, PublishError::StaleHeadCopy { copy: None, head } if head == head_size),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Mirror);
    assert_eq!(err.class().exit_code(), 5);

    *mirror.published.borrow_mut() = Some(PublishedCopy::Bytes(first));
    let err = check(&world, &mirror).await.unwrap_err();
    assert!(
        matches!(err, PublishError::StaleHeadCopy { copy: Some(s), .. } if s == first_size),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Mirror);

    let mut stripped = head.clone();
    let n = stripped.len();
    stripped[n - 100] ^= 0x01;
    let forged = world.sign(&mirror.head_checkpoint().unwrap());
    assert_ne!(forged, head, "hedged signing: other signature bytes");
    for (what, copy) in [
        ("garbage", b"not a note\n".to_vec()),
        ("a corrupted signature", stripped),
        ("the head re-signed", forged),
        ("empty", Vec::new()),
    ] {
        *mirror.published.borrow_mut() = Some(PublishedCopy::Bytes(copy));
        let err = check(&world, &mirror).await.unwrap_err();
        assert!(
            matches!(err, PublishError::BadHeadCopy(_)),
            "{what}: {err:?}"
        );
        assert_eq!(err.class(), ErrorClass::Safety, "{what}");
        assert_eq!(err.class().exit_code(), 4);
    }

    // A published head with no entries at all.
    let empty = MemMirror::default();
    *empty.published.borrow_mut() = Some(PublishedCopy::Bytes(head));
    let err = check(&world, &empty).await.unwrap_err();
    assert!(matches!(err, PublishError::BadHeadCopy(_)), "{err:?}");
}

/// M5: options out of range are a configuration error (exit 1), never a panic.
#[tokio::test]
async fn options_out_of_range_are_refused_not_a_panic() {
    let world = World::new();
    world.add_entries(1);
    let mirror = MemMirror::default();
    for bad in [
        Options {
            tile_concurrency: 0,
            ..options()
        },
        Options {
            http_timeout_ms: 0,
            ..options()
        },
        Options {
            max_entry_size: 0,
            ..options()
        },
        Options {
            poll_attempts: 0,
            ..options()
        },
    ] {
        let err = check_with(&world, &mirror, &bad).await.unwrap_err();
        assert!(
            matches!(err, PublishError::Config(ConfigError::Option(_))),
            "{err:?}"
        );
        assert_eq!(err.class(), ErrorClass::Config);
        assert_eq!(err.class().exit_code(), 1);
    }
}

/// `check_mirror_scan` reports exactly what `check_mirror` does, and serves every entry of the
/// log's checkpoint from the scan's authenticated tiles, with each entry's first counted seal.
#[tokio::test]
async fn check_mirror_scan_keeps_the_scan_and_the_entries() {
    let world = World::new();
    world.add_entries(3);
    let mirror = MemMirror::default();
    run(&world, &config(&world), &mirror).await.unwrap();
    world.add_entries(2);
    let cfg = config(&world);
    let opts = options();
    let (http, clock) = (MockHttp(&world), MockClock(&world));
    let scan = rpl_publisher::check_mirror_scan(cfg.log(), &opts, &http, &mirror, &clock)
        .await
        .unwrap();
    let report = check(&world, &mirror).await.unwrap();
    assert_eq!(scan.report(), &report);
    let size = report.log.size;
    assert_eq!(
        scan.mirror_head().map(|c| c.size),
        mirror.head_checkpoint().map(|c| c.size)
    );
    let all = common::all_entries(&world.state.borrow().log);
    assert_eq!(scan.entries(0..size).unwrap(), all);
    assert_eq!(scan.entries(2..4).unwrap(), all[2..4].to_vec());
    assert_eq!(scan.entries(3..3).unwrap(), Vec::<Vec<u8>>::new());
    assert!(scan.entries(0..size + 1).is_err());
    // Entries 1 to 3 are sealed by the one counted seal; the two after it aren't.
    let seal = scan.scan().first_seal_including(1).unwrap().unwrap();
    assert_eq!(seal.checkpoint().size, 4);
    assert!(
        scan.scan()
            .first_seal_including(size - 1)
            .unwrap()
            .is_none()
    );
}
