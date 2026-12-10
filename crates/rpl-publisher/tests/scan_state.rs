//! `seal_once_with_state`: the publisher's saved seal scan state. A resumed run gives the same
//! results as a run that scans from leaf 0 and reads only the new entries; a fork or rollback
//! against the saved head stops; nothing is saved after an alarm; and a state that is missing,
//! undecodable, another log's or another verifier's, or whose latest seal doesn't re-verify,
//! means a scan from leaf 0. No network.

mod common;

use common::{MemMirror, MemStore, ORIGIN, World, all_entries, config, run, run_with_state};
use rpl_publisher::{ErrorClass, PublishError, ScanStateEvent, SealOutcome};
use rpl_tlog::{SealScanState, SealScanner, memlog::MemLog, tiles::TileSet};

/// The entry bundles among `paths`, by bundle index.
fn bundle_indexes(paths: &[String]) -> Vec<u64> {
    paths
        .iter()
        .filter_map(|p| p.strip_prefix("tile/entries/"))
        .map(|p| p[..3].parse().unwrap())
        .collect()
}

/// The state of a scan from leaf 0 of the log's checkpoint at `size`, from the log's tiles.
fn full_state(world: &World, size: u64) -> SealScanState {
    let policy = world.policy();
    let m = policy.open(&world.note_at(size)).unwrap();
    let mut set = TileSet::default();
    for (p, b) in &world.state.borrow().tiles {
        set.insert(p.clone(), b.clone());
    }
    SealScanner::scan_tiles(&policy, &m, &set)
        .unwrap()
        .state()
        .unwrap()
}

/// The checkpoint the run's newest scan read: `M` after a seal, else the log's.
fn newest_head(world: &World, outcome: &SealOutcome) -> u64 {
    match outcome {
        SealOutcome::Sealed { mirrored, .. } => mirrored.size,
        _ => world.checkpoint().size,
    }
}

fn saved(store: &MemStore) -> SealScanState {
    SealScanState::from_bytes(store.bytes.borrow().as_ref().expect("a saved state")).unwrap()
}

/// The saved state's lines, with line `i` replaced by `with`.
fn with_line(store: &MemStore, i: usize, with: &str) -> Vec<u8> {
    let bytes = store.bytes.borrow().clone().unwrap();
    let mut lines: Vec<String> = String::from_utf8(bytes)
        .unwrap()
        .split_inclusive('\n')
        .map(str::to_owned)
        .collect();
    lines[i] = format!("{with}\n");
    lines.concat().into_bytes()
}

/// Two identical worlds, one run with a store and one without, step by step: the same outcomes,
/// the same mirror, the saved state always the state of a scan from leaf 0 of the newest head,
/// and the resumed runs never read an entry bundle wholly before the saved head and the latest
/// seal (the run without state reads them all, every time).
#[tokio::test]
async fn a_resumed_run_equals_a_full_scan_run() {
    let (a, b) = (World::new(), World::new());
    let (ma, mb) = (MemMirror::default(), MemMirror::default());
    let (ca, cb) = (config(&a), config(&b));
    let store = MemStore::default();
    for (step, add) in [300, 0, 3, 1, 0, 260, 2].into_iter().enumerate() {
        a.add_entries(add);
        b.add_entries(add);
        let before = store.bytes.borrow().as_ref().map(|_| saved(&store));
        a.tile_gets.borrow_mut().clear();
        b.tile_gets.borrow_mut().clear();
        let ra = run(&a, &ca, &ma).await.unwrap();
        let rb = run_with_state(&b, &cb, &mb, &store).await.unwrap();
        assert_eq!(ra, rb, "step {step}");
        assert_eq!(*ma.notes.borrow(), *mb.notes.borrow(), "step {step}");
        if add == 0 {
            assert!(
                matches!(rb, SealOutcome::Idle { .. }),
                "step {step}: {rb:?}"
            );
        } else {
            assert!(
                matches!(rb, SealOutcome::Sealed { .. }),
                "step {step}: {rb:?}"
            );
        }

        // The saved state is a full scan's, of the newest head.
        let head = newest_head(&b, &rb);
        assert_eq!(
            store.bytes.borrow().as_deref(),
            Some(full_state(&b, head).to_bytes().as_slice()),
            "step {step}"
        );

        let events = store.take_events();
        let read = bundle_indexes(&b.tile_gets.borrow());
        match before {
            None => {
                assert_eq!(
                    events,
                    [
                        ScanStateEvent::Discarded {
                            reason: "nothing saved".into()
                        },
                        ScanStateEvent::Saved { size: head }
                    ]
                );
                assert!(read.contains(&0));
            }
            Some(before) => {
                assert_eq!(
                    events[0],
                    ScanStateEvent::Resumed {
                        from: before.head().size,
                        to: before.head().size + add as u64
                    },
                    "step {step}"
                );
                // Nothing below the saved head and the latest seal is read.
                let low = before.head().size.min(before.floor()) / 256;
                assert!(read.iter().all(|&i| i >= low), "step {step}: {read:?}");
                // A scan from leaf 0 reads bundle 0 every time.
                assert!(bundle_indexes(&a.tile_gets.borrow()).contains(&0));
                if low > 0 {
                    assert!(!read.contains(&0), "step {step}: {read:?}");
                }
                if add == 0 {
                    // Idle and unchanged: nothing saved.
                    assert_eq!(events.len(), 1, "step {step}: {events:?}");
                }
            }
        }
    }
    assert!(store.saves.get() >= 5);
}

/// Replaces the log's history with a fork (entry 1 rewritten) one entry longer.
fn fork(world: &World) {
    let mut st = world.state.borrow_mut();
    let mut f = MemLog::new(ORIGIN);
    for (i, e) in all_entries(&st.log).iter().enumerate() {
        f.append(if i == 1 { b"rewritten entry 1" } else { e });
    }
    f.append(b"after the fork");
    st.log = f;
    let size = st.log.size();
    let tiles = st.log.tiles_for(size);
    st.tiles.extend(tiles);
    st.published = size;
}

#[tokio::test]
async fn a_fork_against_the_saved_state_stops() {
    let world = World::new();
    world.add_entries(5);
    let cfg = config(&world);
    let store = MemStore::default();
    run_with_state(&world, &cfg, &MemMirror::default(), &store)
        .await
        .unwrap();
    let good = store.bytes.borrow().clone();
    let saves = store.saves.get();
    fork(&world);
    // A fresh mirror, so only the saved state stands against the fork.
    let err = run_with_state(&world, &cfg, &MemMirror::default(), &store)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, PublishError::ScanStateFork { saved, served }
            if saved.size == 7 && served.size == 8),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(*store.bytes.borrow(), good, "nothing saved");
    assert_eq!(store.saves.get(), saves);
    // Every later run stops the same way: it never falls back to a full scan.
    assert!(matches!(
        run_with_state(&world, &cfg, &MemMirror::default(), &store).await,
        Err(PublishError::ScanStateFork { .. })
    ));
}

#[tokio::test]
async fn a_rollback_below_the_saved_head_stops() {
    let world = World::new();
    world.add_entries(5);
    let cfg = config(&world);
    let store = MemStore::default();
    run_with_state(&world, &cfg, &MemMirror::default(), &store)
        .await
        .unwrap();
    let head = saved(&store).head().size;
    world.state.borrow_mut().published = head - 1;
    let err = run_with_state(&world, &cfg, &MemMirror::default(), &store)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, PublishError::ScanStateFork { saved, served }
            if saved.size == head && served.size == head - 1),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Safety);
}

#[tokio::test]
async fn a_tampered_saved_root_stops() {
    let world = World::new();
    world.add_entries(5);
    let cfg = config(&world);
    let mirror = MemMirror::default();
    let store = MemStore::default();
    run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    world.add_entries(2);
    let tampered = with_line(&store, 7, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");
    *store.bytes.borrow_mut() = Some(tampered.clone());
    let err = run_with_state(&world, &cfg, &mirror, &store)
        .await
        .unwrap_err();
    assert!(matches!(err, PublishError::ScanStateFork { .. }), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(store.bytes.borrow().as_deref(), Some(tampered.as_slice()));
}

#[tokio::test]
async fn nothing_is_saved_after_an_alarm() {
    let world = World::new();
    world.add_entries(5);
    let cfg = config(&world);
    let mirror = MemMirror::default();
    let store = MemStore::default();
    let SealOutcome::Sealed { seal, .. } =
        run_with_state(&world, &cfg, &mirror, &store).await.unwrap()
    else {
        panic!("sealed");
    };
    let good = store.bytes.borrow().clone();
    // A second record for the counted size, signed by the log: an alarm after the saved head.
    let dup = world.record_over(seal.checkpoint.size);
    world.append_unpublished(&dup);
    world.add_entries(1);
    let err = run_with_state(&world, &cfg, &mirror, &store)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, PublishError::ScanAlarms(a) if a.len() == 1),
        "{err:?}"
    );
    assert_eq!(*store.bytes.borrow(), good, "nothing saved");
    assert_eq!(store.saves.get(), 1);
    // A scan from leaf 0 with no state: the same alarm, and still nothing saved.
    let fresh = MemStore::default();
    assert!(matches!(
        run_with_state(&world, &cfg, &mirror, &fresh).await,
        Err(PublishError::ScanAlarms(_))
    ));
    assert_eq!(fresh.saves.get(), 0);
    assert!(fresh.bytes.borrow().is_none());
}

/// A state that can't be used: the run scans from leaf 0, succeeds, and saves the right state.
async fn discarded(bytes: Option<Vec<u8>>, fail_load: bool, reason: &str) {
    let world = World::new();
    world.add_entries(5);
    let cfg = config(&world);
    let mirror = MemMirror::default();
    let store = MemStore::default();
    run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    store.take_events();
    world.add_entries(3);
    if let Some(b) = bytes {
        *store.bytes.borrow_mut() = Some(b);
    }
    store.fail_load.set(fail_load);
    world.tile_gets.borrow_mut().clear();
    let outcome = run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    let events = store.take_events();
    match &events[0] {
        ScanStateEvent::Discarded { reason: r } => assert!(r.contains(reason), "{r}"),
        other => panic!("{other:?}"),
    }
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ScanStateEvent::Resumed { .. }))
    );
    assert!(bundle_indexes(&world.tile_gets.borrow()).contains(&0));
    if !fail_load {
        assert_eq!(
            store.bytes.borrow().as_deref(),
            Some(
                full_state(&world, newest_head(&world, &outcome))
                    .to_bytes()
                    .as_slice()
            )
        );
    }
}

#[tokio::test]
async fn an_unusable_state_means_a_full_scan() {
    discarded(
        Some(b"garbage".to_vec()),
        false,
        "malformed seal scan state: magic",
    )
    .await;
    discarded(None, true, "couldn't be read: injected load failure").await;
}

#[tokio::test]
async fn a_state_of_another_log_or_verifier_means_a_full_scan() {
    // Built from a real state with its origin or verifier line changed (still decodable).
    let world = World::new();
    world.add_entries(5);
    let store = MemStore::default();
    run_with_state(&world, &config(&world), &MemMirror::default(), &store)
        .await
        .unwrap();
    let other_log = with_line(&store, 4, "other.example/log");
    let other_verifier = with_line(&store, 1, "rpl-tlog/0.4.2 rpl-tsa/0.1.0");
    SealScanState::from_bytes(&other_log).unwrap();
    SealScanState::from_bytes(&other_verifier).unwrap();
    discarded(Some(other_log), false, "it is another log's").await;
    discarded(
        Some(other_verifier),
        false,
        "it was reached by rpl-tlog/0.4.2 rpl-tsa/0.1.0",
    )
    .await;
}

/// The latest counted seal re-verified from its entry: a state pointing it at another entry is
/// discarded (a scan from leaf 0), never trusted.
#[tokio::test]
async fn a_latest_seal_that_doesnt_reverify_means_a_full_scan() {
    let world = World::new();
    world.add_entries(5);
    // Two ordinary entries land between S and its record: the record is at 8, M is 9.
    world.state.borrow_mut().entries_before_record = 2;
    let cfg = config(&world);
    let mirror = MemMirror::default();
    let store = MemStore::default();
    run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    world.state.borrow_mut().entries_before_record = 0;
    let state = saved(&store);
    assert_eq!(state.head().size, 9);
    assert_eq!(state.counted_at().iter().collect::<Vec<_>>(), [(&6, &8)]);
    store.take_events();
    // Point it at entry 7 (an ordinary entry): consistent, decodable, wrong.
    let tampered = with_line(&store, 10, "6 7");
    SealScanState::from_bytes(&tampered).unwrap();
    discarded_on(&world, &cfg, &mirror, &store, tampered).await;
}

async fn discarded_on(
    world: &World,
    cfg: &rpl_publisher::PublisherConfig,
    mirror: &MemMirror,
    store: &MemStore,
    bytes: Vec<u8>,
) {
    *store.bytes.borrow_mut() = Some(bytes);
    world.add_entries(1);
    let outcome = run_with_state(world, cfg, mirror, store).await.unwrap();
    let events = store.take_events();
    assert!(
        matches!(&events[0], ScanStateEvent::Discarded { reason }
            if reason.contains("the latest counted seal (size 6, record 7) doesn't re-verify")),
        "{events:?}"
    );
    assert!(matches!(outcome, SealOutcome::Sealed { .. }));
    assert_eq!(
        store.bytes.borrow().as_deref(),
        Some(
            full_state(world, newest_head(world, &outcome))
                .to_bytes()
                .as_slice()
        )
    );
}

#[tokio::test]
async fn a_failed_save_is_reported_not_fatal() {
    let world = World::new();
    world.add_entries(5);
    let cfg = config(&world);
    let mirror = MemMirror::default();
    let store = MemStore::default();
    run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    let first = saved(&store);
    store.take_events();
    world.add_entries(2);
    store.fail_save.set(true);
    let outcome = run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    assert!(matches!(outcome, SealOutcome::Sealed { .. }));
    let events = store.take_events();
    assert!(matches!(
        events.last(),
        Some(ScanStateEvent::SaveFailed { error }) if error == "injected save failure"
    ));
    assert_eq!(saved(&store), first, "the old state stays");
    // The next run resumes from the old state.
    store.fail_save.set(false);
    world.add_entries(1);
    run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    assert!(matches!(
        store.take_events()[0],
        ScanStateEvent::Resumed { from, .. } if from == first.head().size
    ));
}
