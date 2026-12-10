//! `seal_once_with_state`: the publisher's saved seal scan state. A resumed run gives the same
//! results as a run that scans from leaf 0 and reads only the new entries. A state is saved only
//! for a checkpoint the mirror holds: the mirror's head `H` once the scan reaches it clean, `S`
//! after a catch-up, `M` after it is mirrored; never past `H` after an error or an alarm. A
//! saved head the log doesn't extend stops; a stale checkpoint behaves as without state; a
//! tampered tile is a read fault, never a fork; a state that is missing, undecodable,
//! another log's, verifier's or policy's, above the mirror's head, or whose latest seal doesn't
//! re-verify, means a scan from leaf 0; and a store that can't be read stops the run
//! (transient), never a scan from leaf 0. No network.

mod common;

use base64::{Engine, prelude::BASE64_STANDARD};
use common::{
    FloorHeader, MemMirror, MemStore, ORIGIN, TsaMode, World, all_entries, config, key, run,
    run_with_state, tsa,
};
use rpl_publisher::{ErrorClass, PublishError, ScanStateEvent, SealOutcome};
use rpl_tlog::{
    BootstrapPhase, LogBinding, SealScanState, SealScanner, TileError, WitnessPolicy,
    memlog::MemLog,
    tiles::{TileSet, consistency_tiles, entry_bundles},
};

/// The entry bundles among `paths`, by bundle index.
fn bundle_indexes(paths: &[String]) -> Vec<u64> {
    paths
        .iter()
        .filter_map(|p| p.strip_prefix("tile/entries/"))
        .map(|p| p[..3].parse().unwrap())
        .collect()
}

/// A scan from leaf 0 of the log's checkpoint at `size`, from the log's tiles.
fn full_scan<'p>(world: &World, policy: &'p WitnessPolicy, size: u64) -> SealScanner<'p> {
    let m = policy.open(&world.note_at(size)).unwrap();
    let mut set = TileSet::default();
    for (p, b) in &world.state.borrow().tiles {
        set.insert(p.clone(), b.clone());
    }
    SealScanner::scan_tiles(policy, &m, &set).unwrap()
}

/// The state of a scan from leaf 0 of the log's checkpoint at `size`.
fn full_state(world: &World, size: u64) -> SealScanState {
    full_scan(world, &world.policy(), size).state().unwrap()
}

/// The mirror's head's size.
fn head_size(mirror: &MemMirror) -> u64 {
    mirror.head_checkpoint().unwrap().size
}

fn saved(store: &MemStore) -> SealScanState {
    SealScanState::from_bytes(store.bytes.borrow().as_ref().expect("a saved state")).unwrap()
}

/// The store holds exactly the state of a scan from leaf 0 of the checkpoint at `size`.
fn assert_saved_at(world: &World, store: &MemStore, size: u64) {
    assert_eq!(
        store.bytes.borrow().as_deref(),
        Some(full_state(world, size).to_bytes().as_slice()),
        "saved at {size}"
    );
}

/// The saved state's lines (0 magic, 1 verifier, 2 policy, 3 context prefix, 4 key-ID domain,
/// 5 origin, 6 pin, 7 size, 8 root, 9 floor, 10 count, 11.. counted), with line `i` replaced
/// by `with`.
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

/// The genesis policy built from its parts with these authorities, under the genesis's pin
/// kind (`from_parts` alone means signing-certificate pins; the world's genesis is format 3).
fn policy_from_parts(world: &World, authorities: &[rpl_tlog::TimestampAuthority]) -> WitnessPolicy {
    WitnessPolicy::from_parts(
        LogBinding::rpl(ORIGIN, world.genesis.pin()).unwrap(),
        &[key(7).public_key().clone()],
        &[],
        0,
        authorities,
        3,
        BootstrapPhase::TimestampAuthority,
    )
    .unwrap()
    .with_tsa_pin_kind(world.genesis.tsa_pin_kind())
}

/// The genesis policy with `tsa-d`'s second pin distrusted, built from its parts: it differs
/// from the genesis policy in that one pin only.
fn policy_without_d2(world: &World) -> WitnessPolicy {
    let mut authorities = tsa::authorities();
    authorities[3].pins.truncate(1);
    policy_from_parts(world, &authorities)
}

/// A world with a first seal mirrored and its state saved: `(world, mirror, store)`.
async fn sealed_once() -> (World, MemMirror, MemStore) {
    let world = World::new();
    world.add_entries(5);
    let (mirror, store) = (MemMirror::default(), MemStore::default());
    let outcome = run_with_state(&world, &config(&world), &mirror, &store)
        .await
        .unwrap();
    assert!(matches!(outcome, SealOutcome::Sealed { .. }), "{outcome:?}");
    assert_saved_at(&world, &store, head_size(&mirror));
    store.take_events();
    (world, mirror, store)
}

/// A copy of `mirror`'s entries in a new mirror.
fn copy_of(mirror: &MemMirror) -> MemMirror {
    let copy = MemMirror::default();
    copy.notes.borrow_mut().clone_from(&mirror.notes.borrow());
    copy
}

/// Two identical worlds, one run with a store and one without, step by step: the same outcomes,
/// the same mirror, the saved state always the state of a scan from leaf 0 of the mirror's head,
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

        // The saved state is a full scan's, of the mirror's head.
        let head = head_size(&mb);
        assert_saved_at(&b, &store, head);

        let events = store.take_events();
        let read = bundle_indexes(&b.tile_gets.borrow());
        match before {
            None => {
                // An empty mirror: nothing saved until M is mirrored.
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
                } else {
                    // The state at H is the one loaded: only M is saved.
                    assert_eq!(
                        events[1..],
                        [ScanStateEvent::Saved { size: head }],
                        "step {step}"
                    );
                }
            }
        }
    }
    assert_eq!(store.saves.get(), 5);
}

/// Replaces the log's history with another branch: its first `keep` entries with entry 1
/// rewritten, then `more` new ones. Its sizes must be above any the log signed (notes are
/// cached by size).
fn fork(world: &World, keep: usize, more: usize) {
    let mut st = world.state.borrow_mut();
    let mut f = MemLog::new(ORIGIN);
    for (i, e) in all_entries(&st.log).iter().take(keep).enumerate() {
        f.append(if i == 1 { b"rewritten entry 1" } else { e });
    }
    for i in 0..more {
        f.append(format!("after the fork {i}").as_bytes());
    }
    st.log = f;
    let size = st.log.size();
    let tiles = st.log.tiles_for(size);
    st.tiles.extend(tiles);
    st.published = size;
}

/// A mirror whose head is on another branch than the saved state (the saved head is below it):
/// the log extends the mirror's head but not the saved head, a safety stop, never a full scan.
#[tokio::test]
async fn a_saved_head_on_another_branch_than_the_mirror_stops() {
    let (world, _, store) = sealed_once().await;
    let good = store.bytes.borrow().clone();
    let saves = store.saves.get();
    let old = saved(&store).head().size;
    // The other branch: the entries before the seal record, entry 1 rewritten, then more.
    fork(&world, 6, 2);
    let cfg = config(&world);
    // A mirror of the forked log, kept without state.
    let other = MemMirror::default();
    run(&world, &cfg, &other).await.unwrap();
    assert!(head_size(&other) >= old);
    let err = run_with_state(&world, &cfg, &other, &store)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, PublishError::ScanStateFork { saved, .. } if saved.size == old),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(*store.bytes.borrow(), good, "nothing saved");
    assert_eq!(store.saves.get(), saves);
    // Every later run stops the same way: it never falls back to a full scan.
    assert!(matches!(
        run_with_state(&world, &cfg, &other, &store).await,
        Err(PublishError::ScanStateFork { .. })
    ));
}

#[tokio::test]
async fn a_tampered_saved_root_stops() {
    let (world, mirror, store) = sealed_once().await;
    world.add_entries(2);
    let tampered = with_line(&store, 8, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");
    *store.bytes.borrow_mut() = Some(tampered.clone());
    let err = run_with_state(&world, &config(&world), &mirror, &store)
        .await
        .unwrap_err();
    assert!(matches!(err, PublishError::ScanStateFork { .. }), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(store.bytes.borrow().as_deref(), Some(tampered.as_slice()));
}

/// A checkpoint read below the mirror's head is a rollback against the mirror, as without
/// state (never `ScanStateFork`).
#[tokio::test]
async fn a_stale_checkpoint_below_the_mirror_head_is_a_rollback_as_without_state() {
    let (world, mirror, store) = sealed_once().await;
    let h = head_size(&mirror);
    let good = store.bytes.borrow().clone();
    world.state.borrow_mut().published = h - 1;
    let cfg = config(&world);
    let with = run_with_state(&world, &cfg, &mirror, &store)
        .await
        .unwrap_err();
    let without = run(&world, &cfg, &mirror).await.unwrap_err();
    for err in [&with, &without] {
        assert!(
            matches!(err, PublishError::Rollback { mirrored, served }
                if mirrored.size == h && served.size == h - 1),
            "{err:?}"
        );
    }
    assert_eq!(*store.bytes.borrow(), good, "nothing saved");
}

/// The case decision (a) fixes: an idle run whose `S` is above the mirror's head (only a
/// reserved entry since the last seal) saves at `H`, not `S`, so a later stale read at `H` is
/// idle, exactly as without state.
#[tokio::test]
async fn a_stale_checkpoint_at_the_mirror_head_after_an_idle_run_is_idle() {
    let (world, mirror, store) = sealed_once().await;
    let twin = copy_of(&mirror);
    let cfg = config(&world);
    let h = head_size(&mirror);
    // An unsigned entry with the reserved prefix: ignored by the scan, nothing to seal.
    world.append_unpublished(b"rpl-seal-record/v1\nnot a record\n");
    world.publish();
    assert_eq!(world.checkpoint().size, h + 1);
    let idle = run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    assert!(
        matches!(&idle, SealOutcome::Idle { log, .. } if log.size == h + 1),
        "{idle:?}"
    );
    assert_eq!(saved(&store).head().size, h, "saved at H, not S");
    // The stale read at H.
    world.state.borrow_mut().published = h;
    let with = run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    let without = run(&world, &cfg, &twin).await.unwrap();
    assert!(
        matches!(&with, SealOutcome::Idle { log, .. } if log.size == h),
        "{with:?}"
    );
    assert_eq!(with, without);
    assert_saved_at(&world, &store, h);
}

#[tokio::test]
async fn nothing_is_saved_after_an_alarm() {
    let (world, mirror, store) = sealed_once().await;
    let h = head_size(&mirror);
    let seal = saved(&store).floor();
    let good = store.bytes.borrow().clone();
    // A second record for the counted size, signed by the log: an alarm after the saved head.
    let dup = world.record_over(seal);
    world.append_unpublished(&dup);
    world.add_entries(1);
    let cfg = config(&world);
    let err = run_with_state(&world, &cfg, &mirror, &store)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, PublishError::ScanAlarms(a) if a.len() == 1),
        "{err:?}"
    );
    assert_eq!(*store.bytes.borrow(), good, "nothing saved");
    assert_eq!(store.saves.get(), 1);
    // With no state: the same alarm. The scan to H was clean, so H's state is saved, and
    // nothing past it.
    let fresh = MemStore::default();
    assert!(matches!(
        run_with_state(&world, &cfg, &mirror, &fresh).await,
        Err(PublishError::ScanAlarms(_))
    ));
    assert_eq!(fresh.saves.get(), 1);
    assert_saved_at(&world, &fresh, h);
}

/// A run that stops after the scan to `H` (a token failure, a refused seal, a mirror failure at
/// step 8, an alarm at step 7) leaves the state at `H`, the clean scan of the mirror's head, and
/// nothing past it. It starts from no state, so the save at `H` shows.
async fn stops_after_h(
    set_up: impl Fn(&World, &MemMirror),
) -> (PublishError, World, MemMirror, MemStore) {
    let world = World::new();
    world.add_entries(5);
    let mirror = MemMirror::default();
    let cfg = config(&world);
    run(&world, &cfg, &mirror).await.unwrap();
    let h = head_size(&mirror);
    world.add_entries(3);
    set_up(&world, &mirror);
    let store = MemStore::default();
    let err = run_with_state(&world, &cfg, &mirror, &store)
        .await
        .unwrap_err();
    assert_eq!(head_size(&mirror), h, "nothing mirrored");
    assert_eq!(store.saves.get(), 1, "{err:?}");
    assert_saved_at(&world, &store, h);
    assert_eq!(
        store.take_events(),
        [
            ScanStateEvent::Discarded {
                reason: "nothing saved".into()
            },
            ScanStateEvent::Saved { size: h }
        ]
    );
    (err, world, mirror, store)
}

#[tokio::test]
async fn a_token_failure_saves_nothing_past_h() {
    let (err, ..) = stops_after_h(|w, _| {
        w.set_tsa("tsa-b", TsaMode::Status(500));
        w.set_tsa("tsa-c", TsaMode::Garbage);
    })
    .await;
    assert!(matches!(err, PublishError::Tokens(_)), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Transient);
}

#[tokio::test]
async fn a_refused_seal_saves_nothing_past_h() {
    let (err, ..) = stops_after_h(|w, _| {
        let mut st = w.state.borrow_mut();
        st.seal_status = Some(422);
        st.floor_header = FloorHeader::Absent;
    })
    .await;
    assert!(matches!(err, PublishError::SealRefused { .. }), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Refused);
}

/// A mirror failure at step 8: `M` was verified but isn't mirrored, so its state isn't saved.
/// The next run resumes from `H` and catches up (`CaughtUp`) exactly as a run without state,
/// and saves the caught-up `S`.
#[tokio::test]
async fn a_mirror_failure_at_step_8_saves_nothing_past_h_and_the_next_run_catches_up() {
    let (err, world, mirror, store) = stops_after_h(|_, m| m.fail_next.set(1)).await;
    assert!(matches!(err, PublishError::Mirror(_)), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Mirror);
    let h = head_size(&mirror);
    let twin = copy_of(&mirror);
    let cfg = config(&world);
    let with = run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    let without = run(&world, &cfg, &twin).await.unwrap();
    assert!(matches!(&with, SealOutcome::CaughtUp { .. }), "{with:?}");
    assert_eq!(with, without);
    assert_eq!(*mirror.notes.borrow(), *twin.notes.borrow());
    let s = world.checkpoint().size;
    assert_eq!(head_size(&mirror), s);
    assert_eq!(
        store.take_events(),
        [
            ScanStateEvent::Resumed { from: h, to: s },
            ScanStateEvent::Saved { size: s }
        ]
    );
    assert_saved_at(&world, &store, s);
}

/// An alarm in the scan of `M` (step 7): nothing past `H` is saved, neither `S` nor `M`.
#[tokio::test]
async fn an_alarm_at_step_7_saves_nothing_past_h() {
    let (err, ..) = stops_after_h(|w, _| {
        // A log-signed duplicate of the first seal's record lands just before the new record.
        let policy = w.policy();
        let first = full_scan(w, &policy, w.checkpoint().size).floor();
        let dup = w.record_over(first);
        w.state.borrow_mut().entry_before_record = Some(dup);
    })
    .await;
    assert!(
        matches!(&err, PublishError::ScanAlarms(a) if a.len() == 1),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Safety);
}

/// An idle run saves at `H`: from a state older than `H` (a store restored from an earlier
/// copy), and from no state.
#[tokio::test]
async fn an_idle_run_saves_at_h() {
    let (world, mirror, store) = sealed_once().await;
    let older = store.bytes.borrow().clone();
    let first = saved(&store).head().size;
    world.add_entries(2);
    let cfg = config(&world);
    run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    let h = head_size(&mirror);
    assert!(h > first);
    store.take_events();
    // From an older state.
    *store.bytes.borrow_mut() = older;
    let idle = run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    assert!(matches!(idle, SealOutcome::Idle { .. }), "{idle:?}");
    assert_eq!(
        store.take_events(),
        [
            ScanStateEvent::Resumed { from: first, to: h },
            ScanStateEvent::Saved { size: h }
        ]
    );
    assert_saved_at(&world, &store, h);
    // From no state.
    let fresh = MemStore::default();
    let idle = run_with_state(&world, &cfg, &mirror, &fresh).await.unwrap();
    assert!(matches!(idle, SealOutcome::Idle { .. }), "{idle:?}");
    assert_saved_at(&world, &fresh, h);
}

/// The floor recovery with a saved state: the same outcome and mirror as without state, and
/// the state saved at the new `M`.
#[tokio::test]
async fn the_floor_recovery_resumes_from_the_saved_state() {
    let (a, b) = (World::new(), World::new());
    let (ma, mb) = (MemMirror::default(), MemMirror::default());
    let store = MemStore::default();
    for w in [&a, &b] {
        w.add_entries(4);
    }
    run(&a, &config(&a), &ma).await.unwrap();
    run_with_state(&b, &config(&b), &mb, &store).await.unwrap();
    // The next seal was lost after the floor moved: the log is idle at the floor.
    for w in [&a, &b] {
        w.add_entries(2);
        let n = w.checkpoint().size;
        w.state.borrow_mut().floor = n;
    }
    store.take_events();
    let ra = run(&a, &config(&a), &ma).await.unwrap();
    let rb = run_with_state(&b, &config(&b), &mb, &store).await.unwrap();
    assert!(
        matches!(&rb, SealOutcome::Sealed { recovered: Some(r), .. } if r.nudged),
        "{rb:?}"
    );
    assert_eq!(ra, rb);
    assert_eq!(*ma.notes.borrow(), *mb.notes.borrow());
    assert_saved_at(&b, &store, head_size(&mb));
    let events = store.take_events();
    assert!(
        matches!(events[0], ScanStateEvent::Resumed { .. }),
        "{events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, ScanStateEvent::Resumed { .. }))
            .count(),
        1
    );
}

/// A state that can't be used: the run scans from leaf 0, succeeds, and saves the right state.
async fn discarded(bytes: impl Fn(&World) -> Option<Vec<u8>>, fresh_mirror: bool, reason: &str) {
    let (world, mirror, store) = sealed_once().await;
    world.add_entries(3);
    if let Some(b) = bytes(&world) {
        *store.bytes.borrow_mut() = Some(b);
    }
    let mirror = if fresh_mirror {
        MemMirror::default()
    } else {
        mirror
    };
    world.tile_gets.borrow_mut().clear();
    let outcome = run_with_state(&world, &config(&world), &mirror, &store)
        .await
        .unwrap();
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
    assert!(matches!(outcome, SealOutcome::Sealed { .. }), "{outcome:?}");
    assert!(bundle_indexes(&world.tile_gets.borrow()).contains(&0));
    assert_saved_at(&world, &store, head_size(&mirror));
}

#[tokio::test]
async fn an_unusable_state_means_a_full_scan() {
    discarded(
        |_| Some(b"garbage".to_vec()),
        false,
        "malformed seal scan state: magic",
    )
    .await;
}

/// A store that can't be read is no reason to scan from leaf 0 (which one Worker invocation may
/// not finish on a large log): the run stops, transient, before anything is fetched, sent or
/// written, and the next run, with the store readable again, resumes from it.
#[tokio::test]
async fn an_unreadable_state_stops_the_run_and_the_next_one_resumes() {
    let (world, mirror, store) = sealed_once().await;
    world.add_entries(3);
    let before = store.bytes.borrow().clone();
    let (tsa, publishes) = (world.tsa_posts.get(), mirror.publishes.get());
    store.fail_load.set(true);
    world.tile_gets.borrow_mut().clear();
    let err = run_with_state(&world, &config(&world), &mirror, &store)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, PublishError::ScanStateUnreadable(e) if e.contains("injected load failure")),
        "{err}"
    );
    assert_eq!(err.class(), ErrorClass::Transient);
    assert_eq!(err.class().exit_code(), 2);
    assert!(world.tile_gets.borrow().is_empty(), "no tile read");
    assert_eq!(world.tsa_posts.get(), tsa, "no authority asked");
    assert_eq!(mirror.publishes.get(), publishes, "nothing mirrored");
    assert_eq!(*store.bytes.borrow(), before, "the state is left as it was");
    assert!(store.take_events().is_empty(), "nothing discarded");

    store.fail_load.set(false);
    let outcome = run_with_state(&world, &config(&world), &mirror, &store)
        .await
        .unwrap();
    assert!(matches!(outcome, SealOutcome::Sealed { .. }), "{outcome:?}");
    assert!(
        matches!(store.take_events()[0], ScanStateEvent::Resumed { .. }),
        "resumed, not a full scan"
    );
}

/// Decision (a): a state is only for a checkpoint the mirror holds. One above the mirror's head,
/// or with an empty mirror, isn't used (with an empty mirror nothing is saved until `M` is
/// mirrored).
#[tokio::test]
async fn a_state_the_mirror_does_not_hold_means_a_full_scan() {
    discarded(
        |w| Some(full_state(w, w.checkpoint().size).to_bytes()),
        false,
        "is above the mirror's head",
    )
    .await;
    discarded(|_| None, true, "the mirror holds no checkpoint").await;
}

#[tokio::test]
async fn a_state_of_another_log_verifier_or_policy_means_a_full_scan() {
    // Built from a real state with its origin, verifier or policy line changed (still
    // decodable).
    let (world, _, store) = sealed_once().await;
    let other_log = with_line(&store, 5, "other.example/log");
    let other_verifier = with_line(&store, 1, "rpl-tlog/0.4.2 rpl-tsa/0.1.0");
    // m2: the state of a policy built from the genesis's parts with one pin distrusted.
    let stricter = policy_without_d2(&world);
    // Built from the same parts with every pin, it is the genesis policy: the digests below
    // differ by the distrusted pin alone, not by the pin kind.
    assert_eq!(
        policy_from_parts(&world, &tsa::authorities())
            .policy_digest()
            .0,
        world.policy().policy_digest().0
    );
    assert_eq!(stricter.tsa_pin_kind(), world.policy().tsa_pin_kind());
    assert_ne!(stricter.policy_digest().0, world.policy().policy_digest().0);
    let other_policy = with_line(
        &store,
        2,
        &BASE64_STANDARD.encode(stricter.policy_digest().0),
    );
    for (bytes, reason) in [
        (other_log, "it is another log's"),
        (
            other_verifier,
            "it was reached by rpl-tlog/0.4.2 rpl-tsa/0.1.0",
        ),
        (other_policy, "it was reached under another policy"),
    ] {
        SealScanState::from_bytes(&bytes).unwrap();
        discarded(move |_| Some(bytes.clone()), false, reason).await;
    }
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
    let tampered = with_line(&store, 11, "6 7");
    SealScanState::from_bytes(&tampered).unwrap();
    *store.bytes.borrow_mut() = Some(tampered);
    world.add_entries(1);
    let outcome = run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    let events = store.take_events();
    assert!(
        matches!(&events[0], ScanStateEvent::Discarded { reason }
            if reason.contains("the latest counted seal (size 6, record 7) doesn't re-verify")),
        "{events:?}"
    );
    assert!(matches!(outcome, SealOutcome::Sealed { .. }));
    assert_saved_at(&world, &store, head_size(&mirror));
}

#[tokio::test]
async fn a_failed_save_is_reported_not_fatal() {
    let (world, mirror, store) = sealed_once().await;
    let first = saved(&store);
    world.add_entries(2);
    store.fail_save.set(true);
    let cfg = config(&world);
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

/// Flips one byte of the tile the log serves at `path`; returns the original bytes.
fn tamper(world: &World, path: &str) -> Vec<u8> {
    let mut st = world.state.borrow_mut();
    let tile = st.tiles.get_mut(path).unwrap();
    let original = tile.clone();
    tile[0] ^= 0x01;
    original
}

/// Every tile a resumed run reads (the proof from the saved head to `S`, the entry bundles
/// after it, the latest seal's re-verification) goes through one mapping: a tampered tile is
/// `TileRead` (transient), never `ScanStateFork`, and nothing is saved.
#[tokio::test]
async fn a_tampered_tile_on_the_resumed_path_is_a_read_fault_not_a_fork() {
    let (world, mirror, store) = sealed_once().await;
    let older = store.bytes.borrow().clone().unwrap();
    let from = saved(&store).head().size;
    world.add_entries(2);
    let cfg = config(&world);
    run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    // The log is idle at the mirror's head, and the saved state is restored to the older head:
    // step 2 reads no tile (equal sizes), and the resume proves the saved head against `S`
    // from `S`'s tiles.
    let s = world.checkpoint().size;
    assert_eq!(head_size(&mirror), s);
    let mut paths: Vec<String> = consistency_tiles(from, s).unwrap();
    paths.extend(entry_bundles(from..s, s).unwrap());
    assert_ne!(paths.len(), 0);
    for path in &paths {
        *store.bytes.borrow_mut() = Some(older.clone());
        let saves = store.saves.get();
        let original = tamper(&world, path);
        let err = run_with_state(&world, &cfg, &mirror, &store)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                PublishError::TileRead(TileError::InconsistentRoot | TileError::MalformedBundle)
            ),
            "{path}: {err:?}"
        );
        assert_eq!(err.class(), ErrorClass::Transient);
        assert_eq!(store.saves.get(), saves, "{path}: nothing saved");
        assert_eq!(store.bytes.borrow().as_deref(), Some(older.as_slice()));
        world
            .state
            .borrow_mut()
            .tiles
            .insert(path.clone(), original);
    }
    // With the tiles intact, the same run resumes and saves at H.
    store.take_events();
    run_with_state(&world, &cfg, &mirror, &store).await.unwrap();
    assert_eq!(
        store.take_events(),
        [
            ScanStateEvent::Resumed { from, to: s },
            ScanStateEvent::Saved { size: s }
        ]
    );
}
