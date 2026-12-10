//! The rolling audit (`audit_step`): a scan from leaf 0 in bounded steps, pinned to the saved
//! state's head when a cycle starts, that must count exactly the seals the saved state counts.
//! Each step stays within its bounds; a cycle completes against an honest state however the
//! state moves on meanwhile; a rewritten state, a fork against the target or the audit's own
//! progress, and an alarm are safety stops; a progress of another verifier restarts the cycle.
//! No network.

mod common;

use common::{MemMirror, MemStore, MockClock, MockHttp, World, config, options, run_with_state};
use rpl_publisher::{
    AuditBounds, AuditOutcome, AuditState, AuditStep, ErrorClass, PublishError, audit_step,
    check_mirror_with_state,
};
use rpl_tlog::{SealAlarm, SealScanState, SealScanner, WitnessPolicy, tiles::TileSet};

const START: u64 = 1_000;

/// A scan from leaf 0 of the log's checkpoint at `size`, from the log's tiles.
fn full_state(world: &World, size: u64) -> SealScanState {
    let policy: WitnessPolicy = world.policy();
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

/// One audit step, at [`START`].
async fn step(
    world: &World,
    main: &SealScanState,
    progress: Option<&AuditState>,
    bounds: AuditBounds,
) -> Result<AuditOutcome, PublishError> {
    step_at(world, main, progress, bounds, START).await
}

/// One audit step, at `now_ms`.
async fn step_at(
    world: &World,
    main: &SealScanState,
    progress: Option<&AuditState>,
    bounds: AuditBounds,
    now_ms: u64,
) -> Result<AuditOutcome, PublishError> {
    let cfg = config(world);
    audit_step(
        cfg.log(),
        &options(),
        &MockHttp(world),
        &MockClock(world),
        AuditStep {
            main,
            progress,
            now_ms,
            bounds,
        },
    )
    .await
}

/// The saved state, decoded.
fn main_state(store: &MemStore) -> SealScanState {
    SealScanState::from_bytes(store.bytes.borrow().as_ref().unwrap()).unwrap()
}

/// A world sealed `seals` times, `each` new entries before every seal: `(world, store)`.
async fn sealed(seals: usize, each: usize) -> (World, MemMirror, MemStore) {
    let world = World::new();
    let (mirror, store) = (MemMirror::default(), MemStore::default());
    for _ in 0..seals {
        world.add_entries(each);
        run_with_state(&world, &config(&world), &mirror, &store)
            .await
            .unwrap();
    }
    (world, mirror, store)
}

/// The bundle indexes among the tile paths fetched.
fn bundles(paths: &[String]) -> Vec<u64> {
    paths
        .iter()
        .filter_map(|p| p.strip_prefix("tile/entries/"))
        .map(|p| p[..3].parse().unwrap())
        .collect()
}

/// Steps until the cycle completes (at most `max` steps): every outcome.
async fn cycle(
    world: &World,
    main: &SealScanState,
    mut progress: Option<AuditState>,
    bounds: AuditBounds,
    max: usize,
) -> Vec<AuditOutcome> {
    let mut out = Vec::new();
    for _ in 0..max {
        let o = step(world, main, progress.as_ref(), bounds).await.unwrap();
        let done = matches!(o, AuditOutcome::Completed { .. });
        if let AuditOutcome::Progress { state, .. } | AuditOutcome::Completed { state, .. } = &o {
            progress = Some(state.clone());
        }
        out.push(o);
        if done {
            return out;
        }
    }
    panic!("no completed cycle in {max} steps: {out:?}");
}

#[tokio::test]
async fn a_cycle_reads_every_entry_once_in_bounded_steps_and_agrees() {
    let (world, _, store) = sealed(3, 300).await;
    let main = main_state(&store);
    let size = main.head().size;
    assert!(size > 900, "{size}");
    let bounds = AuditBounds {
        max_entries: 256,
        max_seal_records: 16,
        max_tile_fetches: 1_000,
    };
    world.tile_gets.borrow_mut().clear();
    let outcomes = cycle(&world, &main, None, bounds, 10).await;
    // One bundle per step, each step on from the last, ending at the target.
    let mut at = 0;
    for (i, o) in outcomes.iter().enumerate() {
        match o {
            AuditOutcome::Progress {
                from,
                to,
                restarted,
                ..
            } => {
                assert_eq!((*from, *to), (at, at + 256), "step {i}");
                assert_eq!(restarted.is_some(), i == 0, "step {i}: {restarted:?}");
                at = *to;
            }
            AuditOutcome::Completed {
                from,
                state,
                counted,
                ..
            } => {
                assert_eq!(*from, at);
                assert_eq!(state.scan(), &main, "the state of a scan from leaf 0");
                assert_eq!(state.target(), main.head());
                assert_eq!(*counted, main.counted_at().len());
                assert!(state.is_complete());
                assert_eq!(state.started_ms(), START);
            }
            other => panic!("{other:?}"),
        }
    }
    // Every full bundle below the target was fetched exactly once across the cycle.
    let mut fetched = bundles(&world.tile_gets.borrow());
    fetched.sort_unstable();
    let full: Vec<u64> = (0..size / 256).collect();
    let once: Vec<u64> = fetched
        .iter()
        .copied()
        .filter(|b| *b < size / 256)
        .collect();
    assert_eq!(once, full);

    // The next step starts a new cycle, pinned at the state's head then.
    let done = match outcomes.last().unwrap() {
        AuditOutcome::Completed { state, .. } => state.clone(),
        _ => unreachable!(),
    };
    match step(&world, &main, Some(&done), bounds).await.unwrap() {
        AuditOutcome::Progress {
            from: 0, restarted, ..
        } => assert!(restarted.unwrap().contains("completed"), "restart"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_seal_record_and_tile_fetch_bounds_cut_steps_short() {
    // Many seals over few entries: one bundle holds several seal records.
    let (world, _, store) = sealed(5, 3).await;
    let main = main_state(&store);
    assert!(main.counted_at().len() >= 5);
    let one_record = AuditBounds {
        max_entries: 4096,
        max_seal_records: 1,
        max_tile_fetches: 1_000,
    };
    let outcomes = cycle(&world, &main, None, one_record, 20).await;
    assert!(outcomes.len() >= 5, "{}", outcomes.len());
    for o in &outcomes {
        let records = match o {
            AuditOutcome::Progress { seal_records, .. }
            | AuditOutcome::Completed { seal_records, .. } => *seal_records,
            other => panic!("{other:?}"),
        };
        assert!(records <= 1, "{o:?}");
    }

    // A tile budget of 1: every step still makes progress (at least one bundle), and a
    // multi-bundle log takes a step per bundle.
    let (world, _, store) = sealed(2, 300).await;
    let main = main_state(&store);
    let one_fetch = AuditBounds {
        max_entries: 4096,
        max_seal_records: 16,
        max_tile_fetches: 1,
    };
    let outcomes = cycle(&world, &main, None, one_fetch, 10).await;
    assert_eq!(
        outcomes.len() as u64,
        main.head().size.div_ceil(256),
        "{outcomes:?}"
    );
}

#[tokio::test]
async fn the_target_is_pinned_while_the_state_moves_on() {
    let (world, mirror, store) = sealed(2, 300).await;
    let main = main_state(&store);
    let bounds = AuditBounds {
        max_entries: 256,
        ..AuditBounds::default()
    };
    let first = match step(&world, &main, None, bounds).await.unwrap() {
        AuditOutcome::Progress { state, .. } => state,
        other => panic!("{other:?}"),
    };
    // The log and the saved state move on (two more seals) while the cycle runs.
    for _ in 0..2 {
        world.add_entries(200);
        run_with_state(&world, &config(&world), &mirror, &store)
            .await
            .unwrap();
    }
    let moved = main_state(&store);
    assert!(moved.head().size > main.head().size);
    let outcomes = cycle(&world, &moved, Some(first), bounds, 10).await;
    match outcomes.last().unwrap() {
        AuditOutcome::Completed { state, .. } => {
            assert_eq!(state.target(), main.head(), "the target stayed pinned");
            assert_eq!(state.scan(), &main);
        }
        other => panic!("{other:?}"),
    }
}

/// The saved state's text with the counted seal at `i` dropped (and the count fixed).
fn drop_counted(state: &SealScanState, i: usize) -> SealScanState {
    let text = String::from_utf8(state.to_bytes()).unwrap();
    let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
    // magic, verifier, policy, ctx, key id domain, origin, pin, size, root, floor, count, ...
    let count: usize = lines[10].trim().parse().unwrap();
    let new_count = format!("{}\n", count - 1);
    lines[10] = &new_count;
    lines.remove(11 + i);
    SealScanState::from_bytes(lines.concat().as_bytes()).unwrap()
}

#[tokio::test]
async fn a_rewritten_state_is_a_safety_stop_at_the_end_of_the_cycle() {
    let (world, mirror, store) = sealed(3, 4).await;
    let main = main_state(&store);
    // A state that drops the first counted seal (a resumed scan would let a duplicate count).
    let forged = drop_counted(&main, 0);
    let err = step(&world, &forged, None, AuditBounds::default())
        .await
        .unwrap_err();
    assert!(matches!(err, PublishError::AuditMismatch(_)), "{err}");
    assert_eq!(err.class(), ErrorClass::Safety);
    assert!(err.to_string().contains("first differ"), "{err}");

    // The same against a state that has meanwhile moved past the target: below the target, the
    // counted seals still differ.
    let progress = match step(
        &world,
        &forged,
        None,
        AuditBounds {
            max_entries: 256,
            max_seal_records: 1,
            max_tile_fetches: 1_000,
        },
    )
    .await
    .unwrap()
    {
        AuditOutcome::Progress { state, .. } => state,
        other => panic!("{other:?}"),
    };
    world.add_entries(4);
    run_with_state(&world, &config(&world), &mirror, &store)
        .await
        .unwrap();
    let moved_forged = drop_counted(&main_state(&store), 0);
    let mut progress = Some(progress);
    let err = loop {
        match step(
            &world,
            &moved_forged,
            progress.as_ref(),
            AuditBounds::default(),
        )
        .await
        {
            Ok(AuditOutcome::Progress { state, .. }) => progress = Some(state),
            Ok(other) => panic!("{other:?}"),
            Err(e) => break e,
        }
    };
    assert!(matches!(err, PublishError::AuditMismatch(_)), "{err}");
}

#[tokio::test]
async fn a_fork_against_the_target_or_the_progress_is_a_safety_stop() {
    let (world, _, store) = sealed(2, 4).await;
    let main = main_state(&store);
    // A saved head with another root (a state rewritten onto a fork).
    let text = String::from_utf8(main.to_bytes()).unwrap();
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_owned).collect();
    let root_line = lines[8].clone();
    lines[8] = format!(
        "{}\n",
        if root_line.starts_with('A') {
            format!("B{}", &root_line[1..root_line.len() - 1])
        } else {
            format!("A{}", &root_line[1..root_line.len() - 1])
        }
    );
    let forked = SealScanState::from_bytes(lines.concat().as_bytes()).unwrap();
    let err = step(&world, &forked, None, AuditBounds::default())
        .await
        .unwrap_err();
    assert!(matches!(err, PublishError::Inconsistent { .. }), "{err}");
    assert_eq!(err.class(), ErrorClass::Safety);

    // The audit's own progress, with its head's root changed: the next step stops.
    let (world, _, store) = sealed(2, 300).await;
    let main = main_state(&store);
    let progress = match step(
        &world,
        &main,
        None,
        AuditBounds {
            max_entries: 256,
            ..AuditBounds::default()
        },
    )
    .await
    .unwrap()
    {
        AuditOutcome::Progress { state, .. } => state,
        other => panic!("{other:?}"),
    };
    let text = String::from_utf8(progress.to_bytes()).unwrap();
    // 5 header lines, then the scan state: its root is line 5 + 8.
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_owned).collect();
    let r = &lines[13];
    lines[13] = format!("{}{}", if r.starts_with('A') { "B" } else { "A" }, &r[1..]);
    let bad_progress = AuditState::from_bytes(lines.concat().as_bytes()).unwrap();
    let err = step(&world, &main, Some(&bad_progress), AuditBounds::default())
        .await
        .unwrap_err();
    assert!(matches!(err, PublishError::Inconsistent { .. }), "{err}");
}

#[tokio::test]
async fn an_alarm_below_the_target_stops_the_step() {
    let (world, _, store) = sealed(1, 3).await;
    let honest = main_state(&store);
    // A duplicate record for the size just sealed, by the log key: an alarm, which no honest
    // saved state can be past. A state rewritten to claim the log's current checkpoint.
    let size = world.state.borrow().floor;
    let dup = world.record_over(size);
    world.state.borrow_mut().log.append(&dup);
    world.add_entries(1);
    let cp = world.checkpoint();
    let text = String::from_utf8(honest.to_bytes()).unwrap();
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_owned).collect();
    lines[7] = format!("{}\n", cp.size);
    lines[8] = format!(
        "{}\n",
        String::from_utf8(full_state_root_line(&world, cp.size)).unwrap()
    );
    let forged = SealScanState::from_bytes(lines.concat().as_bytes()).unwrap();
    let err = step(&world, &forged, None, AuditBounds::default())
        .await
        .unwrap_err();
    match &err {
        PublishError::ScanAlarms(alarms) => assert!(
            alarms
                .iter()
                .any(|a| matches!(a, SealAlarm::DuplicateSize { .. })),
            "{alarms:?}"
        ),
        other => panic!("{other}"),
    }
    assert_eq!(err.class(), ErrorClass::Safety);
}

/// The root line a state at `size` would have (from a state at an alarm-free size, re-rooted).
fn full_state_root_line(world: &World, size: u64) -> Vec<u8> {
    use base64::{Engine, prelude::BASE64_STANDARD};
    let root = world.state.borrow().log.checkpoint_at(size).root;
    BASE64_STANDARD.encode(root.0).into_bytes()
}

#[tokio::test]
async fn progress_of_another_verifier_restarts_and_another_policy_waits() {
    let (world, _, store) = sealed(2, 300).await;
    let main = main_state(&store);
    let bounds = AuditBounds {
        max_entries: 256,
        ..AuditBounds::default()
    };
    let progress = match step(&world, &main, None, bounds).await.unwrap() {
        AuditOutcome::Progress { state, .. } => state,
        other => panic!("{other:?}"),
    };
    let text = String::from_utf8(progress.to_bytes()).unwrap();
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_owned).collect();
    lines[6] = "rpl-tlog/0.4.2 rpl-tsa/0.1.0\n".into();
    let old = AuditState::from_bytes(lines.concat().as_bytes()).unwrap();
    match step(&world, &main, Some(&old), bounds).await.unwrap() {
        AuditOutcome::Progress {
            from: 0, restarted, ..
        } => assert!(restarted.unwrap().contains("reached by rpl-tlog/0.4.2")),
        other => panic!("{other:?}"),
    }
    // A saved state of another verifier: nothing to audit until the next run replaces it.
    let text = String::from_utf8(main.to_bytes()).unwrap();
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_owned).collect();
    lines[1] = "rpl-tlog/0.4.2 rpl-tsa/0.1.0\n".into();
    let other = SealScanState::from_bytes(lines.concat().as_bytes()).unwrap();
    assert!(matches!(
        step(&world, &other, None, bounds).await.unwrap(),
        AuditOutcome::Waiting { .. }
    ));
}

#[test]
fn audit_states_round_trip_strictly() {
    let world = World::new();
    world.add_entries(3);
    let scan = full_state(&world, 4);
    let state = AuditState::from_bytes(
        &[
            format!(
                "rpl-publisher-audit-state/v1\n4\n{}\n17\n20\n",
                scan.head().root.0.iter().fold(String::new(), |mut s, b| {
                    use std::fmt::Write as _;
                    let _ = write!(s, "{b:02x}");
                    s
                })
            )
            .into_bytes(),
            scan.to_bytes(),
        ]
        .concat(),
    )
    .unwrap();
    assert!(state.is_complete());
    assert_eq!(state.started_ms(), 17);
    assert_eq!(state.last_progress_ms(), 20);
    assert_eq!(AuditState::from_bytes(&state.to_bytes()).unwrap(), state);
    let good = String::from_utf8(state.to_bytes()).unwrap();
    for bad in [
        good.replacen("audit-state/v1", "audit-state/v2", 1),
        good.replacen("\n4\n", "\n04\n", 1),
        good.replacen("\n4\n", "\n3\n", 1),
        good.replacen("\n17\n", "\n-1\n", 1),
        good.replacen("\n17\n20\n", "\n17\n020\n", 1),
        // The last progress before the cycle's start.
        good.replacen("\n17\n20\n", "\n17\n16\n", 1),
        // The line missing (the encoding before it existed).
        good.replacen("\n17\n20\n", "\n17\n", 1),
        good[..good.len() - 5].to_owned(),
    ] {
        assert!(AuditState::from_bytes(bad.as_bytes()).is_err(), "{bad}");
    }
    assert!(
        AuditBounds {
            max_entries: 300,
            ..AuditBounds::default()
        }
        .check()
        .is_err()
    );
    assert!(
        AuditBounds {
            max_seal_records: 0,
            ..AuditBounds::default()
        }
        .check()
        .is_err()
    );
    AuditBounds::default().check().unwrap();
}

/// `check_mirror_with_state` gives exactly the state `seal_once_with_state` saves at the
/// mirror's head (what a host's bootstrap writes).
#[tokio::test]
async fn check_mirror_gives_the_state_at_the_mirrors_head() {
    let (world, mirror, store) = sealed(2, 300).await;
    world.add_entries(5);
    let cfg = config(&world);
    let (report, state) = check_mirror_with_state(
        cfg.log(),
        &options(),
        &MockHttp(&world),
        &mirror,
        &MockClock(&world),
    )
    .await
    .unwrap();
    assert_eq!(report.mirrored.len(), 2);
    assert_eq!(state.unwrap(), main_state(&store));
    let (_, empty) = check_mirror_with_state(
        cfg.log(),
        &options(),
        &MockHttp(&world),
        &MemMirror::default(),
        &MockClock(&world),
    )
    .await
    .unwrap();
    assert_eq!(empty, None);
}

/// F3: every step that returns a state stamps it with its own time as the last progress; the
/// cycle's start stays the first step's.
#[tokio::test]
async fn each_step_stamps_its_progress() {
    let (world, _, store) = sealed(2, 300).await;
    let main = main_state(&store);
    let bounds = AuditBounds {
        max_entries: 256,
        ..AuditBounds::default()
    };
    let mut progress = None;
    let mut now = START;
    loop {
        let o = step_at(&world, &main, progress.as_ref(), bounds, now)
            .await
            .unwrap();
        let (AuditOutcome::Progress { state, .. } | AuditOutcome::Completed { state, .. }) = o
        else {
            panic!("{o:?}");
        };
        assert_eq!(state.started_ms(), START);
        assert_eq!(state.last_progress_ms(), now);
        let done = state.is_complete();
        progress = Some(state);
        if done {
            break;
        }
        now += 600_000;
    }
    assert!(now > START, "more than one step");
    // A step whose clock is behind the cycle's start (an overlapping trigger) never stamps a
    // progress before it.
    let (world, _, store) = sealed(2, 300).await;
    let main = main_state(&store);
    let first = match step_at(&world, &main, None, bounds, START + 10)
        .await
        .unwrap()
    {
        AuditOutcome::Progress { state, .. } => state,
        other => panic!("{other:?}"),
    };
    match step_at(&world, &main, Some(&first), bounds, START)
        .await
        .unwrap()
    {
        AuditOutcome::Progress { state, .. } | AuditOutcome::Completed { state, .. } => {
            assert_eq!(state.last_progress_ms(), START + 10);
            AuditState::from_bytes(&state.to_bytes()).unwrap();
        }
        other => panic!("{other:?}"),
    }
}

/// N1: an entries bound near `u64::MAX` (a library caller's) neither overflows nor reads past
/// the target.
#[tokio::test]
async fn a_huge_entries_bound_saturates() {
    let (world, _, store) = sealed(2, 300).await;
    let main = main_state(&store);
    let small = AuditBounds {
        max_entries: 256,
        ..AuditBounds::default()
    };
    let first = match step(&world, &main, None, small).await.unwrap() {
        AuditOutcome::Progress { state, to: 256, .. } => state,
        other => panic!("{other:?}"),
    };
    let huge = AuditBounds {
        max_entries: u64::MAX - 255,
        max_seal_records: u32::MAX,
        max_tile_fetches: u32::MAX,
    };
    huge.check().unwrap();
    match step(&world, &main, Some(&first), huge).await.unwrap() {
        AuditOutcome::Completed {
            from: 256, state, ..
        } => assert_eq!(state.scan(), &main),
        other => panic!("{other:?}"),
    }
}
