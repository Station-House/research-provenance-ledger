//! The seal-floor recovery of `seal_once`: a `409` naming the sequencer's floor (a seal record
//! lost after the floor moved) is recovered in the same run, at most once, by re-reading the log
//! or by one `POST /seal/nudge`, and never loops. No network.

mod common;

use common::{FloorHeader, MemMirror, MockClock, MockHttp, World, config, run};
use rpl_publisher::{ErrorClass, FloorRecovery, PublishError, SealOutcome, check_mirror};
use rpl_tlog::seal::seal_nudge_entry;

fn recovered(outcome: SealOutcome) -> (rpl_publisher::SealSummary, FloorRecovery, Option<u64>) {
    match outcome {
        SealOutcome::Sealed {
            seal,
            recovered: Some(r),
            caught_up,
            ..
        } => (seal, r, caught_up.map(|c| c.size)),
        other => panic!("expected a recovered seal, got {other:?}"),
    }
}

/// A world whose last seal (of the whole log, size `n`) was lost after the floor moved: the log
/// is idle at the floor.
fn stuck() -> (World, u64) {
    let world = World::new();
    world.add_entries(2);
    let n = world.checkpoint().size;
    world.state.borrow_mut().floor = n;
    (world, n)
}

/// The idle log: one nudge, a seal of the larger tree, mirrored, in one run; the next run is
/// idle; the mirror re-verifies with no alarm.
#[tokio::test]
async fn an_idle_log_stuck_at_the_floor_is_nudged_and_sealed_in_one_run() {
    let (world, n) = stuck();
    let mirror = MemMirror::default();
    let cfg = config(&world);
    let (seal, r, caught_up) = recovered(run(&world, &cfg, &mirror).await.unwrap());
    assert_eq!(
        r,
        FloorRecovery {
            floor: n,
            refused: world.state.borrow().log.checkpoint_at(n),
            nudged: true,
            nudge_index: Some(n),
        }
    );
    assert_eq!(caught_up, None);
    assert_eq!(seal.checkpoint.size, n + 1, "S' includes the nudge");
    assert_eq!(seal.leaf_index, n + 1);
    assert_eq!(
        world.seal_posts.get(),
        2,
        "the refused seal and the recovery's"
    );
    assert_eq!(world.nudge_posts.get(), 1);
    // The nudge is the canonical entry for the floor.
    let entries = common::all_entries(&world.state.borrow().log);
    assert_eq!(entries[usize::try_from(n).unwrap()], seal_nudge_entry(n));
    assert!(mirror.head_checkpoint().unwrap().size > seal.leaf_index);
    // Next run: idle, nothing posted.
    assert!(matches!(
        run(&world, &cfg, &mirror).await.unwrap(),
        SealOutcome::Idle { .. }
    ));
    assert_eq!(world.seal_posts.get(), 2);
    assert_eq!(world.nudge_posts.get(), 1);
    let report = check_mirror(
        cfg.log(),
        cfg.options(),
        &MockHttp(&world),
        &mirror,
        &MockClock(&world),
    )
    .await
    .unwrap();
    assert_eq!(report.seals.len(), 1);
}

/// The log grew past the floor between the refusal and the re-read: no nudge, one retry.
#[tokio::test]
async fn a_log_that_grew_past_the_floor_is_sealed_without_a_nudge() {
    let (world, n) = stuck();
    world.state.borrow_mut().grow_on_floor_refusal = true;
    let mirror = MemMirror::default();
    let (seal, r, _) = recovered(run(&world, &config(&world), &mirror).await.unwrap());
    assert!(!r.nudged);
    assert_eq!(r.nudge_index, None);
    assert_eq!(seal.checkpoint.size, n + 1);
    assert_eq!(world.nudge_posts.get(), 0);
    assert_eq!(world.seal_posts.get(), 2);
}

/// The nudge answers `409` (the log grew meanwhile, or the gate was busy): the run still polls
/// for a checkpoint past the floor and seals it.
#[tokio::test]
async fn a_nudge_refused_with_409_still_leads_to_a_seal_once_the_log_is_past_the_floor() {
    let (world, n) = stuck();
    {
        let mut st = world.state.borrow_mut();
        st.nudge_status = Some(409);
        // A concurrent entry lands with the refusal, but the run's first two reads (S, then the
        // re-read) still show the floor: the run nudges.
        st.grow_on_floor_refusal = true;
        st.held = Some((n, 2));
    }
    let mirror = MemMirror::default();
    let (seal, r, _) = recovered(run(&world, &config(&world), &mirror).await.unwrap());
    assert!(r.nudged, "the re-read still showed the floor");
    assert_eq!(r.nudge_index, None, "409: nothing appended by the nudge");
    assert_eq!(seal.checkpoint.size, n + 1);
    assert_eq!(world.nudge_posts.get(), 1);
    assert_eq!(world.seal_posts.get(), 2);
}

/// A second floor refusal (the floor moved again) stops the run: one nudge, two seal posts,
/// never a loop, exit code 3.
#[tokio::test]
async fn a_second_floor_refusal_stops_the_run() {
    let (world, n) = stuck();
    world.state.borrow_mut().raise_floor_on_refusal = Some(n + 5);
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(
        matches!(
            err,
            PublishError::SealRefused {
                status: 409,
                floor: Some(f),
                ..
            } if f == n + 5
        ),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Refused);
    assert_eq!(world.seal_posts.get(), 2);
    assert_eq!(world.nudge_posts.get(), 1);
    assert_eq!(mirror.publishes.get(), 0);
}

/// The nudge lands but no checkpoint past the floor shows up within the polling bound: a
/// transient error, nothing mirrored; the next run seals the larger tree normally.
#[tokio::test]
async fn no_checkpoint_past_the_floor_in_time_is_transient_and_the_next_run_seals() {
    let (world, n) = stuck();
    world.state.borrow_mut().nudge_hold_polls = 100;
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(
        matches!(err, PublishError::FloorNotPassed { floor, attempts: 5 } if floor == n),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Transient);
    assert_eq!(mirror.publishes.get(), 0);
    assert_eq!(world.nudge_posts.get(), 1);
    // The checkpoint shows up: an ordinary seal, no recovery needed.
    world.state.borrow_mut().held = None;
    match run(&world, &config(&world), &mirror).await.unwrap() {
        SealOutcome::Sealed {
            seal,
            recovered: None,
            ..
        } => assert_eq!(seal.checkpoint.size, n + 1),
        o => panic!("{o:?}"),
    }
    assert_eq!(world.nudge_posts.get(), 1, "no second nudge");
}

/// Refusals of the nudge: a `4xx` is `NudgeRefused` (exit 3); a `429` or `5xx` is transient.
#[tokio::test]
async fn nudge_refusals_are_reported_once() {
    for (code, class) in [
        (401, ErrorClass::Refused),
        (404, ErrorClass::Refused),
        (413, ErrorClass::Refused),
        (429, ErrorClass::Transient),
        (500, ErrorClass::Transient),
        (503, ErrorClass::Transient),
    ] {
        let (world, _) = stuck();
        world.state.borrow_mut().nudge_status = Some(code);
        let mirror = MemMirror::default();
        let err = run(&world, &config(&world), &mirror).await.unwrap_err();
        assert_eq!(err.class(), class, "{code}: {err:?}");
        if class == ErrorClass::Refused {
            assert!(
                matches!(err, PublishError::NudgeRefused { status, .. } if status == code),
                "{err:?}"
            );
        }
        assert_eq!(world.nudge_posts.get(), 1, "{code}");
        assert_eq!(world.seal_posts.get(), 1, "{code}");
        assert_eq!(mirror.publishes.get(), 0);
    }
}

/// Without the floor header (an older sequencer, or the gate's 409), or with a malformed one,
/// there is no recovery: the refusal is reported (exit 3), nothing is nudged.
#[tokio::test]
async fn no_or_a_malformed_floor_header_means_no_recovery() {
    for header in [
        FloorHeader::Absent,
        FloorHeader::Value("07"),
        FloorHeader::Value("x"),
        FloorHeader::Value(""),
    ] {
        let (world, _) = stuck();
        world.state.borrow_mut().floor_header = header.clone();
        let mirror = MemMirror::default();
        let err = run(&world, &config(&world), &mirror).await.unwrap_err();
        assert!(
            matches!(
                err,
                PublishError::SealRefused {
                    status: 409,
                    floor: None,
                    ..
                }
            ),
            "{header:?}: {err:?}"
        );
        assert_eq!(world.nudge_posts.get(), 0);
    }
}

/// A floor below `size(S)` (not the refusal of S) is not recovered from either: the floor
/// header is only acted on when it explains the refusal.
#[tokio::test]
async fn a_floor_that_does_not_explain_the_refusal_is_not_acted_on() {
    let (world, n) = stuck();
    world.state.borrow_mut().floor_header = FloorHeader::Value("1");
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(
        matches!(err, PublishError::SealRefused { floor: Some(1), .. }),
        "{err:?}"
    );
    assert!(n > 1);
    assert_eq!(world.nudge_posts.get(), 0);
}

/// The stale-read race: the "lost" record was in fact sequenced, but `GET /checkpoint` still
/// served the tree before it. The run's nudge only adds an ordinary entry after the record; the
/// run then counts the earlier record (catching the mirror up), seals the larger tree, and
/// nothing alarms.
#[tokio::test]
async fn the_stale_checkpoint_race_raises_no_alarm() {
    let world = World::new();
    world.add_entries(2);
    let n = world.checkpoint().size;
    let record = world.record_over(n);
    let record_index = world.append_unpublished(&record);
    assert_eq!(record_index, n);
    world.state.borrow_mut().floor = n;
    assert_eq!(world.checkpoint().size, n, "GET /checkpoint is stale");
    let mirror = MemMirror::default();
    let cfg = config(&world);
    let (seal, r, caught_up) = recovered(run(&world, &cfg, &mirror).await.unwrap());
    assert!(r.nudged);
    assert_eq!(r.nudge_index, Some(n + 1), "the nudge follows the record");
    assert_eq!(
        caught_up,
        Some(n + 2),
        "the earlier record counted: caught up first"
    );
    assert_eq!(seal.checkpoint.size, n + 2);
    let report = check_mirror(
        cfg.log(),
        cfg.options(),
        &MockHttp(&world),
        &mirror,
        &MockClock(&world),
    )
    .await
    .unwrap();
    let sizes: Vec<u64> = report.seals.iter().map(|s| s.checkpoint.size).collect();
    assert_eq!(sizes, [n, n + 2], "both count, sizes increase, no alarm");
}

/// `S'` must extend `S`: a log that forks between the refusal and the recovery is a safety
/// stop, before any second seal, and nothing is mirrored.
#[tokio::test]
async fn a_fork_between_s_and_s_prime_is_a_safety_stop() {
    let (world, _) = stuck();
    world.state.borrow_mut().fork_on_floor_refusal = true;
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::Inconsistent { .. }), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(world.seal_posts.get(), 1);
    assert_eq!(world.nudge_posts.get(), 0);
    assert_eq!(mirror.publishes.get(), 0);
}

/// N4: the re-read must extend the refused `S` before anything is sent. A log seen to roll back
/// below the floor, or to fork at the floor, between the refusal and the recovery is a safety
/// stop with **no nudge** posted, no second seal, and nothing mirrored.
#[tokio::test]
async fn a_rollback_or_fork_at_the_floor_gets_no_nudge() {
    for case in ["rollback", "fork in place"] {
        let (world, _) = stuck();
        {
            let mut st = world.state.borrow_mut();
            match case {
                "rollback" => st.rollback_on_floor_refusal = true,
                _ => st.fork_in_place_on_floor_refusal = true,
            }
        }
        let mirror = MemMirror::default();
        let err = run(&world, &config(&world), &mirror).await.unwrap_err();
        match case {
            "rollback" => assert!(matches!(err, PublishError::Rollback { .. }), "{err:?}"),
            _ => assert!(matches!(err, PublishError::Inconsistent { .. }), "{err:?}"),
        }
        assert_eq!(err.class(), ErrorClass::Safety, "{case}");
        assert_eq!(world.nudge_posts.get(), 0, "{case}: no nudge to a bad log");
        assert_eq!(world.seal_posts.get(), 1, "{case}");
        assert_eq!(mirror.publishes.get(), 0, "{case}");
    }
}

/// Nit: the nudge's `rpl-leaf-index` header is checked as `POST /seal`'s is: malformed, or not
/// the receipt's index, is a bad receipt (a safety stop), and the run seals nothing.
#[tokio::test]
async fn the_nudge_leaf_index_header_is_checked() {
    for header in ["x1", "01", "999999"] {
        let (world, _) = stuck();
        world.state.borrow_mut().nudge_index_header = Some(header.into());
        let mirror = MemMirror::default();
        let err = run(&world, &config(&world), &mirror).await.unwrap_err();
        assert!(
            matches!(err, PublishError::BadReceipt(_)),
            "{header}: {err:?}"
        );
        assert_eq!(err.class(), ErrorClass::Safety);
        assert_eq!(world.nudge_posts.get(), 1, "{header}");
        assert_eq!(world.seal_posts.get(), 1, "{header}: no second seal");
        assert_eq!(mirror.publishes.get(), 0, "{header}");
    }
    // The header matching the receipt (the default) recovers.
    let (world, n) = stuck();
    world.state.borrow_mut().nudge_index_header = Some(n.to_string());
    let (_, r, _) = recovered(
        run(&world, &config(&world), &MemMirror::default())
            .await
            .unwrap(),
    );
    assert_eq!(r.nudge_index, Some(n));
}
