//! The error paths of `seal_once` (m4): `POST /seal`'s statuses, the `503` receipt polling,
//! every refusal of step 7's verification of `M`, the skip rule's edges, a combined catch-up and
//! seal, and a failing entropy source. No network.

mod common;

use common::{MemMirror, MockClock, MockHttp, World, config, run};
use rpl_publisher::{
    AuthorityFailure, Entropy, ErrorClass, HttpError, PublishError, SealOutcome, TokenError,
    check_mirror, seal_once,
};
use rpl_tlog::{SealAlarm, SealError};

/// `POST /seal` answered `503` with `rpl-leaf-index`: the receipt comes from
/// `GET /receipt/<index>`, polled while it is `503`.
#[tokio::test]
async fn a_503_with_an_index_polls_the_receipt() {
    let world = World::new();
    world.add_entries(2);
    {
        let mut st = world.state.borrow_mut();
        st.seal_503 = true;
        st.receipt_503s = 2;
    }
    let mirror = MemMirror::default();
    match run(&world, &config(&world), &mirror).await.unwrap() {
        SealOutcome::Sealed { seal, .. } => assert_eq!(seal.leaf_index, 3),
        o => panic!("{o:?}"),
    }
    assert_eq!(world.receipt_gets.get(), 3, "two 503s, then the receipt");
}

/// The receipt never becomes readable within the bound: transient, nothing mirrored; the next
/// run catches up (the record is in the log).
#[tokio::test]
async fn receipt_polling_is_bounded() {
    let world = World::new();
    world.add_entries(1);
    {
        let mut st = world.state.borrow_mut();
        st.seal_503 = true;
        st.receipt_503s = 100;
    }
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(
        matches!(err, PublishError::NotCovered { attempts: 5, .. }),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Transient);
    assert_eq!(mirror.publishes.get(), 0);
    assert!(matches!(
        run(&world, &config(&world), &mirror).await.unwrap(),
        SealOutcome::CaughtUp { .. }
    ));
}

/// A malformed `rpl-leaf-index`, or one that isn't the receipt's index, is a bad receipt
/// (safety); a `503` without the header is transient.
#[tokio::test]
async fn leaf_index_headers_are_checked() {
    for (header, seal_503) in [("07", false), ("x", true), ("99", false), ("99", true)] {
        let world = World::new();
        world.add_entries(1);
        {
            let mut st = world.state.borrow_mut();
            st.seal_index_header = Some(header.into());
            st.seal_503 = seal_503;
        }
        let mirror = MemMirror::default();
        let err = run(&world, &config(&world), &mirror).await.unwrap_err();
        assert!(
            matches!(
                err,
                PublishError::BadReceipt(_) | PublishError::LogStatus { .. }
            ),
            "{header} {seal_503}: {err:?}"
        );
        if header == "99" && seal_503 {
            // A 503 naming an index whose receipt doesn't exist: GET /receipt/99 is 404.
            assert!(matches!(err, PublishError::LogStatus { status: 404, .. }));
        } else {
            assert!(matches!(err, PublishError::BadReceipt(_)), "{err:?}");
            assert_eq!(err.class(), ErrorClass::Safety);
        }
        assert_eq!(mirror.publishes.get(), 0);
    }
}

/// m1: a `429` or a `5xx` from `POST /seal` is transient (exit 2), a `4xx` a refusal (exit 3);
/// a `503` without an index is transient; never retried.
#[tokio::test]
async fn seal_statuses_are_classified() {
    for (code, class) in [
        (429, ErrorClass::Transient),
        (500, ErrorClass::Transient),
        (502, ErrorClass::Transient),
        (503, ErrorClass::Transient),
        (504, ErrorClass::Transient),
        (400, ErrorClass::Refused),
        (401, ErrorClass::Refused),
        (404, ErrorClass::Refused),
        (413, ErrorClass::Refused),
        (422, ErrorClass::Refused),
    ] {
        let world = World::new();
        world.add_entries(1);
        world.state.borrow_mut().seal_status = Some(code);
        let mirror = MemMirror::default();
        let err = run(&world, &config(&world), &mirror).await.unwrap_err();
        assert_eq!(err.class(), class, "{code}: {err:?}");
        match class {
            ErrorClass::Transient => assert!(
                matches!(err, PublishError::LogStatus { status, .. } if status == code),
                "{err:?}"
            ),
            _ => assert!(
                matches!(err, PublishError::SealRefused { status, .. } if status == code),
                "{err:?}"
            ),
        }
        assert_eq!(world.seal_posts.get(), 1);
        assert_eq!(world.nudge_posts.get(), 0);
    }
}

/// m1: an `Http` that breaks its contract and returns a body over the cap is still refused by
/// the core.
#[tokio::test]
async fn an_oversize_seal_response_is_refused_by_the_core() {
    let world = World::new();
    world.add_entries(1);
    world.ignore_caps.set(true);
    world.oversize_seal_body.set(true);
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(
        matches!(
            err,
            PublishError::Http {
                error: HttpError::TooLarge { .. },
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Transient);
}

/// Step 7: the entry at the receipt's index must be exactly the requested record.
#[tokio::test]
async fn the_entry_at_the_receipt_must_be_the_requested_record() {
    type Arrange = fn(&World);
    let cases: [(&str, Arrange, &str); 3] = [
        (
            "a receipt for another entry",
            |w| w.state.borrow_mut().receipt_for_other_entry = true,
            "its hash isn't the receipt's",
        ),
        (
            "an ordinary entry instead of the record",
            |w| w.state.borrow_mut().append_instead = Some(b"not a record".to_vec()),
            "not a seal record",
        ),
        (
            "a record with other tokens",
            |w| w.state.borrow_mut().record_with_fewer_tokens = Some(3),
            "another checkpoint or other tokens",
        ),
    ];
    for (what, arrange, reason) in cases {
        let world = World::new();
        world.add_entries(2);
        arrange(&world);
        let mirror = MemMirror::default();
        let err = run(&world, &config(&world), &mirror).await.unwrap_err();
        assert!(
            matches!(&err, PublishError::RecordMismatch { reason: r, .. } if *r == reason),
            "{what}: {err:?}"
        );
        assert_eq!(err.class(), ErrorClass::Safety);
        assert_eq!(mirror.publishes.get(), 0, "{what}");
    }
}

/// Bad receipts: one inside the sealed tree, and one whose signature doesn't verify.
#[tokio::test]
async fn bad_receipts_are_safety_stops() {
    let world = World::new();
    world.add_entries(2);
    world.state.borrow_mut().receipt_at_zero = true;
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::BadReceipt(_)), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);

    let world = World::new();
    world.add_entries(2);
    world.state.borrow_mut().corrupt_receipt = true;
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::Receipt(_)), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(mirror.publishes.get(), 0);
}

/// A record that doesn't count says why (the nit: `RecordNotCounted` is populated).
#[tokio::test]
async fn an_uncounted_record_says_why() {
    let world = World::new();
    world.add_entries(2);
    world.state.borrow_mut().foreign_seal_signer = true;
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    match &err {
        PublishError::RecordNotCounted {
            reason: Some(SealError::MissingLogSignature),
            ..
        } => {}
        other => panic!("{other:?}"),
    }
    assert!(err.to_string().contains("doesn't count"), "{err}");
}

/// A scan alarm (a second record for a size, signed by the log key) stops the run before any
/// token is fetched, and `check_mirror` reports it too.
#[tokio::test]
async fn a_scan_alarm_stops_the_run() {
    let world = World::new();
    world.add_entries(2);
    let mirror = MemMirror::default();
    let cfg = config(&world);
    run(&world, &cfg, &mirror).await.unwrap();
    // A duplicate record for the size just sealed, appended by the log key.
    let size = world.state.borrow().floor;
    let dup = world.record_over(size);
    world.state.borrow_mut().log.append(&dup);
    world.add_entries(1);
    let tsa = world.tsa_posts.get();
    let err = run(&world, &cfg, &mirror).await.unwrap_err();
    match &err {
        PublishError::ScanAlarms(alarms) => {
            assert!(
                alarms
                    .iter()
                    .any(|a| matches!(a, SealAlarm::DuplicateSize { .. })),
                "{alarms:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(world.tsa_posts.get(), tsa, "no token fetched");
    let err = check_mirror(
        cfg.log(),
        cfg.options(),
        &MockHttp(&world),
        &mirror,
        &MockClock(&world),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PublishError::ScanAlarms(_)), "{err:?}");
}

/// A corrupt tile (an entry bundle that doesn't match the signed root) is a read fault, no
/// evidence about the log (0.1.1): transient, with no token fetched and nothing mirrored.
#[tokio::test]
async fn a_corrupt_tile_is_a_read_fault() {
    let world = World::new();
    world.add_entries(3);
    {
        let mut st = world.state.borrow_mut();
        let size = st.published;
        let path = rpl_tlog::tiles::entry_tiles(0..size, size)
            .unwrap()
            .into_iter()
            .find(|p| p.starts_with("tile/entries/"))
            .unwrap();
        let tile = st.tiles.get_mut(&path).unwrap();
        let n = tile.len();
        tile[n - 1] ^= 0x01;
    }
    let mirror = MemMirror::default();
    let Err(err) = run(&world, &config(&world), &mirror).await else {
        panic!("a corrupt tile was accepted");
    };
    assert_eq!(err.class(), ErrorClass::Transient, "{err:?}");
    assert!(
        matches!(
            err,
            PublishError::TileRead(rpl_tlog::TileError::InconsistentRoot)
        ),
        "{err:?}"
    );
    assert_eq!(world.tsa_posts.get(), 0);
    assert_eq!(mirror.publishes.get(), 0);
}

/// One run that first catches the mirror up with an earlier counted seal, then seals new
/// entries.
#[tokio::test]
async fn a_run_can_catch_up_and_seal() {
    let world = World::new();
    world.add_entries(2);
    let mirror = MemMirror::default();
    mirror.fail_next.set(1);
    run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(mirror.head_checkpoint().is_none());
    world.add_entries(2);
    match run(&world, &config(&world), &mirror).await.unwrap() {
        SealOutcome::Sealed {
            caught_up: Some(c),
            mirrored,
            seal,
            ..
        } => {
            assert!(c.size < mirrored.size);
            assert!(mirrored.size > seal.leaf_index);
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(mirror.notes.borrow().len(), 2);
}

/// Ordinary entries that land between `size(S)` and the record's index are past the counted
/// seal: the next run seals them (the skip rule reads from `size(C)`, not from the record).
#[tokio::test]
async fn entries_between_s_and_its_record_are_sealed_next_run() {
    let world = World::new();
    world.add_entries(2);
    world.state.borrow_mut().entries_before_record = 2;
    let mirror = MemMirror::default();
    let first = match run(&world, &config(&world), &mirror).await.unwrap() {
        SealOutcome::Sealed { seal, .. } => seal,
        o => panic!("{o:?}"),
    };
    assert_eq!(first.leaf_index, first.checkpoint.size + 2);
    world.state.borrow_mut().entries_before_record = 0;
    match run(&world, &config(&world), &mirror).await.unwrap() {
        SealOutcome::Sealed { seal, .. } => {
            assert!(
                seal.checkpoint.size > first.leaf_index,
                "covers the racing entries"
            );
        }
        o => panic!("expected a second seal, got {o:?}"),
    }
    assert!(matches!(
        run(&world, &config(&world), &mirror).await.unwrap(),
        SealOutcome::Idle { .. }
    ));
}

/// An empty tree (no genesis yet): idle, nothing sent.
#[tokio::test]
async fn an_empty_log_is_idle() {
    let world = World::new();
    world.state.borrow_mut().published = 0;
    let mirror = MemMirror::default();
    match run(&world, &config(&world), &mirror).await.unwrap() {
        SealOutcome::Idle { log, last_seal, .. } => {
            assert_eq!(log.size, 0);
            assert_eq!(last_seal, None);
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(world.tsa_posts.get(), 0);
    assert_eq!(world.seal_posts.get(), 0);
}

struct BrokenEntropy;

impl Entropy for BrokenEntropy {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), String> {
        Err("no randomness".into())
    }
}

/// No randomness: no request is sent to any authority, each failure is recorded, nothing is
/// posted.
#[tokio::test]
async fn a_failing_entropy_source_sends_nothing() {
    let world = World::new();
    world.add_entries(1);
    let mirror = MemMirror::default();
    let err = seal_once(
        &config(&world),
        &MockHttp(&world),
        &mirror,
        &MockClock(&world),
        &BrokenEntropy,
    )
    .await
    .unwrap_err();
    match &err {
        PublishError::Tokens(TokenError::Insufficient {
            have: 0, failures, ..
        }) => {
            assert_eq!(failures.len(), 4);
            assert!(
                failures
                    .iter()
                    .all(|(_, f)| matches!(f, AuthorityFailure::Entropy(_)))
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(world.tsa_posts.get(), 0);
    assert_eq!(world.seal_posts.get(), 0);
}
