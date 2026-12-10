//! `seal_once`, `fetch_tokens`, `fit_budget` and `check_mirror` against an in-memory sequencer,
//! TEST-ONLY authorities and an in-memory mirror. No network.

mod common;

use common::{
    CountingEntropy, MemMirror, MockClock, MockHttp, START_MS, TsaMode, World, config, config_with,
    log_config, options, run,
};
use rpl_publisher::{
    AuthorityEndpoint, AuthorityFailure, ConfigError, ErrorClass, FetchedToken, LogConfig, Options,
    PublishError, PublisherConfig, SealOutcome, SecretToken, TokenError, check_mirror,
    fetch_tokens, fit_budget,
};
use rpl_tlog::{
    Checkpoint, Genesis, GenesisParams, SealRequest,
    memlog::MemLog,
    rpl_sig::Algorithm,
    rpl_tsa::{TsaError, checkpoint_imprint, verify_token},
};

fn sealed(
    outcome: SealOutcome,
) -> (
    rpl_publisher::SealSummary,
    Checkpoint,
    rpl_publisher::TokenSet,
) {
    match outcome {
        SealOutcome::Sealed {
            seal,
            mirrored,
            tokens,
            ..
        } => (seal, mirrored, tokens),
        other => panic!("expected Sealed, got {other:?}"),
    }
}

#[tokio::test]
async fn happy_path_seals_counts_and_mirrors() {
    let world = World::new();
    world.add_entries(5);
    let s = world.checkpoint();
    let mirror = MemMirror::default();
    let cfg = config(&world);
    let (seal, mirrored, tokens) = sealed(run(&world, &cfg, &mirror).await.unwrap());

    assert_eq!(
        seal.checkpoint, s,
        "S is the log's checkpoint when the run started"
    );
    assert_eq!(seal.leaf_index, s.size, "the record follows S");
    assert!(mirrored.size > seal.leaf_index, "M covers the record");
    assert_eq!(mirror.head_checkpoint(), Some(mirrored.clone()));
    assert_eq!(mirror.publishes.get(), 1);
    assert_eq!(world.seal_posts.get(), 1);
    // All four authorities, in genesis order; T_ckpt and T_late are the virtual clock's second.
    let names: Vec<&str> = tokens.tokens.iter().map(|t| t.authority.as_str()).collect();
    assert_eq!(names, ["tsa-a", "tsa-b", "tsa-c", "tsa-d"]);
    assert_eq!(tokens.failures, []);
    assert_eq!(tokens.dropped, []);
    assert_eq!(seal.authorities.len(), 4);
    assert_eq!(seal.t_ckpt_ms, Some(START_MS));
    assert_eq!(seal.t_late_ms, Some(START_MS));

    // The mirror re-verifies against the log.
    let report = check_mirror(
        cfg.log(),
        cfg.options(),
        &MockHttp(&world),
        &mirror,
        &MockClock(&world),
    )
    .await
    .unwrap();
    assert_eq!(report.mirrored, [mirrored]);
    assert_eq!(report.seals.len(), 1);
}

#[tokio::test]
async fn a_second_run_without_new_entries_does_nothing() {
    let world = World::new();
    world.add_entries(3);
    let mirror = MemMirror::default();
    let cfg = config(&world);
    let (seal, mirrored, _) = sealed(run(&world, &cfg, &mirror).await.unwrap());
    let (tsa, posts, writes) = (
        world.tsa_posts.get(),
        world.seal_posts.get(),
        mirror.publishes.get(),
    );
    for _ in 0..2 {
        match run(&world, &cfg, &mirror).await.unwrap() {
            SealOutcome::Idle {
                log,
                mirrored: m,
                last_seal,
            } => {
                assert_eq!(log, mirrored, "only the seal record since S");
                assert_eq!(m, Some(mirrored.clone()));
                assert_eq!(last_seal, Some(seal.clone()));
            }
            other => panic!("expected Idle, got {other:?}"),
        }
    }
    assert_eq!(world.tsa_posts.get(), tsa, "no authority asked");
    assert_eq!(world.seal_posts.get(), posts, "no seal posted");
    assert_eq!(mirror.publishes.get(), writes, "nothing written");

    // New entries: a second seal, mirrored over the first.
    world.add_entries(2);
    let (seal2, mirrored2, _) = sealed(run(&world, &cfg, &mirror).await.unwrap());
    assert!(seal2.checkpoint.size > seal.checkpoint.size);
    assert!(mirrored2.size > seal2.leaf_index);
    assert_eq!(mirror.notes.borrow().len(), 2);
    let report = check_mirror(
        cfg.log(),
        cfg.options(),
        &MockHttp(&world),
        &mirror,
        &MockClock(&world),
    )
    .await
    .unwrap();
    assert_eq!(report.seals.len(), 2);
}

#[tokio::test]
async fn the_first_run_seals_the_genesis() {
    let world = World::new();
    let mirror = MemMirror::default();
    let (seal, _, _) = sealed(run(&world, &config(&world), &mirror).await.unwrap());
    assert_eq!(seal.checkpoint.size, 1, "the genesis alone");
}

type Expect = fn(&AuthorityFailure) -> bool;

/// Each failure mode of one authority: the other three still seal, and the failure is
/// recorded with its reason.
#[tokio::test]
async fn a_failing_authority_is_recorded_and_the_others_seal() {
    let cases: Vec<(TsaMode, Expect)> = vec![
        (TsaMode::Hang, |f| matches!(f, AuthorityFailure::Timeout)),
        (TsaMode::Garbage, |f| {
            matches!(f, AuthorityFailure::Invalid(_))
        }),
        (TsaMode::WrongNonce, |f| {
            matches!(f, AuthorityFailure::Invalid(TsaError::NonceMismatch))
        }),
        (TsaMode::WrongImprint, |f| {
            matches!(f, AuthorityFailure::Invalid(TsaError::ImprintMismatch))
        }),
        (TsaMode::Unpinned, |f| {
            matches!(
                f,
                AuthorityFailure::Invalid(TsaError::UnpinnedCertificate { .. })
            )
        }),
        (TsaMode::Status(500), |f| {
            matches!(f, AuthorityFailure::Status(500))
        }),
    ];
    for (mode, expected) in cases {
        let world = World::new();
        world.add_entries(2);
        world.set_tsa("tsa-b", mode.clone());
        let mirror = MemMirror::default();
        let (seal, _, tokens) = sealed(run(&world, &config(&world), &mirror).await.unwrap());
        let names: Vec<&str> = tokens.tokens.iter().map(|t| t.authority.as_str()).collect();
        assert_eq!(names, ["tsa-a", "tsa-c", "tsa-d"], "{mode:?}");
        assert_eq!(tokens.failures.len(), 1, "{mode:?}");
        assert_eq!(tokens.failures[0].0, "tsa-b");
        assert!(
            expected(&tokens.failures[0].1),
            "{mode:?}: {:?}",
            tokens.failures
        );
        assert_eq!(seal.authorities, ["tsa-a", "tsa-c", "tsa-d"]);
    }
}

#[tokio::test]
async fn fewer_than_k_authorities_sends_nothing() {
    let world = World::new();
    world.add_entries(2);
    world.set_tsa("tsa-a", TsaMode::Hang);
    world.set_tsa("tsa-c", TsaMode::WrongNonce);
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    match &err {
        PublishError::Tokens(TokenError::Insufficient {
            have: 2,
            need: 3,
            failures,
        }) => {
            let names: Vec<&str> = failures.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(names, ["tsa-a", "tsa-c"]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(err.class(), ErrorClass::Transient);
    assert_eq!(world.seal_posts.get(), 0, "nothing sent to the log");
    assert_eq!(mirror.publishes.get(), 0);
}

fn fetched(
    world: &World,
    name: &str,
    cert: &'static str,
    serial_len: usize,
    cp: &Checkpoint,
) -> FetchedToken {
    let imprint = checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
    let serial = vec![0x5a; serial_len];
    let token = common::tsa::token_with(
        cert,
        &imprint,
        START_MS / 1000,
        &common::tsa::TokenOptions {
            nonce: None,
            serial: (serial_len > 0).then_some(serial.as_slice()),
        },
    );
    let pinned = world
        .genesis
        .timestamp_authorities()
        .iter()
        .find(|t| t.name == name)
        .unwrap();
    let attestation = verify_token(&token, &imprint, core::slice::from_ref(pinned), None).unwrap();
    FetchedToken {
        authority: name.into(),
        token,
        attestation,
    }
}

#[test]
fn the_budget_drops_the_largest_tokens_beyond_k_deterministically() {
    let world = World::new();
    let cp = world.checkpoint();
    let alg = Algorithm::MlDsa87SlhDsaSha2_128f;
    let tokens = vec![
        fetched(&world, "tsa-a", "a", 0, &cp),
        fetched(&world, "tsa-b", "b", 18, &cp),
        fetched(&world, "tsa-c", "c", 10, &cp),
        fetched(&world, "tsa-d", "d", 0, &cp),
    ];
    let len_of = |ts: &[FetchedToken]| {
        SealRequest {
            checkpoint: cp.clone(),
            tokens: ts.iter().map(|t| t.token.clone()).collect(),
        }
        .record_len(alg)
    };
    let all = len_of(&tokens);
    // Everything fits: nothing dropped.
    let (kept, dropped) = fit_budget(&cp, tokens.clone(), 3, alg, all).unwrap();
    assert_eq!(kept, tokens);
    assert_eq!(dropped, []);
    // One byte short: the largest (tsa-b, the longest serial) goes.
    let (kept, dropped) = fit_budget(&cp, tokens.clone(), 3, alg, all - 1).unwrap();
    assert_eq!(dropped, [("tsa-b".to_owned(), tokens[1].token.len())]);
    let names: Vec<&str> = kept.iter().map(|t| t.authority.as_str()).collect();
    assert_eq!(names, ["tsa-a", "tsa-c", "tsa-d"], "order kept");
    // With k = 2, short enough for two: tsa-b then tsa-c go.
    let two = len_of(&[tokens[0].clone(), tokens[3].clone()]);
    let (kept, dropped) = fit_budget(&cp, tokens.clone(), 2, alg, two).unwrap();
    assert_eq!(
        dropped.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        ["tsa-b", "tsa-c"]
    );
    assert_eq!(kept.len(), 2);
    // A tie between equal lengths drops the later one.
    let relabel = |t: &FetchedToken, name: &str| FetchedToken {
        authority: name.into(),
        ..t.clone()
    };
    let tied = vec![relabel(&tokens[0], "first"), relabel(&tokens[0], "second")];
    let (kept, dropped) = fit_budget(&cp, tied.clone(), 1, alg, len_of(&tied) - 1).unwrap();
    assert_eq!(dropped[0].0, "second", "the later of the tied");
    assert_eq!(kept[0].authority, "first");
    // Never below k: with k tokens still too large, nothing.
    assert!(matches!(
        fit_budget(&cp, tokens.clone(), 4, alg, all - 1),
        Err(TokenError::TooLarge { count: 4, .. })
    ));
}

#[tokio::test]
async fn seal_once_applies_the_budget() {
    let world = World::new();
    world.add_entries(1);
    world.set_tsa(
        "tsa-c",
        TsaMode::Ok {
            cert: "c",
            serial_len: 20,
        },
    );
    // Measure the record with all four tokens, then allow 10 bytes less: tsa-c's token is the
    // largest by 20 bytes of serial, while ECDSA signatures vary a token's length by a few bytes
    // from one request to the next.
    let probe = fetch_tokens(
        &config(&world),
        &world.checkpoint(),
        &MockHttp(&world),
        &MockClock(&world),
        &CountingEntropy(&world),
    )
    .await
    .unwrap();
    let full = SealRequest {
        checkpoint: world.checkpoint(),
        tokens: probe.tokens.iter().map(|t| t.token.clone()).collect(),
    }
    .record_len(Algorithm::MlDsa87SlhDsaSha2_128f);
    let cfg = config_with(
        &world,
        &["a", "b", "c", "d"],
        Options {
            max_entry_size: full - 10,
            ..options()
        },
    );
    let mirror = MemMirror::default();
    let (seal, _, tokens) = sealed(run(&world, &cfg, &mirror).await.unwrap());
    assert_eq!(tokens.dropped.len(), 1);
    assert_eq!(tokens.dropped[0].0, "tsa-c", "the largest token");
    assert_eq!(seal.authorities, ["tsa-a", "tsa-b", "tsa-d"]);

    // A budget even k tokens can't meet: nothing is sent.
    world.add_entries(1);
    let posts = world.seal_posts.get();
    let tiny = config_with(
        &world,
        &["a", "b", "c", "d"],
        Options {
            max_entry_size: 1000,
            ..options()
        },
    );
    let err = run(&world, &tiny, &mirror).await.unwrap_err();
    assert!(
        matches!(
            err,
            PublishError::Tokens(TokenError::TooLarge { count: 3, .. })
        ),
        "{err:?}"
    );
    assert_eq!(world.seal_posts.get(), posts);
}

#[tokio::test]
async fn a_refused_seal_is_reported_once_and_nothing_is_mirrored() {
    for code in [409, 422] {
        let world = World::new();
        world.add_entries(2);
        world.state.borrow_mut().seal_status = Some(code);
        let mirror = MemMirror::default();
        let err = run(&world, &config(&world), &mirror).await.unwrap_err();
        match &err {
            PublishError::SealRefused { status, message } => {
                assert_eq!(*status, code);
                assert_eq!(message, &format!("refused with {code}"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(err.class(), ErrorClass::Refused);
        assert_eq!(world.seal_posts.get(), 1, "no retry");
        assert_eq!(mirror.publishes.get(), 0);
    }
}

#[tokio::test]
async fn a_lost_seal_is_refused_by_the_floor_until_the_log_grows() {
    let world = World::new();
    world.add_entries(2);
    // The sequencer's floor moved for this size but the record was lost (SPEC §7.2).
    let size = world.checkpoint().size;
    world.state.borrow_mut().floor = size;
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(
        matches!(err, PublishError::SealRefused { status: 409, .. }),
        "{err:?}"
    );
    // The log grows: a later, larger seal.
    world.add_entries(1);
    let (seal, _, _) = sealed(run(&world, &config(&world), &mirror).await.unwrap());
    assert_eq!(seal.checkpoint.size, size + 1);
}

#[tokio::test]
async fn a_fresh_mirror_catches_up_without_a_new_seal() {
    let world = World::new();
    world.add_entries(2);
    let mirror = MemMirror::default();
    run(&world, &config(&world), &mirror).await.unwrap();
    // A second mirror (a misconfigured second publisher) that doesn't know of the seal: its
    // run catches up first, then finds nothing to seal.
    let other = MemMirror::default();
    match run(&world, &config(&world), &other).await.unwrap() {
        SealOutcome::CaughtUp { .. } => {}
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn a_mirror_head_on_another_branch_stops_the_run() {
    let world = World::new();
    world.add_entries(4);
    // A forked tree of the same log key: entry 2 differs.
    let mut fork = MemLog::new(common::ORIGIN);
    fork.append(world.genesis.as_bytes());
    fork.append(b"entry 1");
    fork.append(b"forked entry 2");
    let fork_cp = fork.checkpoint();
    let mirror = MemMirror::default();
    mirror.notes.borrow_mut().push(world.sign(&fork_cp));
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::Inconsistent { .. }), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(world.tsa_posts.get(), 0, "stopped before any token");
    assert_eq!(world.seal_posts.get(), 0);
    assert_eq!(mirror.publishes.get(), 0);
}

#[tokio::test]
async fn a_log_behind_the_mirror_is_a_rollback() {
    let world = World::new();
    world.add_entries(4);
    let ahead = world.checkpoint();
    let mirror = MemMirror::default();
    mirror.notes.borrow_mut().push(world.sign(&ahead));
    // The log serves an older tree.
    world.state.borrow_mut().published = 3;
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::Rollback { .. }), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(world.seal_posts.get(), 0);
}

#[tokio::test]
async fn m_inconsistent_with_the_mirror_is_never_mirrored() {
    let world = World::new();
    world.add_entries(3);
    let mirror = MemMirror::default();
    run(&world, &config(&world), &mirror).await.unwrap();
    let head = mirror.head_checkpoint();
    world.add_entries(2);
    // The log forks right after appending the next seal record.
    world.state.borrow_mut().fork_after_seal = true;
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::Inconsistent { .. }), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(world.seal_posts.get(), 2, "the seal was posted");
    assert_eq!(mirror.head_checkpoint(), head, "but M wasn't mirrored");
    assert_eq!(mirror.publishes.get(), 1);
}

#[tokio::test]
async fn a_record_that_does_not_count_is_never_mirrored() {
    let world = World::new();
    world.add_entries(2);
    // The record lands, but signed with a key the genesis doesn't list: the scan ignores it.
    world.state.borrow_mut().foreign_seal_signer = true;
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(
        matches!(err, PublishError::RecordNotCounted { .. }),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(mirror.publishes.get(), 0);
}

#[tokio::test]
async fn a_bad_checkpoint_signature_stops_the_run() {
    let world = World::new();
    world.add_entries(1);
    world.state.borrow_mut().corrupt_checkpoint = true;
    let mirror = MemMirror::default();
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::BadCheckpoint(_)), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);
    assert_eq!(world.tsa_posts.get(), 0);
}

#[tokio::test]
async fn a_crash_before_mirroring_is_caught_up_by_the_next_run() {
    let world = World::new();
    world.add_entries(2);
    let mirror = MemMirror::default();
    mirror.fail_next.set(1);
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::Mirror(_)), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Mirror);
    assert!(mirror.head_checkpoint().is_none());
    // The record is in the log; the next run mirrors a checkpoint covering it, with no new
    // seal.
    let posts = world.seal_posts.get();
    match run(&world, &config(&world), &mirror).await.unwrap() {
        SealOutcome::CaughtUp { mirrored, seal } => {
            assert!(mirrored.size > seal.leaf_index);
            assert_eq!(mirror.head_checkpoint(), Some(mirrored));
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(world.seal_posts.get(), posts);
    assert!(matches!(
        run(&world, &config(&world), &mirror).await.unwrap(),
        SealOutcome::Idle { .. }
    ));
}

#[tokio::test]
async fn polling_is_bounded_and_the_next_run_catches_up() {
    let world = World::new();
    world.add_entries(2);
    let mirror = MemMirror::default();
    // The checkpoint covering the record shows up only after more polls than allowed.
    world.state.borrow_mut().hold_polls = 10;
    let err = run(&world, &config(&world), &mirror).await.unwrap_err();
    assert!(
        matches!(err, PublishError::NotCovered { attempts: 5, .. }),
        "{err:?}"
    );
    assert_eq!(err.class(), ErrorClass::Transient);
    assert!(world.now.get() > START_MS, "it slept between polls");
    // The checkpoint shows up: the next run finds the record and catches up, with no new seal.
    world.state.borrow_mut().hold_polls = 0;
    world.state.borrow_mut().held = None;
    assert!(matches!(
        run(&world, &config(&world), &mirror).await.unwrap(),
        SealOutcome::CaughtUp { .. }
    ));
    // Polling within the bound succeeds.
    world.add_entries(1);
    world.state.borrow_mut().hold_polls = 1;
    sealed(run(&world, &config(&world), &mirror).await.unwrap());
}

#[test]
fn configuration_is_validated_against_the_genesis() {
    let world = World::new();
    let token = || SecretToken::new(common::SEAL_TOKEN.into()).unwrap();
    let mk = |names: &[AuthorityEndpoint]| {
        PublisherConfig::new(log_config(&world), names, token(), options())
    };
    let ep = |name: &str| AuthorityEndpoint {
        name: name.into(),
        url: "https://tsa.example/".into(),
    };
    assert!(matches!(
        mk(&[ep("tsa-a"), ep("tsa-b"), ep("nope")]),
        Err(ConfigError::UnknownAuthority(_))
    ));
    assert!(matches!(
        mk(&[ep("tsa-a"), ep("tsa-b"), ep("tsa-a")]),
        Err(ConfigError::DuplicateAuthority(_))
    ));
    assert!(matches!(
        mk(&[ep("tsa-a"), ep("tsa-b")]),
        Err(ConfigError::TooFewAuthorities { have: 2, need: 3 })
    ));
    assert!(matches!(
        mk(&[
            ep("tsa-a"),
            ep("tsa-b"),
            AuthorityEndpoint {
                name: "tsa-c".into(),
                url: "ftp://x".into()
            }
        ]),
        Err(ConfigError::Url { .. })
    ));
    // Kept in the genesis's order, whatever the configured order.
    let cfg = mk(&[ep("tsa-d"), ep("tsa-b"), ep("tsa-a")]).unwrap();
    let names: Vec<&str> = cfg.authorities().iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["tsa-a", "tsa-b", "tsa-d"]);

    let g = world.genesis.as_bytes();
    assert!(matches!(
        LogConfig::new("http://log.example", common::ORIGIN, g),
        Err(ConfigError::Url { .. })
    ));
    assert!(LogConfig::new("http://127.0.0.1:8803", common::ORIGIN, g).is_ok());
    assert!(LogConfig::new("http://localhost:8803/", common::ORIGIN, g).is_ok());
    assert!(matches!(
        LogConfig::new(common::LOG_URL, "other.example/log", g),
        Err(ConfigError::OriginMismatch { .. })
    ));
    assert!(matches!(
        LogConfig::new(common::LOG_URL, common::ORIGIN, &g[..g.len() - 1]),
        Err(ConfigError::Genesis(_))
    ));
}

#[test]
fn a_witnessed_genesis_is_refused() {
    let mut params: GenesisParams = common::genesis().params().clone();
    params.bootstrap = rpl_tlog::BootstrapPhase::Witnessed;
    params.timestamp_authorities = Vec::new();
    params.k_tsa = 0;
    params.witnesses = vec![rpl_tlog::GenesisWitness {
        name: "w.example".into(),
        alg: rpl_tlog::WitnessAlg::SubtreeV1MlDsa44,
        key: vec![1; rpl_tlog::genesis::ML_DSA_44_PUBLIC_KEY_LEN],
    }];
    params.k = 1;
    let g = Genesis::new(params).unwrap();
    assert!(matches!(
        LogConfig::new(common::LOG_URL, common::ORIGIN, g.as_bytes()),
        Err(ConfigError::NotTimestampAuthorityPhase)
    ));
}
