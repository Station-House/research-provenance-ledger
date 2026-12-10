//! `DirMirror`: the layout, atomic publishing, every refusal, the writers' lock (M1), the head
//! repair after a crash (M2), opening (M4) and temporary files (M6).

#![cfg(feature = "native")]

mod common;

use std::path::PathBuf;

use common::{MockClock, MockHttp, World, config, run};
use rpl_publisher::{
    DirMirror, DirMirrorError, ErrorClass, HeadUpdate, Mirror, MirrorRefusal, PublishError,
    SealOutcome, check_mirror,
    dir_mirror::{ENTRIES_DIR, HEAD_FILE, LOCK_FILE, TMP_PREFIX, entry_name},
    mirror::note_checkpoint,
};
use rpl_tlog::{Checkpoint, ConsistencyProofs, Hash};

/// A fresh directory under the system's temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rpl-publisher-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn listing(dir: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    for sub in [dir.to_owned(), dir.join(ENTRIES_DIR)] {
        for e in std::fs::read_dir(&sub).unwrap() {
            let e = e.unwrap();
            let bytes = if e.path().is_file() {
                std::fs::read(e.path()).unwrap().len()
            } else {
                0
            };
            out.push(format!("{}:{bytes}", e.path().display()));
        }
    }
    out.sort();
    out
}

fn proof(world: &World, old: &Checkpoint, new: &Checkpoint) -> Vec<Hash> {
    if old.size == new.size {
        return Vec::new();
    }
    world
        .state
        .borrow()
        .log
        .consistency_proof(old, new)
        .unwrap()
        .unwrap()
}

async fn put(
    mirror: &DirMirror,
    previous: Option<&Checkpoint>,
    cp: &Checkpoint,
    note: &[u8],
    consistency: &[Hash],
) -> Result<(), DirMirrorError> {
    mirror
        .publish(&HeadUpdate {
            previous,
            checkpoint: cp,
            note,
            consistency,
        })
        .await
}

#[tokio::test]
async fn layout_and_extension() {
    let tmp = TempDir::new("layout");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    assert_eq!(mirror.head().await.unwrap(), None);
    assert_eq!(mirror.history().await.unwrap(), Vec::<Vec<u8>>::new());

    put(&mirror, None, &a, &note_a, &[]).await.unwrap();
    let entry = tmp.0.join(ENTRIES_DIR).join(entry_name(a.size));
    assert_eq!(entry.file_name().unwrap(), "00000000000000000004");
    assert_eq!(std::fs::read(&entry).unwrap(), note_a);
    assert_eq!(std::fs::read(tmp.0.join(HEAD_FILE)).unwrap(), note_a);
    assert_eq!(mirror.head().await.unwrap(), Some(note_a.clone()));

    world.add_entries(300);
    let b = world.checkpoint();
    let note_b = world.sign(&b);
    put(&mirror, Some(&a), &b, &note_b, &proof(&world, &a, &b))
        .await
        .unwrap();
    assert_eq!(mirror.history().await.unwrap(), [note_a, note_b.clone()]);
    assert_eq!(mirror.head().await.unwrap(), Some(note_b.clone()));
    assert_eq!(mirror.head_copy().unwrap(), Some(note_b));
    // No temporary file is left behind.
    assert!(
        listing(&tmp.0)
            .iter()
            .all(|l| !l.contains(".rpl-publisher-tmp")),
        "{:?}",
        listing(&tmp.0)
    );
}

#[tokio::test]
async fn refusals_change_nothing() {
    let tmp = TempDir::new("refusals");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    put(&mirror, None, &a, &note_a, &[]).await.unwrap();
    world.add_entries(2);
    let b = world.checkpoint();
    let note_b = world.sign(&b);
    let good = proof(&world, &a, &b);
    let before = listing(&tmp.0);

    // A stale or missing `previous`: the head moved.
    let refused = |r: Result<(), DirMirrorError>| match r {
        Err(DirMirrorError::Refused(why)) => why,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        refused(put(&mirror, None, &b, &note_b, &good).await),
        MirrorRefusal::HeadMoved {
            expected: None,
            found: Some(a.size)
        }
    );
    let older = world.state.borrow().log.checkpoint_at(2);
    assert!(matches!(
        refused(put(&mirror, Some(&older), &b, &note_b, &good).await),
        MirrorRefusal::HeadMoved { .. }
    ));
    // A proof that doesn't prove it.
    assert_eq!(
        refused(put(&mirror, Some(&a), &b, &note_b, &[Hash([9; 32])]).await),
        MirrorRefusal::NotAnExtension
    );
    // A fork at a larger size.
    let forked = Checkpoint {
        root: Hash([7; 32]),
        ..b.clone()
    };
    assert_eq!(
        refused(put(&mirror, Some(&a), &forked, &world.sign(&forked), &good).await),
        MirrorRefusal::NotAnExtension
    );
    // A different checkpoint at the head's size.
    let same_size = Checkpoint {
        root: Hash([7; 32]),
        ..a.clone()
    };
    assert_eq!(
        refused(put(&mirror, Some(&a), &same_size, &world.sign(&same_size), &[]).await),
        MirrorRefusal::NotAnExtension
    );
    // A note that isn't the update's checkpoint.
    assert_eq!(
        refused(put(&mirror, Some(&a), &b, &note_a, &good).await),
        MirrorRefusal::NoteMismatch
    );
    assert_eq!(listing(&tmp.0), before, "nothing changed");
    assert_eq!(mirror.head().await.unwrap(), Some(note_a));
}

#[tokio::test]
async fn an_entry_is_never_overwritten() {
    let tmp = TempDir::new("immutable");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    put(&mirror, None, &a, &note_a, &[]).await.unwrap();
    // The same checkpoint again, with other signature bytes (hedged signing): accepted, and the
    // entry keeps its first note.
    let again = world.sign(&a);
    assert_ne!(again, note_a);
    put(&mirror, Some(&a), &a, &again, &[]).await.unwrap();
    assert_eq!(
        std::fs::read(tmp.0.join(ENTRIES_DIR).join(entry_name(a.size))).unwrap(),
        note_a
    );
    assert_eq!(mirror.head_copy().unwrap(), Some(note_a));
}

#[tokio::test]
async fn an_interrupted_publish_leaves_a_readable_head() {
    let tmp = TempDir::new("interrupted");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    put(&mirror, None, &a, &note_a, &[]).await.unwrap();
    // A crash after the entry was linked but before the head copy was replaced.
    world.add_entries(2);
    let b = world.checkpoint();
    let note_b = world.sign(&b);
    std::fs::write(tmp.0.join(ENTRIES_DIR).join(entry_name(b.size)), &note_b).unwrap();
    assert_eq!(
        mirror.head_copy().unwrap(),
        Some(note_a),
        "the copy is stale"
    );
    assert_eq!(
        mirror.head().await.unwrap(),
        Some(note_b.clone()),
        "the largest entry is the head"
    );
    // The next publish extends the real head and repairs the copy.
    world.add_entries(1);
    let c = world.checkpoint();
    let note_c = world.sign(&c);
    put(&mirror, Some(&b), &c, &note_c, &proof(&world, &b, &c))
        .await
        .unwrap();
    assert_eq!(mirror.head_copy().unwrap(), Some(note_c));
    assert_eq!(mirror.history().await.unwrap().len(), 3);
}

#[tokio::test]
async fn a_malformed_directory_is_refused() {
    let world = World::new();
    world.add_entries(1);
    let a = world.checkpoint();
    let note_a = world.sign(&a);

    // A stray file among the entries.
    let tmp = TempDir::new("stray");
    let mirror = DirMirror::open(&tmp.0).unwrap();
    std::fs::write(tmp.0.join(ENTRIES_DIR).join("notes.txt"), b"x").unwrap();
    assert!(matches!(
        mirror.head().await,
        Err(DirMirrorError::Corrupt(_))
    ));
    assert!(matches!(
        put(&mirror, None, &a, &note_a, &[]).await,
        Err(DirMirrorError::Corrupt(_))
    ));

    // A head copy without entries: no head (the entries are authoritative), and every write
    // refuses it as a foreign copy (`a_foreign_head_copy_is_never_overwritten`).
    let tmp = TempDir::new("headonly");
    let mirror = DirMirror::open(&tmp.0).unwrap();
    std::fs::write(tmp.0.join(HEAD_FILE), &note_a).unwrap();
    assert_eq!(mirror.head().await.unwrap(), None);
    assert!(matches!(
        put(&mirror, None, &a, &note_a, &[]).await,
        Err(DirMirrorError::Refused(
            MirrorRefusal::ForeignHeadCopy { .. }
        ))
    ));
    assert_eq!(listing(&tmp.0).len(), 3, "{:?}", listing(&tmp.0));

    // An entry whose note is for another size.
    let tmp = TempDir::new("wrongsize");
    let mirror = DirMirror::open(&tmp.0).unwrap();
    std::fs::write(
        tmp.0.join(ENTRIES_DIR).join(entry_name(a.size + 1)),
        &note_a,
    )
    .unwrap();
    assert!(matches!(
        mirror.history().await,
        Err(DirMirrorError::Corrupt(_))
    ));
    assert_eq!(note_checkpoint(&note_a), Some(a));
}

/// Polls a future that is ready at once (`DirMirror`'s are).
fn now<T>(fut: impl Future<Output = T>) -> T {
    let mut fut = std::pin::pin!(fut);
    match fut
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("DirMirror's futures are ready at once"),
    }
}

/// M1: while another writer holds the lock, publishing and repairing are refused and change
/// nothing; once it is released, they work.
#[tokio::test]
async fn a_held_lock_refuses_writers() {
    let tmp = TempDir::new("locked");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    put(&mirror, None, &a, &note_a, &[]).await.unwrap();
    world.add_entries(2);
    let b = world.checkpoint();
    let note_b = world.sign(&b);
    let good = proof(&world, &a, &b);
    let before = listing(&tmp.0);

    let holder = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(tmp.0.join(LOCK_FILE))
        .unwrap();
    fs4::FileExt::try_lock(&holder).unwrap();
    assert!(matches!(
        put(&mirror, Some(&a), &b, &note_b, &good).await,
        Err(DirMirrorError::Locked(_))
    ));
    std::fs::remove_file(tmp.0.join(HEAD_FILE)).unwrap();
    assert!(matches!(
        mirror.repair_head(&note_a).await,
        Err(DirMirrorError::Locked(_))
    ));
    assert_eq!(mirror.head_copy().unwrap(), None, "nothing repaired");
    drop(holder);
    assert!(mirror.repair_head(&note_a).await.unwrap());
    assert_eq!(listing(&tmp.0), before, "nothing changed while locked");
    put(&mirror, Some(&a), &b, &note_b, &good).await.unwrap();
    assert_eq!(mirror.head().await.unwrap(), Some(note_b));
}

/// M1: overlapping writers over the same head, on threads: at most one succeeds, the head never
/// regresses, and no second branch is mirrored.
#[test]
fn overlapping_writers_cannot_both_move_the_head() {
    let tmp = TempDir::new("overlap");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = std::sync::Arc::new(DirMirror::open(&tmp.0).unwrap());
    now(put(&mirror, None, &a, &note_a, &[])).unwrap();
    // Eight candidate heads of increasing size, each with a valid proof from `a`.
    let mut updates = Vec::new();
    for _ in 0..8 {
        world.add_entries(1);
        let c = world.checkpoint();
        updates.push((c.clone(), world.sign(&c), proof(&world, &a, &c)));
    }
    for _ in 0..20 {
        let results: Vec<Result<(), String>> = std::thread::scope(|scope| {
            let handles: Vec<_> = updates
                .iter()
                .map(|(c, note, prf)| {
                    let mirror = std::sync::Arc::clone(&mirror);
                    let a = a.clone();
                    scope.spawn(move || {
                        now(put(&mirror, Some(&a), c, note, prf)).map_err(|e| e.to_string())
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let ok = results.iter().filter(|r| r.is_ok()).count();
        let history = now(mirror.history()).unwrap();
        // The first round moves the head once; later rounds all find it moved.
        assert!(ok <= 1, "{results:?}");
        assert!(
            history.len() <= 2,
            "only one branch past a: {}",
            history.len()
        );
        for r in results.iter().filter_map(|r| r.as_ref().err()) {
            assert!(
                r.contains("moved") || r.contains("lock"),
                "a refusal, never a partial write: {r}"
            );
        }
    }
    let history = now(mirror.history()).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(mirror.head_copy().unwrap().as_ref(), history.last());
    assert!(
        listing(&tmp.0).iter().all(|l| !l.contains(TMP_PREFIX)),
        "no temporary file left"
    );
}

/// M2: a crash after the entry was linked but before the head copy was written, then an idle
/// run: the run repairs the copy (reported), and `check_mirror` sees it stale before and clean
/// after. The largest entry stays authoritative throughout.
#[tokio::test]
async fn an_idle_run_repairs_a_head_copy_left_by_a_crash() {
    for crash in ["missing", "stale"] {
        let world = World::new();
        world.add_entries(2);
        let cfg = config(&world);
        let tmp = TempDir::new("repair");
        let mirror = DirMirror::open(&tmp.0).unwrap();
        run(&world, &cfg, &mirror).await.unwrap();
        world.add_entries(1);
        run(&world, &cfg, &mirror).await.unwrap();
        let history = mirror.history().await.unwrap();
        assert_eq!(history.len(), 2);
        // The crash: the copy is missing (first publish) or the earlier entry.
        match crash {
            "missing" => std::fs::remove_file(tmp.0.join(HEAD_FILE)).unwrap(),
            _ => std::fs::write(tmp.0.join(HEAD_FILE), &history[0]).unwrap(),
        }
        let err = check_mirror(
            cfg.log(),
            cfg.options(),
            &MockHttp(&world),
            &mirror,
            &MockClock(&world),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PublishError::StaleHeadCopy { .. }), "{err:?}");
        assert_eq!(err.class(), ErrorClass::Mirror);
        assert_eq!(mirror.head().await.unwrap().as_ref(), history.last());
        // An idle run: nothing to seal, but the copy is repaired.
        let posts = world.seal_posts.get();
        match run(&world, &cfg, &mirror).await.unwrap() {
            SealOutcome::Idle { head_repaired, .. } => assert!(head_repaired, "{crash}"),
            o => panic!("{o:?}"),
        }
        assert_eq!(world.seal_posts.get(), posts);
        assert_eq!(mirror.head_copy().unwrap().as_ref(), history.last());
        check_mirror(
            cfg.log(),
            cfg.options(),
            &MockHttp(&world),
            &mirror,
            &MockClock(&world),
        )
        .await
        .unwrap();
        // The next idle run has nothing to repair.
        match run(&world, &cfg, &mirror).await.unwrap() {
            SealOutcome::Idle { head_repaired, .. } => assert!(!head_repaired),
            o => panic!("{o:?}"),
        }
    }
}

/// `repair_head` refuses, changing nothing, if the head is no longer the verified note.
#[tokio::test]
async fn repair_refuses_a_moved_head() {
    let tmp = TempDir::new("repairmoved");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    put(&mirror, None, &a, &note_a, &[]).await.unwrap();
    assert!(!mirror.repair_head(&note_a).await.unwrap(), "nothing to do");
    world.add_entries(1);
    let other = world.sign(&world.checkpoint());
    assert!(matches!(
        mirror.repair_head(&other).await,
        Err(DirMirrorError::Refused(MirrorRefusal::HeadMoved { .. }))
    ));
    assert_eq!(mirror.head_copy().unwrap(), Some(note_a));
}

/// M3 with `DirMirror`: an oversize head copy reads as one that matches no entry (a safety
/// alarm), not as an I/O error.
#[tokio::test]
async fn an_oversize_head_copy_is_a_safety_alarm() {
    let tmp = TempDir::new("oversize");
    let world = World::new();
    world.add_entries(2);
    let cfg = config(&world);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    run(&world, &cfg, &mirror).await.unwrap();
    std::fs::write(tmp.0.join(HEAD_FILE), vec![b'x'; (1 << 20) + 10]).unwrap();
    let err = check_mirror(
        cfg.log(),
        cfg.options(),
        &MockHttp(&world),
        &mirror,
        &MockClock(&world),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PublishError::BadHeadCopy(_)), "{err:?}");
    assert_eq!(err.class(), ErrorClass::Safety);
}

/// `check_mirror` of a `DirMirror` against the world.
async fn check_dir(
    world: &World,
    cfg: &rpl_publisher::PublisherConfig,
    mirror: &DirMirror,
) -> Result<rpl_publisher::MirrorReport, PublishError> {
    check_mirror(
        cfg.log(),
        cfg.options(),
        &MockHttp(world),
        mirror,
        &MockClock(world),
    )
    .await
}

/// N3: a head copy that no publish left (byte-identical to no entry: garbage, the head re-signed,
/// another checkpoint, an oversize file; or a copy with no entries) is never overwritten. The
/// repair and every publish refuse it ([`MirrorRefusal::ForeignHeadCopy`]), `seal_once` stops
/// with a safety alarm (exit 4) before posting anything, and `check_mirror` reports the same
/// alarm. A stale copy (an earlier entry) is still repaired.
#[tokio::test]
async fn a_foreign_head_copy_is_never_overwritten() {
    let world = World::new();
    world.add_entries(2);
    let cfg = config(&world);
    let tmp = TempDir::new("foreign");
    let mirror = DirMirror::open(&tmp.0).unwrap();
    run(&world, &cfg, &mirror).await.unwrap();
    world.add_entries(1);
    run(&world, &cfg, &mirror).await.unwrap();
    let history = mirror.history().await.unwrap();
    assert_eq!(history.len(), 2);
    let head_note = history.last().unwrap().clone();
    let head_cp = note_checkpoint(&head_note).unwrap();
    let resigned = world.sign(&head_cp);
    assert_ne!(resigned, head_note, "hedged signatures differ");
    world.add_entries(1);
    let unmirrored = world.sign(&world.checkpoint());
    let cases: [(&str, Vec<u8>); 4] = [
        ("garbage", b"not a note\n".to_vec()),
        ("re-signed head", resigned),
        ("unmirrored checkpoint", unmirrored),
        ("oversize", vec![b'x'; (1 << 20) + 10]),
    ];
    for (name, copy) in cases {
        std::fs::write(tmp.0.join(HEAD_FILE), &copy).unwrap();
        let before = listing(&tmp.0);
        assert!(
            matches!(
                mirror.repair_head(&head_note).await,
                Err(DirMirrorError::Refused(
                    MirrorRefusal::ForeignHeadCopy { .. }
                ))
            ),
            "{name}"
        );
        let posts = (world.seal_posts.get(), world.tsa_posts.get());
        let err = run(&world, &cfg, &mirror).await.unwrap_err();
        assert!(
            matches!(err, PublishError::BadHeadCopy(_)),
            "{name}: {err:?}"
        );
        assert_eq!(err.class(), ErrorClass::Safety, "{name}");
        assert_eq!(err.class().exit_code(), 4);
        assert_eq!(
            (world.seal_posts.get(), world.tsa_posts.get()),
            posts,
            "{name}: nothing sent"
        );
        let err = check_dir(&world, &cfg, &mirror).await.unwrap_err();
        assert!(
            matches!(err, PublishError::BadHeadCopy(_)),
            "{name}: {err:?}"
        );
        // A direct publish over it is refused too.
        let next = world.checkpoint();
        assert!(
            matches!(
                put(
                    &mirror,
                    Some(&head_cp),
                    &next,
                    &world.sign(&next),
                    &proof(&world, &head_cp, &next)
                )
                .await,
                Err(DirMirrorError::Refused(
                    MirrorRefusal::ForeignHeadCopy { .. }
                ))
            ),
            "{name}"
        );
        assert_eq!(listing(&tmp.0), before, "{name}: nothing changed");
        assert_eq!(
            std::fs::read(tmp.0.join(HEAD_FILE)).unwrap(),
            copy,
            "{name}"
        );
    }
    // A stale copy (the earlier entry) is an interrupted publish: repaired.
    std::fs::write(tmp.0.join(HEAD_FILE), &history[0]).unwrap();
    assert!(mirror.repair_head(&head_note).await.unwrap());
    assert_eq!(mirror.head_copy().unwrap(), Some(head_note));
    check_dir(&world, &cfg, &mirror).await.unwrap();
}

/// N3: a head copy in a mirror with no entries is the same safety alarm (exit 4) for
/// `check_mirror` and `seal_once`, which writes nothing.
#[tokio::test]
async fn a_head_copy_without_entries_is_a_safety_alarm() {
    let world = World::new();
    world.add_entries(2);
    let cfg = config(&world);
    let tmp = TempDir::new("headnoentries");
    let mirror = DirMirror::open(&tmp.0).unwrap();
    let stray = world.sign(&world.checkpoint());
    std::fs::write(tmp.0.join(HEAD_FILE), &stray).unwrap();
    let err = check_mirror(
        cfg.log(),
        cfg.options(),
        &MockHttp(&world),
        &mirror,
        &MockClock(&world),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PublishError::BadHeadCopy(_)), "{err:?}");
    assert_eq!(err.class().exit_code(), 4);
    let err = run(&world, &cfg, &mirror).await.unwrap_err();
    assert!(matches!(err, PublishError::BadHeadCopy(_)), "{err:?}");
    assert_eq!(err.class().exit_code(), 4);
    assert_eq!((world.seal_posts.get(), world.tsa_posts.get()), (0, 0));
    assert_eq!(mirror.history().await.unwrap(), Vec::<Vec<u8>>::new());
    assert_eq!(std::fs::read(tmp.0.join(HEAD_FILE)).unwrap(), stray);
}

/// Nit: two first runs opening the same new mirror at once both succeed (creating
/// `checkpoints/` is idempotent).
#[test]
fn concurrent_first_opens_all_succeed() {
    for round in 0..20 {
        let tmp = TempDir::new(&format!("openrace{round}"));
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        DirMirror::open(&tmp.0).map(|_| ())
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap().unwrap();
            }
        });
        assert!(tmp.0.join(ENTRIES_DIR).is_dir());
    }
}

/// M4: `open_existing` creates nothing and refuses a missing mirror; `open` refuses a missing
/// root (creating nothing) and creates only `checkpoints/` in an existing one.
#[test]
fn opening_never_creates_a_mirror_root() {
    let tmp = TempDir::new("open");
    let missing = tmp.0.join("typo");
    assert!(matches!(
        DirMirror::open_existing(&missing),
        Err(DirMirrorError::NotADirectory(_))
    ));
    assert!(matches!(
        DirMirror::open(&missing),
        Err(DirMirrorError::NotADirectory(_))
    ));
    assert!(!missing.exists(), "nothing created");
    // An existing root without checkpoints/: open_existing refuses, open creates it.
    assert!(matches!(
        DirMirror::open_existing(&tmp.0),
        Err(DirMirrorError::NotADirectory(_))
    ));
    assert!(!tmp.0.join(ENTRIES_DIR).exists());
    DirMirror::open(&tmp.0).unwrap();
    assert!(tmp.0.join(ENTRIES_DIR).is_dir());
    DirMirror::open_existing(&tmp.0).unwrap();
    // A file is not a mirror.
    let file = tmp.0.join("file");
    std::fs::write(&file, b"x").unwrap();
    assert!(matches!(
        DirMirror::open(&file),
        Err(DirMirrorError::NotADirectory(_))
    ));
}

/// M6: temporary files left by a crashed writer (even with a name a reused PID would pick) are
/// removed by the next writer under the lock, and never block it; a refused publish leaves none.
#[tokio::test]
async fn stale_temporary_files_never_wedge_the_mirror() {
    let tmp = TempDir::new("tmpfiles");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    for name in ["1-0", "1-1", "00ff"] {
        std::fs::write(tmp.0.join(format!("{TMP_PREFIX}{name}")), b"partial").unwrap();
    }
    put(&mirror, None, &a, &note_a, &[]).await.unwrap();
    assert!(
        listing(&tmp.0).iter().all(|l| !l.contains(TMP_PREFIX)),
        "{:?}",
        listing(&tmp.0)
    );
    // A refusal writes no temporary file.
    let refused = put(&mirror, None, &a, &note_a, &[]).await;
    assert!(matches!(refused, Err(DirMirrorError::Refused(_))));
    assert!(listing(&tmp.0).iter().all(|l| !l.contains(TMP_PREFIX)));
}
