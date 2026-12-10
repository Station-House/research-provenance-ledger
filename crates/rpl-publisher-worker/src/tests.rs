//! Unit tests, run natively: [`GitHubMirror`] against a fake GitHub on loopback (a small
//! in-process HTTP server with Git's compare-and-swap and GitHub's commit and contents APIs;
//! `tests/common/fake_github.rs`), and whole triggers ([`Trigger`]) against `rpl-publisher`'s
//! offline sequencer (its `tests/common`, with `rpl-tlog`'s TEST-ONLY authorities), that mirror
//! and an in-memory state bucket. Nothing here contacts a real GitHub, log or authority.

// Checkpoints `a`, `b`, `c` with their notes; fakes whose async methods answer at once.
#![allow(clippy::many_single_char_names, clippy::unused_async_trait_impl)]

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
};

use rpl_publisher::{
    AuditState, ErrorClass, HeadUpdate, Http, HttpError, HttpResponse, Mirror, MirrorRefusal,
    PublishError,
    mirror::note_checkpoint,
    worker_state::{MirrorTip, StateKey, open_object, seal_object},
};
use rpl_tlog::{Checkpoint, ConsistencyProofs, Hash, SealScanState, WitnessPolicy};

#[path = "../../rpl-publisher/tests/common/mod.rs"]
mod common;
#[path = "../tests/common/fake_github.rs"]
mod fake_github;

use common::{CountingEntropy, MockClock, MockHttp, START_MS, World};
use fake_github::{FakeGitHub, Race};

use crate::{
    config::{AuditConfig, Config},
    github::{
        ENTRIES_DIR, GitHubError, GitHubHttp, GitHubMirror, GitHubToken, HEAD_FILE,
        MAX_CATCHUP_COMMITS, Method, Repo, entry_path,
    },
    run::{
        AUDIT_STATE, Bucket, FAILURES, Level, Logger, MIRROR_TIP, SCAN_STATE, STOPPED, Setup,
        Trigger, Verdict, cycle_budget_hours,
    },
};

const TOKEN: &str = "ghp_TEST-ONLY-not-a-real-token-0123456789";
const BRANCH: &str = "main";
const STATE_KEY: &[u8] = b"TEST-ONLY-state-hmac-key-0123456789abcdef";

fn state_key() -> StateKey {
    StateKey::new(STATE_KEY).unwrap()
}

/// The genesis policy of `rpl-publisher`'s test log (every `World`'s: fixed keys).
fn policy() -> WitnessPolicy {
    WitnessPolicy::from_genesis(&common::genesis()).unwrap()
}

/// `GitHubHttp` over `reqwest` (no redirects, no proxy, the cap enforced while reading, the
/// headers returned).
struct Native(reqwest::Client);

impl Native {
    fn new() -> Self {
        Self(
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .unwrap(),
        )
    }
}

impl GitHubHttp for Native {
    async fn send(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        max_len: usize,
    ) -> Result<HttpResponse, HttpError> {
        let m = match method {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
            Method::Patch => reqwest::Method::PATCH,
        };
        let mut req = self.0.request(m, url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if let Some(b) = body {
            req = req.body(b.to_vec());
        }
        let mut resp = req
            .send()
            .await
            .map_err(|e| HttpError::Transport(e.without_url().to_string()))?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_owned(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| HttpError::Transport(e.to_string()))?
        {
            if body.len() + chunk.len() > max_len {
                return Err(HttpError::TooLarge { max: max_len });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// A transport that fails every request with an error quoting the request's headers (a
/// misbehaving runtime): the mirror must redact the token from it.
struct Echo;

impl GitHubHttp for Echo {
    async fn send(
        &self,
        _method: Method,
        url: &str,
        headers: &[(&str, &str)],
        _body: Option<&[u8]>,
        _max_len: usize,
    ) -> Result<HttpResponse, HttpError> {
        Err(HttpError::Transport(format!(
            "failed {url} with {headers:?}"
        )))
    }
}

fn repo(fake: &FakeGitHub) -> Repo {
    Repo {
        api_base: fake.base(),
        owner: fake.owner.clone(),
        repo: fake.name.clone(),
        branch: BRANCH.into(),
    }
}

/// A new mirror (a new run) over the fake, not yet verified.
fn mirror(fake: &FakeGitHub) -> GitHubMirror<Native> {
    GitHubMirror::new(
        Native::new(),
        repo(fake),
        GitHubToken::new(TOKEN.into()).unwrap(),
    )
}

/// A new mirror (a new run), verified from `saved`.
async fn verified(fake: &FakeGitHub, saved: Option<&MirrorTip>) -> GitHubMirror<Native> {
    let m = mirror(fake);
    m.verify_tip(saved, &policy()).await.unwrap();
    m
}

async fn fake() -> FakeGitHub {
    FakeGitHub::start(0, BRANCH, TOKEN, None).await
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

async fn put<T: GitHubHttp>(
    m: &GitHubMirror<T>,
    previous: Option<&Checkpoint>,
    cp: &Checkpoint,
    note: &[u8],
    consistency: &[Hash],
) -> Result<(), GitHubError> {
    m.publish(&HeadUpdate {
        previous,
        checkpoint: cp,
        note,
        consistency,
    })
    .await
}

/// A checkpoint of the world's log and its note, after `n` more entries.
fn next(world: &World, n: usize) -> (Checkpoint, Vec<u8>) {
    world.add_entries(n);
    let cp = world.checkpoint();
    let note = world.sign(&cp);
    (cp, note)
}

fn refusal(e: &GitHubError) -> Option<&MirrorRefusal> {
    <GitHubMirror<Native> as Mirror>::refusal(e)
}

/// A mirror with `a` then `b` published by this mirror: `(world, fake, tip, a, note_a, b,
/// note_b)` with `tip` the verified commit after `b`.
async fn two_published() -> (
    World,
    FakeGitHub,
    MirrorTip,
    Checkpoint,
    Vec<u8>,
    Checkpoint,
    Vec<u8>,
) {
    let fake = fake().await;
    let world = World::new();
    let m = verified(&fake, None).await;
    let (a, note_a) = next(&world, 3);
    put(&m, None, &a, &note_a, &[]).await.unwrap();
    let (b, note_b) = next(&world, 10);
    put(&m, Some(&a), &b, &note_b, &proof(&world, &a, &b))
        .await
        .unwrap();
    let tip = m.verified_tip().unwrap();
    (world, fake, tip, a, note_a, b, note_b)
}

/// `verify_tip` from `saved` fails with a safety error; the branch is untouched.
async fn refused(fake: &FakeGitHub, saved: Option<&MirrorTip>) -> GitHubError {
    let tip = fake.lock().tip(BRANCH);
    let m = mirror(fake);
    let err = m.verify_tip(saved, &policy()).await.unwrap_err();
    assert!(err.is_safety(), "{err}");
    assert_eq!(m.safety_fault(), Some(err.to_string()));
    assert_eq!(m.verified_tip(), None);
    assert!(matches!(m.head().await, Err(GitHubError::NotVerified)));
    assert_eq!(fake.lock().tip(BRANCH), tip, "nothing written");
    err
}

fn history(e: &GitHubError, part: &str) -> bool {
    matches!(e, GitHubError::History { why, .. } if why.contains(part))
}

#[tokio::test]
async fn publishes_one_commit_per_checkpoint_in_the_mirror_format() {
    let fake = fake().await;
    let world = World::new();
    let initial = fake.lock().tip(BRANCH);
    // The first run: an empty mirror, and its commit becomes the verified one.
    let m = mirror(&fake);
    assert_eq!(
        m.verify_tip(None, &policy()).await.unwrap(),
        MirrorTip {
            commit: initial.clone(),
            head_size: None
        }
    );
    assert_eq!(m.head().await.unwrap(), None);
    assert_eq!(m.published_head().await.unwrap(), None);
    assert_eq!(m.history().await.unwrap(), Vec::<Vec<u8>>::new());

    let (a, note_a) = next(&world, 3);
    put(&m, None, &a, &note_a, &[]).await.unwrap();
    let (c1, paths) = {
        let r = fake.lock();
        let tip = r.tip(BRANCH);
        assert_eq!(
            r.commits[&tip].1,
            std::slice::from_ref(&initial),
            "one commit on the one read"
        );
        assert_eq!(r.file_at(&tip, HEAD_FILE).unwrap(), note_a);
        assert_eq!(r.file_at(&tip, &entry_path(a.size)).unwrap(), note_a);
        (tip.clone(), r.paths(&tip))
    };
    assert_eq!(entry_path(a.size), "checkpoints/00000000000000000004");
    assert_eq!(
        paths,
        ["README", "checkpoint", "checkpoints/00000000000000000004"]
    );
    assert_eq!(
        m.verified_tip(),
        Some(MirrorTip {
            commit: c1.clone(),
            head_size: Some(a.size)
        }),
        "verified by construction"
    );

    let (b, note_b) = next(&world, 300);
    put(&m, Some(&a), &b, &note_b, &proof(&world, &a, &b))
        .await
        .unwrap();
    {
        let r = fake.lock();
        let tip = r.tip(BRANCH);
        assert_eq!(r.commits[&tip].1, std::slice::from_ref(&c1));
        assert_eq!(r.log(BRANCH).len(), 3, "initial, a, b");
        assert_eq!(
            r.paths(&tip),
            [
                "README".to_owned(),
                HEAD_FILE.to_owned(),
                entry_path(a.size),
                entry_path(b.size)
            ]
        );
        assert_eq!(r.file_at(&tip, HEAD_FILE).unwrap(), note_b);
    }
    // A new run from the commit verified before both publishes walks them (each adds one entry
    // above the last and moves the copy) and agrees.
    let fresh = verified(
        &fake,
        Some(&MirrorTip {
            commit: initial,
            head_size: None,
        }),
    )
    .await;
    assert_eq!(fresh.head().await.unwrap(), Some(note_b.clone()));
    assert_eq!(fresh.published_head().await.unwrap(), Some(note_b.clone()));
    assert_eq!(fresh.history().await.unwrap(), [note_a, note_b]);
    assert_eq!(fresh.verified_tip(), m.verified_tip());
    // Every request carried the token as a bearer credential.
    assert!(
        fake.lock()
            .seen
            .iter()
            .all(|s| s.authorization.as_deref() == Some(&format!("Bearer {TOKEN}")))
    );
}

/// The point of the verified commit: a run reads a constant number of objects, never listing
/// `checkpoints/`, however many checkpoints the mirror holds.
#[tokio::test]
async fn a_run_at_the_verified_tip_costs_the_same_whatever_the_mirror_size() {
    let fake = fake().await;
    let world = World::new();
    let mut prev: Option<Checkpoint> = None;
    let mut costs = Vec::new();
    let mut tip = None;
    for i in 0..12 {
        let before = fake.lock().seen.len();
        let m = verified(&fake, tip.as_ref()).await;
        let head = m.head().await.unwrap();
        assert_eq!(head.as_deref().and_then(note_checkpoint), prev.clone());
        let (cp, note) = next(&world, 5);
        let pf = prev
            .as_ref()
            .map_or_else(Vec::new, |p| proof(&world, p, &cp));
        put(&m, prev.as_ref(), &cp, &note, &pf).await.unwrap();
        let r = fake.lock();
        costs.push(r.seen.len() - before);
        assert!(
            r.seen[before..]
                .iter()
                .all(|s| !s.path.contains(&format!("/git/trees/{ENTRIES_DIR}"))),
            "no listing of checkpoints/ (run {i})"
        );
        // Only the root tree is listed (one listing per run), never a second one.
        assert!(
            r.seen[before..]
                .iter()
                .filter(|s| s.path.contains("/git/trees/"))
                .count()
                <= 1,
            "run {i}"
        );
        drop(r);
        tip = m.verified_tip();
        prev = Some(cp);
    }
    assert!(costs[1..].iter().all(|c| *c == costs[1]), "{costs:?}");
    assert!(costs[1] <= 14, "{costs:?}");
}

/// A mirror with `a` published by this mirror: `(world, fake, tip, a)`.
async fn one_published() -> (World, FakeGitHub, MirrorTip, Checkpoint) {
    let fake = fake().await;
    let world = World::new();
    let m = verified(&fake, None).await;
    let (a, note_a) = next(&world, 3);
    put(&m, None, &a, &note_a, &[]).await.unwrap();
    let tip = m.verified_tip().unwrap();
    (world, fake, tip, a)
}

#[tokio::test]
async fn a_lost_compare_and_swap_is_head_moved_and_writes_nothing() {
    for status in [None, Some(409)] {
        let (world, fake, tip, a) = one_published().await;
        let (b, note_b) = next(&world, 10);
        // Another run publishes `r` (an entry above the head, and the copy) between this run's
        // read and its ref update, and GitHub answers 422 (or 409).
        let r_size = a.size + 1;
        let note_r = world.note_at(r_size);
        let m = verified(&fake, Some(&tip)).await;
        {
            let mut r = fake.lock();
            r.race_next_patch = Some(Race::Files(vec![
                (entry_path(r_size), note_r.clone()),
                (HEAD_FILE.into(), note_r.clone()),
            ]));
            r.not_fast_forward_status = status;
        }
        let err = put(&m, Some(&a), &b, &note_b, &proof(&world, &a, &b))
            .await
            .unwrap_err();
        assert_eq!(
            refusal(&err),
            Some(&MirrorRefusal::HeadMoved {
                expected: Some(a.size),
                found: Some(r_size)
            }),
            "{status:?}: {err}"
        );
        let r = fake.lock();
        let t = r.tip(BRANCH);
        assert_eq!(
            r.commits[&t].2, "a foreign commit",
            "the race's commit stands"
        );
        assert_eq!(
            r.file_at(&t, &entry_path(b.size)),
            None,
            "ours never landed"
        );
    }

    // A stale `previous` is refused before anything is written.
    let (world, fake, tip, a) = one_published().await;
    let m = verified(&fake, Some(&tip)).await;
    let commits = fake.lock().commits.len();
    let (c, note_c) = next(&world, 1);
    let err = put(&m, None, &c, &note_c, &[]).await.unwrap_err();
    assert!(
        matches!(refusal(&err), Some(MirrorRefusal::HeadMoved { .. })),
        "{err}"
    );
    assert_eq!(fake.lock().commits.len(), commits);

    // The branch moving after the run verified it (another run's publish): the next read
    // refuses (the next run verifies the new tip).
    let (r, note_r) = next(&world, 1);
    fake.lock().foreign_commit(
        BRANCH,
        &[
            (&entry_path(r.size), Some(&note_r)),
            (HEAD_FILE, Some(&note_r)),
        ],
    );
    assert!(matches!(
        m.head().await.unwrap_err(),
        GitHubError::TipMoved { .. }
    ));

    // The next run walks the other run's commit and publishes over it.
    let m = verified(&fake, Some(&tip)).await;
    let (d, note_d) = next(&world, 1);
    assert!(d.size > a.size);
    put(&m, Some(&r), &d, &note_d, &proof(&world, &r, &d))
        .await
        .unwrap();
    let rp = fake.lock();
    assert_eq!(rp.file_at(&rp.tip(BRANCH), HEAD_FILE).unwrap(), note_d);
}

/// m4 (7): the mirror re-checks the update itself.
#[tokio::test]
async fn an_update_that_isnt_an_extension_or_whose_note_differs_is_refused() {
    let (world, fake, tip, a, _, b, note_b) = two_published().await;
    let m = verified(&fake, Some(&tip)).await;
    let (c, note_c) = next(&world, 4);
    let commits = fake.lock().commits.len();
    // A proof from `a`, not from the head `b`... with `b` as previous: not an extension.
    let err = put(&m, Some(&b), &c, &note_c, &proof(&world, &a, &c))
        .await
        .unwrap_err();
    assert_eq!(refusal(&err), Some(&MirrorRefusal::NotAnExtension), "{err}");
    // The note of another checkpoint.
    let err = put(&m, Some(&b), &c, &note_b, &proof(&world, &b, &c))
        .await
        .unwrap_err();
    assert_eq!(refusal(&err), Some(&MirrorRefusal::NoteMismatch), "{err}");
    assert_eq!(fake.lock().commits.len(), commits, "nothing written");
    assert_eq!(m.safety_fault(), None, "refusals, not evidence");
}

/// B2: a GitHub-only writer can't delete, modify or roll back the mirror unnoticed.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one case per forbidden change
async fn a_history_the_publisher_couldnt_have_written_is_a_safety_stop() {
    // Each case: a foreign commit (or several) on top of a mirror with `a` and `b`.
    type Case = fn(&mut fake_github::Repo, &Checkpoint, &[u8], &Checkpoint, &[u8]);
    let cases: &[(&str, Case, &str)] = &[
        (
            "a deleted entry",
            |r, a, _, _, _| {
                r.foreign_commit(BRANCH, &[(&entry_path(a.size), None)]);
            },
            "is removed",
        ),
        (
            "a rolled-back head (the newest entry deleted, the copy an older one)",
            |r, a, note_a, b, _| {
                r.foreign_commit(
                    BRANCH,
                    &[(&entry_path(b.size), None), (HEAD_FILE, Some(note_a))],
                );
                let _ = a;
            },
            "is removed",
        ),
        (
            "a modified entry",
            |r, a, _, _, note_b| {
                r.foreign_commit(BRANCH, &[(&entry_path(a.size), Some(note_b))]);
            },
            "is modified",
        ),
        (
            "the copy deleted",
            |r, _, _, _, _| {
                r.foreign_commit(BRANCH, &[(HEAD_FILE, None)]);
            },
            "checkpoint is removed",
        ),
        (
            "another path",
            |r, _, _, _, _| {
                r.foreign_commit(BRANCH, &[("README", Some(b"edited\n"))]);
            },
            "is not a mirror path",
        ),
        (
            "a file in checkpoints/",
            |r, _, _, _, _| {
                r.foreign_commit(BRANCH, &[(&format!("{ENTRIES_DIR}/notes.txt"), Some(b"x"))]);
            },
            "is not a mirror path",
        ),
        (
            "an entry below the head",
            |r, a, note_a, _, _| {
                r.foreign_commit(BRANCH, &[(&entry_path(a.size - 1), Some(note_a))]);
            },
            "isn't above the largest one",
        ),
        (
            "two entries in one commit",
            |r, _, note_a, b, _| {
                r.foreign_commit(
                    BRANCH,
                    &[
                        (&entry_path(b.size + 1), Some(note_a)),
                        (&entry_path(b.size + 2), Some(note_a)),
                    ],
                );
            },
            "more than one entry added",
        ),
        (
            "a merge",
            |r, _, _, _, note_b| {
                r.foreign_merge(BRANCH, &[(HEAD_FILE, Some(note_b))]);
            },
            "is a merge",
        ),
        (
            "too long a chain",
            |r, _, _, _, _| r.empty_commits(BRANCH, MAX_CATCHUP_COMMITS + 1),
            "more than 32 commits",
        ),
        (
            "a paginated file list",
            |r, _, _, _, note_b| {
                r.foreign_commit(BRANCH, &[(HEAD_FILE, Some(note_b))]);
                r.paginate_commits = true;
            },
            "paginated",
        ),
    ];
    for (name, case, part) in cases {
        let (_, fake, tip, a, note_a, b, note_b) = two_published().await;
        case(&mut fake.lock(), &a, &note_a, &b, &note_b);
        let err = refused(&fake, Some(&tip)).await;
        assert!(history(&err, part), "{name}: {err}");
    }

    // A commit list over 300 files (GitHub paginates it).
    let (_, fake, tip, ..) = two_published().await;
    let files: Vec<(String, Vec<u8>)> = (0..301)
        .map(|i| (format!("junk/{i}"), vec![b'x']))
        .collect();
    let refs: Vec<(&str, Option<&[u8]>)> = files
        .iter()
        .map(|(p, b)| (p.as_str(), Some(b.as_slice())))
        .collect();
    fake.lock().foreign_commit(BRANCH, &refs);
    let err = refused(&fake, Some(&tip)).await;
    assert!(
        history(&err, "paginated") || history(&err, "300 files"),
        "{err}"
    );

    // A verified commit that isn't an ancestor of the tip (a history rewritten under it): the
    // walk reaches the root.
    let (_, fake, ..) = two_published().await;
    let other = MirrorTip {
        commit: "ab".repeat(20),
        head_size: None,
    };
    let err = refused(&fake, Some(&other)).await;
    assert!(history(&err, "root commit"), "{err}");
}

#[tokio::test]
async fn the_copy_at_the_tip_must_be_the_largest_entry() {
    // A copy pointing back at an older entry (a rollback of the copy alone): refused, kept.
    let (_, fake, tip, _, note_a, _, _) = two_published().await;
    let stale = fake
        .lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&note_a))]);
    let err = refused(&fake, Some(&tip)).await;
    assert!(
        matches!(refusal(&err), Some(MirrorRefusal::ForeignHeadCopy { .. })),
        "{err}"
    );
    assert_eq!(fake.lock().file_at(&stale, HEAD_FILE).unwrap(), note_a);

    // A changed note.
    let (_, fake, tip, _, _, _, note_b) = two_published().await;
    let mut forged = note_b.clone();
    let n = forged.len();
    forged[n - 10] ^= 1;
    fake.lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&forged))]);
    let err = refused(&fake, Some(&tip)).await;
    assert!(
        matches!(refusal(&err), Some(MirrorRefusal::ForeignHeadCopy { len }) if *len == n),
        "{err}"
    );

    // A larger entry hidden with no copy (the copy left at the old head).
    let (world, fake, tip, _, _, b, _) = two_published().await;
    let (c, note_c) = next(&world, 5);
    assert!(c.size > b.size);
    fake.lock()
        .foreign_commit(BRANCH, &[(&entry_path(c.size), Some(&note_c))]);
    let err = refused(&fake, Some(&tip)).await;
    assert!(
        matches!(refusal(&err), Some(MirrorRefusal::ForeignHeadCopy { .. })),
        "{err}"
    );

    // A copy with no entries: with no verified commit, the mirror isn't empty (bootstrap); from
    // a verified empty commit, a foreign copy.
    let fake = self::fake().await;
    let empty = verified(&fake, None).await.verified_tip().unwrap();
    fake.lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(b"not a checkpoint"))]);
    let err = refused(&fake, None).await;
    assert!(matches!(err, GitHubError::NotBootstrapped), "{err}");
    let err = refused(&fake, Some(&empty)).await;
    assert_eq!(
        refusal(&err),
        Some(&MirrorRefusal::ForeignHeadCopy { len: 16 }),
        "{err}"
    );
}

/// B1: a copy over a note's length (GitHub's contents API refuses past 1 MB) is a foreign
/// copy, judged from its size without reading it; an oversize largest entry is corruption.
#[tokio::test]
async fn an_oversize_copy_or_entry_is_a_safety_stop() {
    let big = vec![b'x'; 1_200_000];
    // On a non-empty mirror.
    let (_, fake, tip, ..) = two_published().await;
    fake.lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&big))]);
    let blobs = fake.lock().count("GET", "/git/blobs/");
    let err = refused(&fake, Some(&tip)).await;
    assert_eq!(
        refusal(&err),
        Some(&MirrorRefusal::ForeignHeadCopy { len: big.len() }),
        "{err}"
    );
    assert_eq!(
        fake.lock().count("GET", "/git/blobs/"),
        blobs,
        "never fetched"
    );
    // On an empty mirror.
    let fake = self::fake().await;
    let empty = verified(&fake, None).await.verified_tip().unwrap();
    fake.lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&big))]);
    let err = refused(&fake, Some(&empty)).await;
    assert_eq!(
        refusal(&err),
        Some(&MirrorRefusal::ForeignHeadCopy { len: big.len() }),
        "{err}"
    );
    // An oversize entry above the head, with the copy pointing at it: the contents API's 403.
    let (_, fake, tip, _, _, b, _) = two_published().await;
    fake.lock().foreign_commit(
        BRANCH,
        &[
            (&entry_path(b.size + 1), Some(&big)),
            (HEAD_FILE, Some(&big)),
        ],
    );
    let err = refused(&fake, Some(&tip)).await;
    assert!(
        matches!(&err, GitHubError::Corrupt(m) if m.contains("doesn't hold a checkpoint")),
        "{err}"
    );
}

#[tokio::test]
async fn a_truncated_listing_fails_closed_and_a_run_never_lists_checkpoints() {
    let (_, fake, tip, ..) = two_published().await;
    // Listings of more than 3 items are truncated: checkpoints/ with its entries would be, the
    // root (README, checkpoint, checkpoints) isn't.
    let m = verified(&fake, Some(&tip)).await;
    fake.lock().truncate_trees_over = Some(1);
    assert!(matches!(
        m.history().await.unwrap_err(),
        GitHubError::Truncated { .. }
    ));
    fake.lock().truncate_trees_over = Some(3);
    let m = verified(&fake, Some(&tip)).await;
    assert!(m.head().await.unwrap().is_some());
    // With no verified commit, emptiness is judged from the root alone (truncated: an error to
    // retry, never "empty").
    fake.lock().truncate_trees = true;
    let err = mirror(&fake).verify_tip(None, &policy()).await.unwrap_err();
    assert!(matches!(err, GitHubError::Truncated { .. }), "{err}");
    assert!(!err.is_safety());
}

/// n5, m3: `history` (audits) accepts only regular files named by size in `checkpoints/`.
#[tokio::test]
async fn anything_else_in_checkpoints_is_corruption() {
    let fake = fake().await;
    let world = World::new();
    let (a, note_a) = next(&world, 3);
    // A mirror someone else wrote, with a stray file, bootstrapped at its tip (as an operator's
    // `bootstrap-worker-state` would refuse to, after `check-mirror`).
    let t = fake.lock().foreign_commit(
        BRANCH,
        &[
            (&entry_path(a.size), Some(&note_a)),
            (HEAD_FILE, Some(&note_a)),
            (&format!("{ENTRIES_DIR}/notes.txt"), Some(b"x")),
        ],
    );
    let m = verified(
        &fake,
        Some(&MirrorTip {
            commit: t,
            head_size: Some(a.size),
        }),
    )
    .await;
    let err = m.history().await.unwrap_err();
    assert!(
        matches!(&err, GitHubError::Corrupt(e) if e.contains("notes.txt")),
        "{err}"
    );
    assert!(err.is_safety());
    assert!(m.safety_fault().is_some());
}

/// `note` with its signature lines removed (the text and the blank line only).
fn unsigned(note: &[u8]) -> Vec<u8> {
    let end = note.windows(2).position(|w| w == b"\n\n").unwrap() + 2;
    note[..end].to_vec()
}

/// F4 (open question 2): every entry a walked commit adds, not only the largest, must be a
/// regular file whose note opens under the genesis policy as a checkpoint of its path's size. A
/// GitHub-only writer can't plant junk, an unsigned or foreign-signed note, a note of another
/// size, or a symlink at an intermediate size and then cover it with a real larger entry.
#[tokio::test]
async fn every_entry_the_walk_meets_must_open_under_the_genesis_policy() {
    // Each case: the intermediate entry's commit, given `(repo, world, path, size)`, before a
    // real larger entry with its copy.
    type Plant = fn(&mut fake_github::Repo, &World, &str, u64);
    let cases: &[(&str, Plant, &str)] = &[
        (
            "junk",
            |r, _, path, _| {
                r.foreign_commit(BRANCH, &[(path, Some(b"junk"))]);
            },
            "doesn't open under the genesis policy",
        ),
        (
            "an unsigned note",
            |r, w, path, size| {
                let note = unsigned(&w.note_at(size));
                r.foreign_commit(BRANCH, &[(path, Some(&note))]);
            },
            "doesn't open under the genesis policy",
        ),
        (
            "a note signed by another key",
            |r, w, path, size| {
                let cp = w.state.borrow().log.checkpoint_at(size);
                let note = w.foreign.sign_checkpoint(&cp).unwrap();
                r.foreign_commit(BRANCH, &[(path, Some(&note))]);
            },
            "doesn't open under the genesis policy",
        ),
        (
            "a log-signed note of another size",
            |r, w, path, size| {
                let note = w.note_at(size - 1);
                r.foreign_commit(BRANCH, &[(path, Some(&note))]);
            },
            "its size is",
        ),
        (
            "an oversize file",
            |r, _, path, _| {
                r.foreign_commit(BRANCH, &[(path, Some(&vec![b'x'; 1_200_000]))]);
            },
            "longer than any note",
        ),
        (
            "a symlink to a real entry",
            |r, w, path, size| {
                // The real note of a smaller size, at its own path, then a link to it.
                let real = entry_path(size - 1);
                r.foreign_commit(BRANCH, &[(&real, Some(&w.note_at(size - 1)))]);
                let name = real.rsplit_once('/').unwrap().1;
                r.foreign_symlink(BRANCH, path, name);
            },
            "not a regular file",
        ),
    ];
    for (name, plant, part) in cases {
        let (world, fake, tip, _, _, b, _) = two_published().await;
        world.add_entries(4);
        world.publish();
        let size = world.checkpoint().size;
        assert!(size - 1 > b.size);
        let path = entry_path(size);
        plant(&mut fake.lock(), &world, &path, size);
        // A real, larger entry and the copy on top.
        let (c, note_c) = next(&world, 5);
        fake.lock().foreign_commit(
            BRANCH,
            &[
                (&entry_path(c.size), Some(&note_c)),
                (HEAD_FILE, Some(&note_c)),
            ],
        );
        let err = refused(&fake, Some(&tip)).await;
        assert!(
            matches!(&err, GitHubError::Corrupt(m) if m.contains(&path) && m.contains(part)),
            "{name}: {err}"
        );
    }
}

/// F4: the largest entry opens under the genesis policy too, walked or at the verified commit;
/// an empty commit is refused; each added entry is read once.
#[tokio::test]
async fn the_largest_entry_opens_too_and_each_entry_is_read_once() {
    // The largest entry itself, with the copy byte-identical to it: unsigned, or signed by
    // another key. Walked, or at the verified commit (read at the tip, no walk).
    for forge in [
        (|w: &World, cp: &Checkpoint| unsigned(&w.sign(cp))) as fn(&World, &Checkpoint) -> Vec<u8>,
        |w: &World, cp: &Checkpoint| w.foreign.sign_checkpoint(cp).unwrap(),
    ] {
        let (world, fake, tip, _, _, _, _) = two_published().await;
        world.add_entries(5);
        let c = world.checkpoint();
        let note = forge(&world, &c);
        let t = fake.lock().foreign_commit(
            BRANCH,
            &[(&entry_path(c.size), Some(&note)), (HEAD_FILE, Some(&note))],
        );
        let err = refused(&fake, Some(&tip)).await;
        assert!(
            matches!(&err, GitHubError::Corrupt(m) if m.contains("genesis policy")),
            "{err}"
        );
        let at_tip = MirrorTip {
            commit: t,
            head_size: Some(c.size),
        };
        let err = refused(&fake, Some(&at_tip)).await;
        assert!(
            matches!(&err, GitHubError::Corrupt(m) if m.contains("doesn't hold a checkpoint")),
            "{err}"
        );
    }

    // An empty commit (the publisher never writes one).
    let (_, fake, tip, ..) = two_published().await;
    fake.lock().empty_commits(BRANCH, 1);
    let err = refused(&fake, Some(&tip)).await;
    assert!(history(&err, "changes nothing"), "{err}");

    // The cost: each added entry is read once, where it was added; a one-commit catch-up reads
    // the new entry once and never again at the tip.
    let (world, fake, tip, _, _, b, _) = two_published().await;
    let m = verified(&fake, Some(&tip)).await;
    let (c, note_c) = next(&world, 5);
    put(&m, Some(&b), &c, &note_c, &proof(&world, &b, &c))
        .await
        .unwrap();
    let before = fake.lock().count("GET", "/contents/");
    let fresh = verified(&fake, Some(&tip)).await;
    assert_eq!(fresh.verified_tip(), m.verified_tip());
    assert_eq!(
        fake.lock().count("GET", "/contents/") - before,
        1,
        "the new entry, read once"
    );
}

#[tokio::test]
async fn the_token_never_appears_in_errors_or_debug_output() {
    // A runtime whose errors quote the request's headers.
    let m = GitHubMirror::new(
        Echo,
        Repo {
            api_base: "http://127.0.0.1:9".into(),
            owner: "o".into(),
            repo: "r".into(),
            branch: BRANCH.into(),
        },
        GitHubToken::new(TOKEN.into()).unwrap(),
    );
    let err = m.verify_tip(None, &policy()).await.unwrap_err();
    for text in [err.to_string(), format!("{err:?}"), format!("{m:?}")] {
        assert!(!text.contains(TOKEN), "{text}");
    }
    assert!(err.to_string().contains("<redacted>"), "{err}");
    assert_eq!(
        format!("{:?}", GitHubToken::new(TOKEN.into()).unwrap()),
        "GitHubToken(<redacted>)"
    );
    assert!(GitHubToken::new(String::new()).is_err());
    assert!(GitHubToken::new("a b".into()).is_err());

    // GitHub echoing it in a message.
    let fake = fake().await;
    let world = World::new();
    let m = verified(&fake, None).await;
    let (a, note_a) = next(&world, 3);
    fake.lock().fail_next_patch = Some((500, format!("internal error near {TOKEN}")));
    let err = put(&m, None, &a, &note_a, &[]).await.unwrap_err();
    assert!(
        matches!(err, GitHubError::Status { status: 500, .. }),
        "{err}"
    );
    for text in [err.to_string(), format!("{err:?}")] {
        assert!(!text.contains(TOKEN), "{text}");
    }

    // A wrong token: 401, nothing written, and the wrong token isn't echoed either.
    let wrong = GitHubMirror::new(
        Native::new(),
        repo(&fake),
        GitHubToken::new("ghp_wrong".into()).unwrap(),
    );
    let err = wrong.verify_tip(None, &policy()).await.unwrap_err();
    assert!(
        matches!(err, GitHubError::Status { status: 401, .. }),
        "{err}"
    );
    assert!(!format!("{err:?}").contains("ghp_wrong"));

    // m4 (3): a redirect is an error, and the credential never follows it.
    fake.lock().redirect_next = Some(format!("{}/elsewhere", fake.base()));
    let err = mirror(&fake).verify_tip(None, &policy()).await.unwrap_err();
    assert!(
        matches!(err, GitHubError::Status { status: 302, .. }),
        "{err}"
    );
    assert!(
        fake.lock()
            .seen
            .iter()
            .all(|s| !s.path.contains("elsewhere")),
        "not followed"
    );
}

/// m1: `FetchHttp`'s redaction of every `Authorization` value (the whole value and the token).
#[test]
fn authorization_values_are_redacted_from_transport_errors() {
    let headers = [
        ("content-type", "application/octet-stream"),
        ("Authorization", "Bearer seal-TEST-ONLY-secret"),
    ];
    let secrets = crate::host::authorization_values(&headers);
    assert_eq!(
        secrets,
        ["Bearer seal-TEST-ONLY-secret", "seal-TEST-ONLY-secret"]
    );
    let e = crate::host::redact(
        HttpError::Transport(
            "fetch failed: header authorization: Bearer seal-TEST-ONLY-secret; token \
             seal-TEST-ONLY-secret"
                .into(),
        ),
        &secrets,
    );
    assert!(!e.to_string().contains("seal-TEST-ONLY-secret"), "{e}");
    assert!(e.to_string().contains("<redacted>"), "{e}");
    assert_eq!(
        crate::host::redact(HttpError::Timeout, &secrets),
        HttpError::Timeout
    );
}

#[tokio::test]
async fn a_ref_update_without_an_answer_is_unknown_and_the_next_run_resolves_it() {
    let fake = fake().await;
    let world = World::new();
    let m = verified(&fake, None).await;
    let tip = m.verified_tip().unwrap();
    let (a, note_a) = next(&world, 3);
    // A validation failure that leaves the branch where it was: a status error, not HeadMoved.
    fake.lock().fail_next_patch = Some((422, "Protected branch update failed".into()));
    let err = put(&m, None, &a, &note_a, &[]).await.unwrap_err();
    assert!(
        matches!(&err, GitHubError::Status { status: 422, message, .. } if message.contains("Protected branch")),
        "{err}"
    );
    // The connection drops on the ref update.
    fake.lock().drop_next_patch = true;
    let err = put(&m, None, &a, &note_a, &[]).await.unwrap_err();
    assert!(matches!(err, GitHubError::RefUpdateUnknown(_)), "{err}");
    assert_eq!(m.verified_tip(), Some(tip.clone()), "unchanged");
    // It had landed: the next run walks it from the verified commit.
    let m = verified(&fake, Some(&tip)).await;
    assert_eq!(m.head().await.unwrap(), Some(note_a.clone()));
    assert_eq!(m.published_head().await.unwrap(), Some(note_a));
}

// ---- Whole triggers -------------------------------------------------------------------------

/// An in-memory state bucket with failure knobs.
#[derive(Default)]
struct MemBucket {
    objects: RefCell<BTreeMap<String, Vec<u8>>>,
    fail_get: Cell<bool>,
    /// Fail reads of keys ending with this.
    fail_key: RefCell<Option<&'static str>>,
    /// Fail writes of keys ending with this.
    fail_put_key: RefCell<Option<&'static str>>,
}

impl Bucket for MemBucket {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        if self.fail_get.get() || self.fail_key.borrow().is_some_and(|k| key.ends_with(k)) {
            return Err("injected R2 failure".into());
        }
        Ok(self.objects.borrow().get(key).cloned())
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<(), String> {
        if self.fail_put_key.borrow().is_some_and(|k| key.ends_with(k)) {
            return Err("injected R2 write failure".into());
        }
        self.objects.borrow_mut().insert(key.into(), value.to_vec());
        Ok(())
    }
}

impl MemBucket {
    fn get_now(&self, cfg: &Config, name: &str) -> Option<Vec<u8>> {
        self.objects.borrow().get(&cfg.state_key(name)).cloned()
    }

    fn text(&self, cfg: &Config, name: &str) -> Option<String> {
        self.get_now(cfg, name)
            .map(|b| String::from_utf8(b).unwrap())
    }

    /// The authenticated payload of `name`.
    fn payload(&self, cfg: &Config, name: &str) -> Option<Vec<u8>> {
        let key = cfg.state_key(name);
        self.get_now(cfg, name)
            .map(|b| open_object(&state_key(), &key, &b).unwrap().to_vec())
    }

    /// Writes `payload` at `name` with a valid tag (what the Worker, or the operator's
    /// bootstrap, writes).
    fn put_auth(&self, cfg: &Config, name: &str, payload: &[u8]) {
        let key = cfg.state_key(name);
        self.objects
            .borrow_mut()
            .insert(key.clone(), seal_object(&state_key(), &key, payload));
    }

    fn remove(&self, cfg: &Config, name: &str) {
        self.objects.borrow_mut().remove(&cfg.state_key(name));
    }
}

#[derive(Default)]
struct Lines(RefCell<Vec<(Level, String)>>);

impl Logger for Lines {
    fn log(&self, level: Level, message: &str) {
        self.0.borrow_mut().push((level, message.to_owned()));
    }
}

impl Lines {
    fn take(&self) -> Vec<(Level, String)> {
        std::mem::take(&mut self.0.borrow_mut())
    }
}

/// The log's HTTP, failing every request while `down` is set.
struct Flaky<'w> {
    inner: MockHttp<'w>,
    down: Cell<bool>,
}

impl Http for Flaky<'_> {
    async fn get(&self, url: &str, max_len: usize) -> Result<HttpResponse, HttpError> {
        if self.down.get() {
            return Err(HttpError::Transport("connection refused".into()));
        }
        self.inner.get(url, max_len).await
    }

    async fn post(
        &self,
        url: &str,
        content_type: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        max_len: usize,
    ) -> Result<HttpResponse, HttpError> {
        if self.down.get() {
            return Err(HttpError::Transport("connection refused".into()));
        }
        self.inner
            .post(url, content_type, headers, body, max_len)
            .await
    }
}

fn worker_config() -> Config {
    serde_json::from_str(include_str!("../config.dev.json")).unwrap()
}

const MIN: u64 = 60_000;

struct Rig<'w> {
    world: &'w World,
    fake: FakeGitHub,
    cfg: Config,
    bucket: MemBucket,
    http: Flaky<'w>,
    lines: Lines,
    /// Triggers so far (each is scheduled 10 minutes after the last).
    triggers: Cell<u64>,
}

impl<'w> Rig<'w> {
    async fn new(world: &'w World) -> Self {
        Self::with_config(world, worker_config()).await
    }

    async fn with_config(world: &'w World, cfg: Config) -> Self {
        Self {
            world,
            fake: fake().await,
            cfg,
            bucket: MemBucket::default(),
            http: Flaky {
                inner: MockHttp(world),
                down: Cell::new(false),
            },
            lines: Lines::default(),
            triggers: Cell::new(0),
        }
    }

    fn setup(&self) -> Setup<Native> {
        Setup {
            publisher: common::config(self.world),
            mirror: mirror(&self.fake),
            state_key: state_key(),
        }
    }

    async fn trigger_with(&self, setup: Result<Setup<Native>, String>) -> Verdict {
        let n = self.triggers.get() + 1;
        self.triggers.set(n);
        let trigger = Trigger {
            config: &self.cfg,
            bucket: &self.bucket,
            http: &self.http,
            clock: &MockClock(self.world),
            entropy: &CountingEntropy(self.world),
            log: &self.lines,
            scheduled_ms: START_MS + n * 10 * MIN,
        };
        trigger.run(setup).await
    }

    async fn trigger(&self) -> Verdict {
        self.trigger_with(Ok(self.setup())).await
    }

    fn requests(&self) -> usize {
        self.fake.lock().seen.len()
    }
}

fn has(lines: &[(Level, String)], level: Level, part: &str) -> bool {
    lines.iter().any(|(l, m)| *l == level && m.contains(part))
}

#[tokio::test]
async fn a_trigger_seals_and_the_next_resumes_from_the_bucket_without_listing() {
    let world = World::new();
    let rig = Rig::new(&world).await;
    let initial = rig.fake.lock().tip(BRANCH);
    world.add_entries(5);
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Info, "sealed: "), "{lines:?}");
    // The audit's first cycle completes at once on a small log.
    assert!(
        has(&lines, Level::Info, "audit: cycle complete"),
        "{lines:?}"
    );
    assert!(lines.iter().all(|(l, _)| *l == Level::Info), "{lines:?}");
    let first_tip = rig.fake.lock().tip(BRANCH);
    assert_ne!(first_tip, initial);
    let tip = MirrorTip::from_bytes(&rig.bucket.payload(&rig.cfg, MIRROR_TIP).unwrap()).unwrap();
    assert_eq!(tip.commit, first_tip);
    assert!(rig.bucket.payload(&rig.cfg, SCAN_STATE).is_some());
    assert!(rig.bucket.payload(&rig.cfg, AUDIT_STATE).is_some());

    // After new entries: resumed from the bucket's state, from the verified commit.
    world.add_entries(7);
    let before = rig.requests();
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(
        has(&lines, Level::Info, "scan state: resumed at size"),
        "{lines:?}"
    );
    assert!(has(&lines, Level::Info, "sealed: "), "{lines:?}");
    assert!(
        rig.fake.lock().seen[before..]
            .iter()
            .filter(|s| s.path.contains("/git/trees/"))
            .count()
            == 1,
        "only the root tree"
    );
    {
        let r = rig.fake.lock();
        assert_eq!(r.log(BRANCH).len(), 3, "initial and one commit per seal");
        assert_eq!(r.commits[&r.tip(BRANCH)].1, [first_tip]);
    }

    // Nothing new: idle, nothing written.
    let commits = rig.fake.lock().commits.len();
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Info, "idle: "), "{lines:?}");
    assert_eq!(rig.fake.lock().commits.len(), commits);
}

#[tokio::test]
async fn a_safety_stop_sets_the_latch_and_the_latch_blocks_every_later_run() {
    let world = World::new();
    let rig = Rig::new(&world).await;
    world.add_entries(5);
    assert_eq!(rig.trigger().await, Verdict::Done);
    rig.lines.take();

    // The mirror's head copy is tampered with.
    let tip = rig.fake.lock().tip(BRANCH);
    let good = rig.fake.lock().file_at(&tip, HEAD_FILE).unwrap();
    let mut forged = good.clone();
    let n = forged.len();
    forged[n - 10] ^= 1;
    let tampered = rig
        .fake
        .lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&forged))]);
    world.add_entries(3);
    let tsa = world.tsa_posts.get();
    assert_eq!(rig.trigger().await, Verdict::Latched { written: true });
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Error, "SAFETY STOP"), "{lines:?}");
    let latch = rig.bucket.text(&rig.cfg, STOPPED).unwrap();
    assert!(
        latch.contains("Safety") && latch.contains("readers' copy"),
        "{latch}"
    );
    assert_eq!(rig.fake.lock().tip(BRANCH), tampered, "never overwritten");
    assert_eq!(world.tsa_posts.get(), tsa, "no authority asked");

    // Every later trigger does nothing but log.
    for _ in 0..3 {
        let requests = rig.requests();
        assert_eq!(rig.trigger().await, Verdict::Stopped);
        let lines = rig.lines.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            has(&lines, Level::Error, "STOPPED: the safety latch"),
            "{lines:?}"
        );
        assert_eq!(rig.requests(), requests, "no request to GitHub");
    }
    assert_eq!(world.tsa_posts.get(), tsa);

    // The operator puts the copy back (the copy may be rewritten; only entries are immutable)
    // and deletes the latch: runs resume.
    rig.fake
        .lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&good))]);
    rig.bucket.remove(&rig.cfg, STOPPED);
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Info, "sealed: "), "{lines:?}");
}

#[tokio::test]
async fn a_deleted_entry_latches_and_clearing_it_takes_a_bootstrap() {
    let world = World::new();
    let rig = Rig::new(&world).await;
    world.add_entries(5);
    assert_eq!(rig.trigger().await, Verdict::Done);
    world.add_entries(5);
    assert_eq!(rig.trigger().await, Verdict::Done);
    rig.lines.take();
    // A GitHub-only writer deletes the first entry.
    let tip = rig.fake.lock().tip(BRANCH);
    let first = rig
        .fake
        .lock()
        .paths(&tip)
        .into_iter()
        .find(|p| p.starts_with("checkpoints/"))
        .unwrap();
    let note = rig.fake.lock().file_at(&tip, &first).unwrap();
    rig.fake.lock().foreign_commit(BRANCH, &[(&first, None)]);
    assert_eq!(rig.trigger().await, Verdict::Latched { written: true });
    let latch = rig.bucket.text(&rig.cfg, STOPPED).unwrap();
    assert!(latch.contains("is removed"), "{latch}");

    // The runbook: the deletion reverted and the latch deleted, the forbidden commit is still
    // in the history since the verified commit, so the next run latches again.
    let reverted = rig
        .fake
        .lock()
        .foreign_commit(BRANCH, &[(&first, Some(&note))]);
    rig.bucket.remove(&rig.cfg, STOPPED);
    assert_eq!(rig.trigger().await, Verdict::Latched { written: true });
    // After checking the mirror on a clone, the operator's bootstrap moves the verified commit
    // past it (written here as `bootstrap-worker-state` writes it): runs resume.
    let head = rig.fake.lock().file_at(&reverted, HEAD_FILE).unwrap();
    rig.bucket.put_auth(
        &rig.cfg,
        MIRROR_TIP,
        &MirrorTip {
            commit: reverted,
            head_size: Some(note_checkpoint(&head).unwrap().size),
        }
        .to_bytes(),
    );
    rig.bucket.remove(&rig.cfg, STOPPED);
    world.add_entries(2);
    rig.lines.take();
    assert_eq!(rig.trigger().await, Verdict::Done);
    assert!(has(&rig.lines.take(), Level::Info, "sealed: "));

    // No verified commit and a mirror that isn't empty: never trusted, a bootstrap.
    let world = World::new();
    let rig = Rig::new(&world).await;
    world.add_entries(5);
    assert_eq!(rig.trigger().await, Verdict::Done);
    rig.bucket.remove(&rig.cfg, MIRROR_TIP);
    assert_eq!(rig.trigger().await, Verdict::Latched { written: true });
    let latch = rig.bucket.text(&rig.cfg, STOPPED).unwrap();
    assert!(latch.contains("bootstrap-worker-state"), "{latch}");

    // m4 (6): a foreign copy on an empty mirror, through a whole trigger.
    let world = World::new();
    let rig = Rig::new(&world).await;
    world.add_entries(5);
    rig.fake
        .lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(b"junk"))]);
    assert_eq!(rig.trigger().await, Verdict::Latched { written: true });
}

/// Decision 4: every state object the Worker trusts is authenticated; a bad tag is evidence.
#[tokio::test]
async fn a_tampered_state_object_latches_and_an_unreadable_one_is_retried() {
    for name in [SCAN_STATE, MIRROR_TIP, AUDIT_STATE] {
        let world = World::new();
        let rig = Rig::new(&world).await;
        world.add_entries(5);
        assert_eq!(rig.trigger().await, Verdict::Done);
        world.add_entries(3);
        rig.lines.take();
        // Rewritten by someone without the key (the payload kept, the tag wrong), or written
        // unauthenticated.
        let key = rig.cfg.state_key(name);
        let payload = rig.bucket.payload(&rig.cfg, name).unwrap();
        let other = StateKey::new(b"TEST-ONLY-another-key-0123456789abcdef").unwrap();
        for bytes in [seal_object(&other, &key, &payload), payload.clone()] {
            rig.bucket.objects.borrow_mut().insert(key.clone(), bytes);
            rig.bucket.remove(&rig.cfg, STOPPED);
            let requests = rig.requests();
            assert_eq!(
                rig.trigger().await,
                Verdict::Latched { written: true },
                "{name}"
            );
            let latch = rig.bucket.text(&rig.cfg, STOPPED).unwrap();
            assert!(
                latch.contains("fails its authentication") && latch.contains(name),
                "{name}: {latch}"
            );
            if name != AUDIT_STATE {
                // Checked before anything is written to GitHub.
                assert!(
                    rig.fake.lock().seen[requests..]
                        .iter()
                        .all(|s| s.method == "GET"),
                    "{name}"
                );
            }
        }
    }

    // An R2 read error on the scan state: a failure, retried; never a scan from leaf 0.
    let world = World::new();
    let rig = Rig::new(&world).await;
    world.add_entries(5);
    assert_eq!(rig.trigger().await, Verdict::Done);
    world.add_entries(3);
    rig.lines.take();
    let state = rig.bucket.get_now(&rig.cfg, SCAN_STATE);
    *rig.bucket.fail_key.borrow_mut() = Some(SCAN_STATE);
    let tsa = world.tsa_posts.get();
    assert_eq!(rig.trigger().await, Verdict::Failed { consecutive: 1 });
    let lines = rig.lines.take();
    assert!(
        has(&lines, Level::Warn, "the state bucket can't be read"),
        "{lines:?}"
    );
    assert!(
        !lines.iter().any(|(_, m)| m.contains("full scan")),
        "{lines:?}"
    );
    assert_eq!(rig.bucket.get_now(&rig.cfg, SCAN_STATE), state, "untouched");
    assert_eq!(world.tsa_posts.get(), tsa, "nothing sent");
    *rig.bucket.fail_key.borrow_mut() = None;
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(
        has(&lines, Level::Info, "scan state: resumed at size"),
        "{lines:?}"
    );
}

#[tokio::test]
async fn transient_failures_are_counted_and_alert_at_the_threshold() {
    let world = World::new();
    let rig = Rig::new(&world).await;
    world.add_entries(5);
    rig.http.down.set(true);
    for n in 1..=4u32 {
        assert_eq!(rig.trigger().await, Verdict::Failed { consecutive: n });
        let lines = rig.lines.take();
        let level = if n >= rig.cfg.alert_after_failures {
            Level::Error
        } else {
            Level::Warn
        };
        let part = if level == Level::Error {
            "ALERT: "
        } else {
            "run failed"
        };
        assert!(has(&lines, level, part), "{n}: {lines:?}");
        assert!(has(&lines, level, "Transient"), "{n}: {lines:?}");
    }
    assert_eq!(rig.bucket.text(&rig.cfg, FAILURES).as_deref(), Some("4"));
    assert_eq!(rig.bucket.get_now(&rig.cfg, STOPPED), None, "never latched");

    rig.http.down.set(false);
    assert_eq!(rig.trigger().await, Verdict::Done);
    assert_eq!(rig.bucket.text(&rig.cfg, FAILURES).as_deref(), Some("0"));

    // A missing secret is a failure too, counted, never a latch.
    assert_eq!(
        rig.trigger_with(Err("the secret STATE_HMAC_KEY is not set".into()))
            .await,
        Verdict::Failed { consecutive: 1 }
    );
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Warn, "STATE_HMAC_KEY"), "{lines:?}");

    // An unreadable bucket: nothing runs (the latch can't be checked), and it pages.
    rig.bucket.fail_get.set(true);
    let requests = rig.requests();
    assert_eq!(rig.trigger().await, Verdict::NoState);
    let lines = rig.lines.take();
    assert!(
        has(&lines, Level::Error, "ALERT: the state bucket"),
        "{lines:?}"
    );
    assert_eq!(rig.requests(), requests);
}

/// m4 (5): a mirror write failure is counted, never latched, and the verified commit stays.
#[tokio::test]
async fn mirror_write_failures_are_counted_and_leave_the_verified_commit() {
    let world = World::new();
    let rig = Rig::new(&world).await;
    world.add_entries(5);
    assert_eq!(rig.trigger().await, Verdict::Done);
    let tip = rig.bucket.get_now(&rig.cfg, MIRROR_TIP);
    for (i, fault) in ["protection", "dropped", "raced"].into_iter().enumerate() {
        world.add_entries(2);
        {
            let mut r = rig.fake.lock();
            match fault {
                "protection" => {
                    r.fail_next_patch = Some((422, "Protected branch update failed".into()));
                }
                "dropped" => r.fail_next_patch = Some((502, "Bad gateway".into())),
                // An overlapping run lands the same publish first (its commit, with the same
                // tree, on the same parent).
                _ => r.race_next_patch = Some(Race::SameTree),
            }
        }
        let n = u32::try_from(i).unwrap() + 1;
        assert_eq!(
            rig.trigger().await,
            Verdict::Failed { consecutive: n },
            "{fault}"
        );
        assert_eq!(rig.bucket.get_now(&rig.cfg, STOPPED), None, "{fault}");
        if fault != "raced" {
            assert_eq!(rig.bucket.get_now(&rig.cfg, MIRROR_TIP), tip, "{fault}");
        }
    }
    // The next run walks whatever landed and seals.
    assert_eq!(rig.trigger().await, Verdict::Done);
}

/// The rolling audit: a cycle over a multi-bundle log in bounded steps, its progress apart from
/// the scan state; a rewritten state is caught at the end of a cycle, and the latch keeps the
/// evidence even when it can't be written.
#[tokio::test]
async fn the_rolling_audit_completes_cycles_and_catches_a_rewritten_state() {
    let world = World::new();
    let mut cfg = worker_config();
    cfg.audit.max_entries = 256;
    let rig = Rig::with_config(&world, cfg).await;
    world.add_entries(600);
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(
        has(
            &lines,
            Level::Info,
            "audit: read entries 0..256 of the cycle"
        ),
        "{lines:?}"
    );
    let state = rig.bucket.get_now(&rig.cfg, SCAN_STATE);
    assert_eq!(rig.trigger().await, Verdict::Done);
    assert!(has(
        &rig.lines.take(),
        Level::Info,
        "audit: read entries 256..512"
    ));
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(
        has(&lines, Level::Info, "audit: cycle complete"),
        "{lines:?}"
    );
    assert_eq!(
        rig.bucket.get_now(&rig.cfg, SCAN_STATE),
        state,
        "the audit never writes the scan state"
    );

    // A state rewritten with the key (a bug, or a key holder): a counted seal dropped. The next
    // cycle catches it; the latch can't be written, yet the evidence is left as it was.
    world.add_entries(3);
    assert_eq!(rig.trigger().await, Verdict::Done);
    let main =
        SealScanState::from_bytes(&rig.bucket.payload(&rig.cfg, SCAN_STATE).unwrap()).unwrap();
    assert!(main.counted_at().len() >= 2);
    let text = String::from_utf8(main.to_bytes()).unwrap();
    let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
    let count = format!("{}\n", main.counted_at().len() - 1);
    lines[10] = &count;
    lines.remove(11);
    let forged = lines.concat().into_bytes();
    SealScanState::from_bytes(&forged).unwrap();
    rig.bucket.put_auth(&rig.cfg, SCAN_STATE, &forged);
    let evidence = rig.bucket.get_now(&rig.cfg, SCAN_STATE);
    *rig.bucket.fail_put_key.borrow_mut() = Some(STOPPED);
    let verdict = loop {
        match rig.trigger().await {
            Verdict::Done => {}
            v => break v,
        }
        assert!(rig.triggers.get() < 20, "the audit never caught it");
    };
    assert_eq!(verdict, Verdict::Latched { written: false });
    let lines = rig.lines.take();
    assert!(
        has(&lines, Level::Error, "the rolling audit disagrees"),
        "{lines:?}"
    );
    assert_eq!(rig.bucket.get_now(&rig.cfg, SCAN_STATE), evidence);
}

#[tokio::test]
async fn an_unreadable_undecodable_or_stalled_audit_alerts() {
    let world = World::new();
    let mut cfg = worker_config();
    cfg.audit.max_entries = 256;
    cfg.audit.stall_alert_hours = 1;
    let rig = Rig::with_config(&world, cfg).await;
    world.add_entries(2000);
    assert_eq!(rig.trigger().await, Verdict::Done);
    rig.lines.take();
    // The audit state can't be read: the run still succeeds, and it pages.
    *rig.bucket.fail_key.borrow_mut() = Some(AUDIT_STATE);
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(
        has(
            &lines,
            Level::Error,
            "ALERT: the rolling audit's state can't be read"
        ),
        "{lines:?}"
    );
    *rig.bucket.fail_key.borrow_mut() = None;
    // The stall timer: steps run but their progress can't be saved. Within the hour nothing
    // pages; from an hour after the last saved progress, every trigger does.
    assert_eq!(rig.trigger().await, Verdict::Done);
    rig.lines.take();
    *rig.bucket.fail_put_key.borrow_mut() = Some(AUDIT_STATE);
    for i in 1..=7 {
        assert_eq!(rig.trigger().await, Verdict::Done);
        let lines = rig.lines.take();
        let stalled = has(&lines, Level::Error, "has made no progress for 1 hours");
        assert_eq!(stalled, i >= 6, "trigger {i}: {lines:?}");
    }
    // Progress saved again: no page.
    *rig.bucket.fail_put_key.borrow_mut() = None;
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(!lines.iter().any(|(l, _)| *l == Level::Error), "{lines:?}");
    // An authenticated audit state that doesn't decode: a page, and a new cycle.
    rig.bucket.put_auth(&rig.cfg, AUDIT_STATE, b"garbage");
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Error, "doesn't decode"), "{lines:?}");
    assert!(
        has(&lines, Level::Info, "audit: read entries 0..256"),
        "{lines:?}"
    );
}

/// F3: the cycle budget scales with the target's size: `max(alert_after_hours, 2 × the hours
/// its steps need)`, so a large log never pages for its size alone and a small one isn't
/// noticed a week late.
#[tokio::test]
async fn the_cycle_budget_scales_with_the_log() {
    let world = World::new();
    let mut cfg = worker_config();
    cfg.audit.max_entries = 256;
    cfg.audit.alert_after_hours = 1;
    let rig = Rig::with_config(&world, cfg).await;
    world.add_entries(2000);
    assert_eq!(rig.trigger().await, Verdict::Done);
    rig.lines.take();
    let state =
        AuditState::from_bytes(&rig.bucket.payload(&rig.cfg, AUDIT_STATE).unwrap()).unwrap();
    let target = state.target().size;
    // At least 8 steps of 256 entries, 10 minutes apart: 2 hours, so a budget of 4 hours (over
    // the 1-hour floor).
    assert!((2000..2048).contains(&target), "{target}");
    assert_eq!(cycle_budget_hours(&rig.cfg.audit, target, 1), 4);
    // The cycle restamped as started `ago` hours before the next trigger.
    let restamp = |ago: u64| {
        let next = START_MS + (rig.triggers.get() + 1) * 10 * 60_000;
        let text = String::from_utf8(state.to_bytes()).unwrap();
        let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_owned).collect();
        lines[3] = format!("{}\n", next - ago * 3_600_000);
        rig.bucket
            .put_auth(&rig.cfg, AUDIT_STATE, lines.concat().as_bytes());
    };
    restamp(3);
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(!lines.iter().any(|(l, _)| *l == Level::Error), "{lines:?}");
    restamp(5);
    assert_eq!(rig.trigger().await, Verdict::Done);
    let lines = rig.lines.take();
    assert!(
        has(
            &lines,
            Level::Error,
            "started 5 hours ago and hasn't completed"
        ) && has(&lines, Level::Error, "its budget is 4 hours"),
        "{lines:?}"
    );

    // The arithmetic: a size-bound and a seal-bound cycle, the floor, and no overflow.
    let a = &rig.cfg.audit;
    // One step: 10 minutes, rounded up to an hour, doubled; or the floor if it is more.
    assert_eq!(cycle_budget_hours(a, 256, 0), 2);
    let floor = AuditConfig {
        alert_after_hours: 24,
        ..a.clone()
    };
    assert_eq!(cycle_budget_hours(&floor, 256, 0), 24);
    // 65 536 000 entries: 16 000 steps of 4 096, 2 667 hours, doubled.
    let big = AuditConfig {
        max_entries: 4096,
        max_seal_records: 64,
        ..a.clone()
    };
    assert_eq!(cycle_budget_hours(&big, 65_536_000, 0), 2 * 2667);
    // 64 000 seals among 128 000 entries: 1 000 steps of 64 records, 167 hours, doubled.
    assert_eq!(cycle_budget_hours(&big, 128_000, 64_000), 2 * 167);
    assert!(cycle_budget_hours(&big, u64::MAX, u64::MAX) > 0);
}

#[tokio::test]
async fn the_core_and_check_mirror_over_the_github_mirror() {
    let world = World::new();
    let fake = fake().await;
    world.add_entries(3);
    let m = verified(&fake, None).await;
    let config = common::config(&world);
    common::run(&world, &config, &m).await.unwrap();
    let tip = m.verified_tip().unwrap();
    // `check_mirror` verifies the GitHub mirror end to end.
    let log = common::log_config(&world);
    let report = rpl_publisher::check_mirror(
        &log,
        &common::options(),
        &MockHttp(&world),
        &verified(&fake, Some(&tip)).await,
        &MockClock(&world),
    )
    .await
    .unwrap();
    assert_eq!(report.mirrored.len(), 1);
    // A foreign copy: the core never runs past `verify_tip`, which refuses it.
    let mut forged = fake.lock().file_at(&tip.commit, HEAD_FILE).unwrap();
    forged[0] ^= 1;
    fake.lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&forged))]);
    let m = mirror(&fake);
    let err = m.verify_tip(Some(&tip), &policy()).await.unwrap_err();
    assert!(err.is_safety(), "{err}");
    // And the core, if it ran on an unverified mirror anyway, stops on a mirror fault.
    let err = common::run(&world, &config, &m).await.unwrap_err();
    assert_eq!(err.class(), ErrorClass::Mirror, "{err}");
    assert!(matches!(err, PublishError::Mirror(_)), "{err}");
}
