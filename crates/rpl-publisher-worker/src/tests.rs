//! Unit tests, run natively: [`GitHubMirror`] against a fake GitHub on loopback (a small
//! in-process HTTP server with Git's compare-and-swap; `tests/common/fake_github.rs`), and whole
//! triggers ([`Trigger`]) against `rpl-publisher`'s offline sequencer (its `tests/common`, with
//! `rpl-tlog`'s TEST-ONLY authorities), that mirror and an in-memory state bucket. Nothing here
//! contacts a real GitHub, log or authority.

// Checkpoints `a`, `b`, `c` with their notes; fakes whose async methods answer at once.
#![allow(clippy::many_single_char_names, clippy::unused_async_trait_impl)]

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
};

use rpl_publisher::{
    ErrorClass, HeadUpdate, Http, HttpError, HttpResponse, Mirror, MirrorRefusal, PublishError,
    PublisherConfig, mirror::note_checkpoint,
};
use rpl_tlog::{Checkpoint, ConsistencyProofs, Hash};

#[path = "../../rpl-publisher/tests/common/mod.rs"]
mod common;
#[path = "../tests/common/fake_github.rs"]
mod fake_github;

use common::{CountingEntropy, MockClock, MockHttp, START_MS, World};
use fake_github::FakeGitHub;

use crate::{
    config::Config,
    github::{
        ENTRIES_DIR, GitHubError, GitHubHttp, GitHubMirror, GitHubToken, HEAD_FILE, Method, Repo,
        entry_path,
    },
    run::{
        Bucket, FAILURES, LAST_FULL_SCAN, Level, Logger, MIRROR_TIP, SCAN_STATE, STOPPED, Trigger,
        Verdict,
    },
};

const TOKEN: &str = "ghp_TEST-ONLY-not-a-real-token-0123456789";
const BRANCH: &str = "main";

/// `GitHubHttp` over `reqwest` (no redirects, the cap enforced while reading).
struct Native(reqwest::Client);

impl Native {
    fn new() -> Self {
        Self(
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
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
            headers: Vec::new(),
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

/// A new mirror (a new run) over the fake, trusting `tip` if given.
fn mirror(fake: &FakeGitHub, tip: Option<&str>) -> GitHubMirror<Native> {
    let m = GitHubMirror::new(
        Native::new(),
        repo(fake),
        GitHubToken::new(TOKEN.into()).unwrap(),
    );
    if let Some(t) = tip {
        m.trust_tip(t);
    }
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

#[tokio::test]
async fn publishes_one_commit_per_checkpoint_in_the_mirror_format() {
    let fake = fake().await;
    let world = World::new();
    let m = mirror(&fake, None);
    assert_eq!(m.head().await.unwrap(), None);
    assert_eq!(m.published_head().await.unwrap(), None);
    assert_eq!(m.history().await.unwrap(), Vec::<Vec<u8>>::new());
    let initial = fake.lock().tip(BRANCH);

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
    assert_eq!(m.trusted_tip().as_deref(), Some(c1.as_str()));

    let (b, note_b) = next(&world, 300);
    put(&m, Some(&a), &b, &note_b, &proof(&world, &a, &b))
        .await
        .unwrap();
    {
        let r = fake.lock();
        let tip = r.tip(BRANCH);
        assert_eq!(r.commits[&tip].1, std::slice::from_ref(&c1));
        assert_eq!(r.log(BRANCH).len(), 3, "initial, a, b");
        // The commit adds the entry and moves the copy; nothing else changes.
        assert_eq!(
            r.paths(&tip),
            [
                "README".to_owned(),
                HEAD_FILE.to_owned(),
                entry_path(a.size),
                entry_path(b.size)
            ]
        );
        assert_eq!(
            r.file_at(&tip, &entry_path(a.size)),
            r.file_at(&c1, &entry_path(a.size))
        );
        assert_eq!(r.file_at(&tip, "README"), r.file_at(&c1, "README"));
        assert_eq!(r.file_at(&tip, HEAD_FILE).unwrap(), note_b);
    }
    // A new run (a new mirror) without a trusted commit lists, and agrees.
    let fresh = mirror(&fake, None);
    assert_eq!(fresh.head().await.unwrap(), Some(note_b.clone()));
    assert_eq!(fresh.published_head().await.unwrap(), Some(note_b.clone()));
    assert_eq!(fresh.history().await.unwrap(), [note_a, note_b]);
    // Every request carried the token as a bearer credential, and nothing else did.
    assert!(
        fake.lock()
            .seen
            .iter()
            .all(|s| s.authorization.as_deref() == Some(&format!("Bearer {TOKEN}")))
    );
}

/// The point of the trusted commit: at the steady state a run reads a constant number of
/// objects, never listing `checkpoints/`, however many checkpoints the mirror holds.
#[tokio::test]
async fn a_run_at_the_trusted_tip_costs_the_same_whatever_the_mirror_size() {
    let fake = fake().await;
    let world = World::new();
    let mut prev: Option<Checkpoint> = None;
    let mut costs = Vec::new();
    let mut tip = None;
    for i in 0..12 {
        let m = mirror(&fake, tip.as_deref());
        let before = fake.lock().seen.len();
        let head = m.head().await.unwrap();
        assert_eq!(
            head.as_deref().and_then(note_checkpoint),
            prev.clone(),
            "the head is the last published"
        );
        let (cp, note) = next(&world, 5);
        let pf = prev
            .as_ref()
            .map_or_else(Vec::new, |p| proof(&world, p, &cp));
        put(&m, prev.as_ref(), &cp, &note, &pf).await.unwrap();
        let r = fake.lock();
        costs.push(r.seen.len() - before);
        if i > 0 {
            assert_eq!(
                r.seen[before..]
                    .iter()
                    .filter(|s| s.path.contains("/git/trees/") && s.method == "GET")
                    .count(),
                0,
                "no listing at a trusted tip (run {i})"
            );
        }
        drop(r);
        tip = m.trusted_tip();
        prev = Some(cp);
    }
    // The first run lists (no trusted commit yet); every later run costs the same.
    assert!(costs[1..].iter().all(|c| *c == costs[1]), "{costs:?}");
    assert!(costs[1] <= 10, "{costs:?}");
    // The untrusted path lists, and still finds the same head (the largest entry).
    let m = mirror(&fake, None);
    let before = fake.lock().count("GET", "/git/trees/");
    assert_eq!(
        m.head().await.unwrap().as_deref().and_then(note_checkpoint),
        prev
    );
    assert_eq!(fake.lock().count("GET", "/git/trees/"), before + 2);
}

#[tokio::test]
async fn a_lost_compare_and_swap_is_head_moved_and_writes_nothing() {
    let fake = fake().await;
    let world = World::new();
    let m = mirror(&fake, None);
    let (a, note_a) = next(&world, 3);
    put(&m, None, &a, &note_a, &[]).await.unwrap();
    let (b, note_b) = next(&world, 10);

    // Someone pushes between this run's read and its ref update.
    fake.lock().race_next_patch = Some(("README".into(), b"edited by someone else\n".to_vec()));
    let err = put(&m, Some(&a), &b, &note_b, &proof(&world, &a, &b))
        .await
        .unwrap_err();
    assert_eq!(
        refusal(&err),
        Some(&MirrorRefusal::HeadMoved {
            expected: Some(a.size),
            found: Some(a.size)
        }),
        "{err}"
    );
    {
        let r = fake.lock();
        let tip = r.tip(BRANCH);
        assert_eq!(
            r.commits[&tip].2, "a foreign commit",
            "the race's commit stands"
        );
        assert_eq!(
            r.file_at(&tip, &entry_path(b.size)),
            None,
            "ours never landed"
        );
        assert_eq!(r.file_at(&tip, HEAD_FILE).unwrap(), note_a);
    }

    // A stale `previous` is refused before anything is written.
    let commits = fake.lock().commits.len();
    let (c, note_c) = next(&world, 1);
    let err = put(&m, None, &c, &note_c, &[]).await.unwrap_err();
    assert!(
        matches!(refusal(&err), Some(MirrorRefusal::HeadMoved { .. })),
        "{err}"
    );
    assert_eq!(fake.lock().commits.len(), commits);

    // The next run, on the foreign commit (untrusted: it lists), publishes over it.
    let m = mirror(&fake, m.trusted_tip().as_deref());
    put(&m, Some(&a), &b, &note_b, &proof(&world, &a, &b))
        .await
        .unwrap();
    let r = fake.lock();
    assert_eq!(r.file_at(&r.tip(BRANCH), HEAD_FILE).unwrap(), note_b);
    assert_eq!(
        r.file_at(&r.tip(BRANCH), "README").unwrap(),
        b"edited by someone else\n"
    );
}

#[tokio::test]
async fn an_existing_entry_at_the_new_size_is_size_taken_unless_it_is_the_same_checkpoint() {
    let fake = fake().await;
    let world = World::new();
    let m = mirror(&fake, None);
    let (a, note_a) = next(&world, 3);
    put(&m, None, &a, &note_a, &[]).await.unwrap();
    let (b, note_b) = next(&world, 10);

    // A different checkpoint of size(b) hidden at entry_path(b) by a commit whose copy is still
    // a: trusted (as a rewritten state bucket could name it), the head is a, and the publish
    // reads the path rather than assuming it free.
    let other = Checkpoint {
        root: Hash([7; 32]),
        ..b.clone()
    };
    let hidden = fake
        .lock()
        .foreign_commit(BRANCH, &[(&entry_path(b.size), Some(&world.sign(&other)))]);
    let m = mirror(&fake, Some(&hidden));
    assert_eq!(m.head().await.unwrap(), Some(note_a.clone()));
    let err = put(&m, Some(&a), &b, &note_b, &proof(&world, &a, &b))
        .await
        .unwrap_err();
    assert_eq!(
        refusal(&err),
        Some(&MirrorRefusal::SizeTaken(b.size)),
        "{err}"
    );
    assert_eq!(fake.lock().tip(BRANCH), hidden, "nothing written");

    // The same checkpoint already there (other signature lines): kept, and the copy points at
    // it, in one commit.
    let same = world.sign(&b);
    let commit = fake
        .lock()
        .foreign_commit(BRANCH, &[(&entry_path(b.size), Some(&same))]);
    let m = mirror(&fake, Some(&commit));
    put(&m, Some(&a), &b, &note_b, &proof(&world, &a, &b))
        .await
        .unwrap();
    let r = fake.lock();
    let tip = r.tip(BRANCH);
    assert_eq!(
        r.file_at(&tip, &entry_path(b.size)).unwrap(),
        same,
        "never rewritten"
    );
    assert_eq!(r.file_at(&tip, HEAD_FILE).unwrap(), same);
}

#[tokio::test]
async fn a_foreign_head_copy_is_refused_and_never_overwritten() {
    let fake = fake().await;
    let world = World::new();
    let m = mirror(&fake, None);

    // A copy with no entries.
    fake.lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(b"not a checkpoint"))]);
    let (a, note_a) = next(&world, 3);
    let err = put(&m, None, &a, &note_a, &[]).await.unwrap_err();
    assert_eq!(
        refusal(&err),
        Some(&MirrorRefusal::ForeignHeadCopy { len: 16 }),
        "{err}"
    );
    fake.lock().foreign_commit(BRANCH, &[(HEAD_FILE, None)]);
    put(&m, None, &a, &note_a, &[]).await.unwrap();

    // A copy that is a changed note.
    let mut forged = note_a.clone();
    let n = forged.len();
    forged[n - 10] ^= 1;
    let tampered = fake
        .lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&forged))]);
    // Even when that commit is named trusted, the copy is checked against its entry.
    let m = mirror(&fake, Some(&tampered));
    assert_eq!(
        m.head().await.unwrap(),
        Some(note_a.clone()),
        "the largest entry"
    );
    assert_eq!(m.published_head().await.unwrap(), Some(forged.clone()));
    assert_eq!(
        m.trusted_tip(),
        None,
        "an inconsistent commit is never trusted"
    );
    let err = m.repair_head(&note_a).await.unwrap_err();
    assert!(
        matches!(refusal(&err), Some(MirrorRefusal::ForeignHeadCopy { .. })),
        "{err}"
    );
    let (b, note_b) = next(&world, 10);
    let err = put(&m, Some(&a), &b, &note_b, &proof(&world, &a, &b))
        .await
        .unwrap_err();
    assert!(
        matches!(refusal(&err), Some(MirrorRefusal::ForeignHeadCopy { .. })),
        "{err}"
    );
    let r = fake.lock();
    assert_eq!(r.tip(BRANCH), tampered, "nothing written");
    assert_eq!(r.file_at(&tampered, HEAD_FILE).unwrap(), forged);
}

#[tokio::test]
async fn a_stale_or_missing_head_copy_is_repaired_in_one_commit() {
    let fake = fake().await;
    let world = World::new();
    let m = mirror(&fake, None);
    let (a, note_a) = next(&world, 3);
    put(&m, None, &a, &note_a, &[]).await.unwrap();
    let (b, note_b) = next(&world, 10);
    put(&m, Some(&a), &b, &note_b, &proof(&world, &a, &b))
        .await
        .unwrap();
    // The copy is a correct, current one: nothing to repair.
    assert!(!m.repair_head(&note_b).await.unwrap());

    for stale in [Some(note_a.as_slice()), None] {
        let foreign = fake.lock().foreign_commit(BRANCH, &[(HEAD_FILE, stale)]);
        // That commit named trusted (a rewritten state bucket): a missing copy is listed (never
        // an empty mirror without a listing); a stale copy that is its own entry is taken as the
        // head, the documented limit of a forged trusted commit, closed by the daily listing.
        let forged = mirror(&fake, Some(&foreign));
        let expected = if stale.is_some() { &note_a } else { &note_b };
        assert_eq!(forged.head().await.unwrap().as_ref(), Some(expected));
        let m = mirror(&fake, m.trusted_tip().as_deref());
        // The head is the largest entry, whatever the copy says.
        assert_eq!(m.head().await.unwrap(), Some(note_b.clone()));
        assert_eq!(m.published_head().await.unwrap(), stale.map(<[u8]>::to_vec));
        // A head that moved is refused.
        assert!(matches!(
            refusal(&m.repair_head(&note_a).await.unwrap_err()),
            Some(MirrorRefusal::HeadMoved { .. })
        ));
        assert!(m.repair_head(&note_b).await.unwrap());
        let r = fake.lock();
        let tip = r.tip(BRANCH);
        assert_eq!(r.file_at(&tip, HEAD_FILE).unwrap(), note_b);
        assert_eq!(
            r.commits[&tip].2,
            format!(
                "rpl-publisher: repair the head copy (checkpoint {})",
                b.size
            )
        );
        assert_eq!(m.trusted_tip().as_deref(), Some(tip.as_str()));
    }
}

#[tokio::test]
async fn a_truncated_listing_fails_closed() {
    let fake = fake().await;
    let world = World::new();
    let m = mirror(&fake, None);
    let (a, note_a) = next(&world, 3);
    put(&m, None, &a, &note_a, &[]).await.unwrap();
    fake.lock().truncate_trees = true;
    let fresh = mirror(&fake, None);
    assert!(matches!(
        fresh.history().await.unwrap_err(),
        GitHubError::Truncated { .. }
    ));
    assert!(matches!(
        fresh.head().await.unwrap_err(),
        GitHubError::Truncated { .. }
    ));
    // At the trusted tip nothing is listed, so the head is still read (an audit isn't).
    let trusted = mirror(&fake, m.trusted_tip().as_deref());
    assert_eq!(trusted.head().await.unwrap(), Some(note_a));
    assert!(matches!(
        trusted.history().await.unwrap_err(),
        GitHubError::Truncated { .. }
    ));
}

#[tokio::test]
async fn anything_else_in_checkpoints_is_corruption() {
    let fake = fake().await;
    fake.lock()
        .foreign_commit(BRANCH, &[(&format!("{ENTRIES_DIR}/notes.txt"), Some(b"x"))]);
    let err = mirror(&fake, None).head().await.unwrap_err();
    assert!(matches!(err, GitHubError::Corrupt(_)), "{err}");
    let fake = self::fake().await;
    fake.lock()
        .foreign_commit(BRANCH, &[(&entry_path(5), Some(b"not a note"))]);
    let err = mirror(&fake, None).head().await.unwrap_err();
    assert!(
        err.to_string()
            .contains("doesn't hold a checkpoint of size 5"),
        "{err}"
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
    let err = m.head().await.unwrap_err();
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
    let m = mirror(&fake, None);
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
    let err = put(&wrong, None, &a, &note_a, &[]).await.unwrap_err();
    assert!(
        matches!(err, GitHubError::Status { status: 401, .. }),
        "{err}"
    );
    assert!(!format!("{err:?}").contains("ghp_wrong"));
}

#[tokio::test]
async fn a_ref_update_without_an_answer_is_unknown_and_the_next_run_resolves_it() {
    let fake = fake().await;
    let world = World::new();
    let m = mirror(&fake, None);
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
    // It had landed: the next run finds it, listing (the commit isn't one it trusts).
    let m = mirror(&fake, m.trusted_tip().as_deref());
    let listings = fake.lock().count("GET", "/git/trees/");
    assert_eq!(m.head().await.unwrap(), Some(note_a.clone()));
    assert!(fake.lock().count("GET", "/git/trees/") > listings);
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
}

impl Bucket for MemBucket {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        if self.fail_get.get() || self.fail_key.borrow().is_some_and(|k| key.ends_with(k)) {
            return Err("injected R2 failure".into());
        }
        Ok(self.objects.borrow().get(key).cloned())
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<(), String> {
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

const HOUR: u64 = 3_600_000;

struct Rig<'w> {
    world: &'w World,
    fake: FakeGitHub,
    cfg: Config,
    bucket: MemBucket,
    http: Flaky<'w>,
    lines: Lines,
}

impl<'w> Rig<'w> {
    async fn new(world: &'w World) -> Self {
        Self {
            world,
            fake: fake().await,
            cfg: worker_config(),
            bucket: MemBucket::default(),
            http: Flaky {
                inner: MockHttp(world),
                down: Cell::new(false),
            },
            lines: Lines::default(),
        }
    }

    fn setup(&self) -> (PublisherConfig, GitHubMirror<Native>) {
        (common::config(self.world), mirror(&self.fake, None))
    }

    /// One trigger scheduled at `at` (ms since the start of the world's day).
    async fn trigger_with(
        &self,
        at: u64,
        setup: Result<(PublisherConfig, GitHubMirror<Native>), String>,
    ) -> Verdict {
        let trigger = Trigger {
            config: &self.cfg,
            bucket: &self.bucket,
            http: &self.http,
            clock: &MockClock(self.world),
            entropy: &CountingEntropy(self.world),
            log: &self.lines,
            scheduled_ms: START_MS + at,
        };
        trigger.run(setup).await
    }

    async fn trigger(&self, at: u64) -> Verdict {
        self.trigger_with(at, Ok(self.setup())).await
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
    world.add_entries(5);
    // 12:00: the day's first trigger after 03:00, so the forced rescan (nothing saved anyway).
    assert_eq!(rig.trigger(12 * HOUR).await, Verdict::Done { forced: true });
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Info, "sealed: "), "{lines:?}");
    assert!(has(&lines, Level::Info, "passed its audit"), "{lines:?}");
    assert!(lines.iter().all(|(l, _)| *l == Level::Info), "{lines:?}");
    let first_tip = rig.fake.lock().tip(BRANCH);
    assert_eq!(
        rig.bucket.text(&rig.cfg, MIRROR_TIP),
        Some(first_tip.clone())
    );
    assert!(rig.bucket.get_now(&rig.cfg, SCAN_STATE).is_some());
    assert_eq!(
        rig.bucket.text(&rig.cfg, LAST_FULL_SCAN),
        Some((START_MS / 86_400_000).to_string())
    );

    // 12:10, after new entries: resumed from the bucket's state, at the trusted tip.
    world.add_entries(7);
    let listings = rig.fake.lock().count("GET", "/git/trees/");
    assert_eq!(
        rig.trigger(12 * HOUR + 600_000).await,
        Verdict::Done { forced: false }
    );
    let lines = rig.lines.take();
    assert!(
        has(&lines, Level::Info, "scan state: resumed at size"),
        "{lines:?}"
    );
    assert!(has(&lines, Level::Info, "sealed: "), "{lines:?}");
    assert_eq!(
        rig.fake.lock().count("GET", "/git/trees/"),
        listings,
        "no listing"
    );
    {
        let r = rig.fake.lock();
        assert_eq!(r.log(BRANCH).len(), 3, "initial and one commit per seal");
        assert_eq!(r.commits[&r.tip(BRANCH)].1, [first_tip]);
    }

    // 12:20, nothing new: idle, nothing written.
    let commits = rig.fake.lock().commits.len();
    assert_eq!(
        rig.trigger(12 * HOUR + 1_200_000).await,
        Verdict::Done { forced: false }
    );
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Info, "idle: "), "{lines:?}");
    assert_eq!(rig.fake.lock().commits.len(), commits);
}

#[tokio::test]
async fn a_safety_stop_sets_the_latch_and_the_latch_blocks_every_later_run() {
    let world = World::new();
    let rig = Rig::new(&world).await;
    world.add_entries(5);
    assert_eq!(rig.trigger(12 * HOUR).await, Verdict::Done { forced: true });
    rig.lines.take();

    // The mirror's head copy is tampered with.
    let tip = rig.fake.lock().tip(BRANCH);
    let mut forged = rig.fake.lock().file_at(&tip, HEAD_FILE).unwrap();
    let n = forged.len();
    forged[n - 10] ^= 1;
    let tampered = rig
        .fake
        .lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&forged))]);
    world.add_entries(3);
    let tsa = world.tsa_posts.get();
    assert_eq!(
        rig.trigger(12 * HOUR + 600_000).await,
        Verdict::Latched { written: true }
    );
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Error, "SAFETY STOP"), "{lines:?}");
    let latch = rig.bucket.text(&rig.cfg, STOPPED).unwrap();
    assert!(
        latch.contains("Safety") && latch.contains("published head"),
        "{latch}"
    );
    assert_eq!(rig.fake.lock().tip(BRANCH), tampered, "never overwritten");
    assert_eq!(world.tsa_posts.get(), tsa, "no authority asked");

    // Every later trigger does nothing but log.
    for i in 2..5 {
        let requests = rig.requests();
        assert_eq!(rig.trigger(12 * HOUR + i * 600_000).await, Verdict::Stopped);
        let lines = rig.lines.take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            has(&lines, Level::Error, "STOPPED: the safety latch"),
            "{lines:?}"
        );
        assert_eq!(rig.requests(), requests, "no request to GitHub");
    }
    assert_eq!(world.tsa_posts.get(), tsa);

    // An operator resolves it (puts the copy back) and deletes the latch: runs resume.
    let good = rig.fake.lock().file_at(&tip, HEAD_FILE).unwrap();
    rig.fake
        .lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&good))]);
    rig.bucket
        .objects
        .borrow_mut()
        .remove(&rig.cfg.state_key(STOPPED));
    assert_eq!(
        rig.trigger(13 * HOUR).await,
        Verdict::Done { forced: false }
    );
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Info, "sealed: "), "{lines:?}");
}

#[tokio::test]
async fn transient_failures_are_counted_and_alert_at_the_threshold() {
    let world = World::new();
    let rig = Rig::new(&world).await;
    world.add_entries(5);
    rig.http.down.set(true);
    for n in 1..=4u32 {
        assert_eq!(
            rig.trigger(12 * HOUR + u64::from(n) * 600_000).await,
            Verdict::Failed { consecutive: n }
        );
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
    // The day's rescan didn't complete, so it is still due.
    assert_eq!(rig.bucket.get_now(&rig.cfg, LAST_FULL_SCAN), None);

    rig.http.down.set(false);
    assert_eq!(rig.trigger(13 * HOUR).await, Verdict::Done { forced: true });
    assert_eq!(rig.bucket.text(&rig.cfg, FAILURES).as_deref(), Some("0"));

    // A missing secret is a failure too, counted, never a latch.
    assert_eq!(
        rig.trigger_with(
            13 * HOUR + 600_000,
            Err("the secret GITHUB_TOKEN is not set".into())
        )
        .await,
        Verdict::Failed { consecutive: 1 }
    );
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Warn, "GITHUB_TOKEN"), "{lines:?}");

    // An unreadable bucket: nothing runs (the latch can't be checked), and it pages.
    rig.bucket.fail_get.set(true);
    let requests = rig.requests();
    assert_eq!(rig.trigger(13 * HOUR + 1_200_000).await, Verdict::NoState);
    let lines = rig.lines.take();
    assert!(
        has(&lines, Level::Error, "ALERT: the state bucket"),
        "{lines:?}"
    );
    assert_eq!(rig.requests(), requests);
}

/// The scan state's text with its first counted seal dropped (and the count fixed).
fn drop_first_counted(state: &[u8]) -> Vec<u8> {
    let text = String::from_utf8(state.to_vec()).unwrap();
    let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
    // magic, verifier, policy, ctx, key id domain, origin, pin, size, root, floor, count, ...
    let count_at = 10;
    let count: usize = lines[count_at].trim().parse().unwrap();
    assert!(count >= 2, "{text}");
    let new_count = format!("{}\n", count - 1);
    lines[count_at] = &new_count;
    lines.remove(count_at + 1);
    lines.concat().into_bytes()
}

#[tokio::test]
async fn the_daily_forced_rescan_audits_the_saved_state() {
    let world = World::new();
    let rig = Rig::new(&world).await;
    for (i, at) in [12 * HOUR, 12 * HOUR + 600_000, 12 * HOUR + 1_200_000]
        .into_iter()
        .enumerate()
    {
        world.add_entries(4);
        assert_eq!(rig.trigger(at).await, Verdict::Done { forced: i == 0 });
    }
    rig.lines.take();

    // The next day at 03:00: the forced rescan, whose audit passes.
    let tomorrow = 24 * HOUR;
    let tip = rig.bucket.text(&rig.cfg, MIRROR_TIP);
    let listings = rig.fake.lock().count("GET", "/git/trees/");
    assert_eq!(
        rig.trigger(tomorrow + 3 * HOUR).await,
        Verdict::Done { forced: true }
    );
    let lines = rig.lines.take();
    assert!(
        has(
            &lines,
            Level::Info,
            "scan state: not used (the daily forced full rescan)"
        ),
        "{lines:?}"
    );
    assert!(has(&lines, Level::Info, "passed its audit"), "{lines:?}");
    assert!(
        rig.fake.lock().count("GET", "/git/trees/") > listings,
        "the forced rescan lists the mirror"
    );
    assert_eq!(
        rig.bucket.text(&rig.cfg, MIRROR_TIP),
        tip,
        "the same tip, re-verified"
    );
    // 03:10: done for the day.
    world.add_entries(2);
    assert_eq!(
        rig.trigger(tomorrow + 3 * HOUR + 600_000).await,
        Verdict::Done { forced: false }
    );

    // A rewritten state (a counted seal dropped) is caught by the next day's rescan.
    let state = rig.bucket.get_now(&rig.cfg, SCAN_STATE).unwrap();
    let rewritten = drop_first_counted(&state);
    assert!(rpl_tlog::SealScanState::from_bytes(&rewritten).is_ok());
    rig.bucket
        .objects
        .borrow_mut()
        .insert(rig.cfg.state_key(SCAN_STATE), rewritten);
    rig.lines.take();
    assert_eq!(
        rig.trigger(2 * tomorrow + 3 * HOUR).await,
        Verdict::Latched { written: true }
    );
    let lines = rig.lines.take();
    assert!(
        has(&lines, Level::Error, "the forced rescan's audit"),
        "{lines:?}"
    );
    assert!(
        rig.bucket
            .text(&rig.cfg, STOPPED)
            .unwrap()
            .contains("counts")
    );
}

#[tokio::test]
async fn the_core_sees_a_foreign_head_copy_as_a_safety_error() {
    let world = World::new();
    let fake = fake().await;
    world.add_entries(3);
    let m = mirror(&fake, None);
    let config = common::config(&world);
    common::run(&world, &config, &m).await.unwrap();
    let tip = fake.lock().tip(BRANCH);
    let mut forged = fake.lock().file_at(&tip, HEAD_FILE).unwrap();
    forged[0] ^= 1;
    fake.lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&forged))]);
    let err = common::run(&world, &config, &mirror(&fake, None))
        .await
        .unwrap_err();
    assert!(matches!(err, PublishError::BadHeadCopy(_)), "{err}");
    assert_eq!(err.class(), ErrorClass::Safety);
    // `check_mirror` reports it too, and otherwise verifies the GitHub mirror end to end.
    let log = common::log_config(&world);
    let err = rpl_publisher::check_mirror(
        &log,
        &common::options(),
        &MockHttp(&world),
        &mirror(&fake, None),
        &MockClock(&world),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PublishError::BadHeadCopy(_)), "{err}");
    let good = fake.lock().file_at(&tip, HEAD_FILE).unwrap();
    fake.lock()
        .foreign_commit(BRANCH, &[(HEAD_FILE, Some(&good))]);
    let report = rpl_publisher::check_mirror(
        &log,
        &common::options(),
        &MockHttp(&world),
        &mirror(&fake, None),
        &MockClock(&world),
    )
    .await
    .unwrap();
    assert_eq!(report.mirrored.len(), 1);
}

#[tokio::test]
async fn a_forced_rescan_that_cannot_read_the_saved_state_is_retried() {
    let world = World::new();
    let rig = Rig::new(&world).await;
    world.add_entries(4);
    assert_eq!(rig.trigger(2 * HOUR).await, Verdict::Done { forced: false });
    *rig.bucket.fail_key.borrow_mut() = Some(SCAN_STATE);
    world.add_entries(2);
    assert_eq!(rig.trigger(3 * HOUR).await, Verdict::Done { forced: true });
    let lines = rig.lines.take();
    assert!(
        has(
            &lines,
            Level::Warn,
            "couldn't read the saved state to audit"
        ),
        "{lines:?}"
    );
    assert_eq!(
        rig.bucket.get_now(&rig.cfg, LAST_FULL_SCAN),
        None,
        "not done today"
    );
    *rig.bucket.fail_key.borrow_mut() = None;
    assert_eq!(
        rig.trigger(3 * HOUR + 600_000).await,
        Verdict::Done { forced: true }
    );
    let lines = rig.lines.take();
    assert!(has(&lines, Level::Info, "passed its audit"), "{lines:?}");
    assert_eq!(
        rig.bucket.text(&rig.cfg, LAST_FULL_SCAN),
        Some((START_MS / 86_400_000).to_string())
    );
}
