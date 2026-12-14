//! End-to-end: the publisher Worker under `wrangler dev --test-scheduled`, sealing a real
//! `wrangler dev` sequencer into a fake GitHub, with TEST-ONLY timestamp authorities. Ignored by
//! default; `scripts/e2e.sh` runs it (and `crates/rpl-log-worker/scripts/e2e.sh` runs that, with
//! the sequencer up):
//!
//! ```sh
//! BASE_URL=http://localhost:8787 SUBMIT_TOKEN=... PUB_URL=http://localhost:8788 FAKE_PORT=8789 \
//!   GITHUB_TOKEN=... STATE_HMAC_KEY=... RPL_PUBLISHER_GENESIS=<abs path> \
//!   WRANGLER_LOG=<the Worker's log> \
//!   WRANGLER=<wrangler> PERSIST=<its --persist-to> \
//!   cargo test -p rpl-publisher-worker --test e2e -- --ignored --nocapture
//! ```
//!
//! This test serves, on `127.0.0.1:$FAKE_PORT`, the fake GitHub (`tests/common/fake_github.rs`)
//! and the TEST-ONLY authorities (`POST /tsa/test-only-tsa-<x>`, tokens by `rpl-tlog`'s fixture
//! keys), which the Worker's build-time config (`scripts/e2e.sh`'s `.dev/config.json`) names.
//! Nothing here contacts a real GitHub or a real authority.
//!
//! It fires the cron through `/__scheduled?time=<ms>` and checks:
//!
//! 1. a seal lands in the fake mirror as one commit, and the rolling audit completes a cycle;
//! 2. the next trigger resumes from the R2 state and lists only the mirror's root tree;
//! 3. an idle trigger writes nothing;
//! 4. a forbidden commit (a deletion under `checkpoints/`) pushed to the fake GitHub is a safety
//!    stop that sets the latch, and the latch blocks the next trigger entirely (no request to
//!    GitHub or an authority);
//! 5. the runbook: the operator reverts the deletion and deletes the latch, and the next trigger
//!    latches again (the forbidden commit is still in the history since the verified commit);
//!    the operator then writes the bootstrap's authenticated `mirror-tip` for the current tip
//!    (`wrangler r2 object put --local`, as `rpl-publisher bootstrap-worker-state` prints) and
//!    deletes the latch, and the next trigger seals;
//! 6. a tampered R2 `scan-state` (its tag doesn't verify) is a safety stop; with the object put
//!    back and the latch deleted, runs resume;
//! 7. throughout, the outside heartbeat (`HEALTHCHECK_PING_URL`, here the fake's `/hc/...`):
//!    exactly one ping per completed run, one report to `/fail` per safety stop, nothing for a
//!    latched run; every request empty and without a credential; the secret path never in the
//!    Worker's log.
//!
//! `publisher_worker_first_start` (`E2E_TEST=publisher_worker_first_start`, run by
//! `crates/rpl-log-worker/scripts/e2e.sh`'s first phase) is the first deployment instead: a log
//! started by `POST /init` with `SUBMIT_TOKEN` unset, holding only the genesis. The first trigger
//! seals size 1 (a seal record covering the genesis) into an empty mirror, one commit; the next
//! is idle. The mirror's tip is written to `$MIRROR_EXPORT` for `rpl-publisher check-mirror`.

#![cfg(not(target_arch = "wasm32"))]

#[path = "../../rpl-tlog/tests/common/tsa.rs"]
mod tsa;

#[path = "common/fake_github.rs"]
mod fake_github;

use std::{sync::Arc, time::Duration};

use fake_github::{FakeGitHub, TsaHandler};
use rpl_publisher::worker_state::{MirrorTip, StateKey, seal_object};
use rpl_tlog::{CosignedCheckpoint, Genesis, WitnessPolicy};

const PREFIX: &str = "test-only-tsa-";
/// The publisher's local state bucket (`wrangler.jsonc`) and the e2e config's prefix.
const STATE_BUCKET: &str = "rpl-dev-local-publisher-state";
const PREFIX_STATE: &str = "rpl-publisher/";
const BRANCH: &str = "main";
const DAY_MS: u64 = 86_400_000;
const HOUR_MS: u64 = 3_600_000;
const MINUTE_MS: u64 = 60_000;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set"))
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![u8::try_from(n).unwrap()]
    } else {
        let b: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|&x| x == 0)
            .collect();
        let mut out = vec![0x80 | u8::try_from(b.len()).unwrap()];
        out.extend(b);
        out
    }
}

/// The imprint and nonce of an `rpl-tsa` `TimeStampReq` (fixed layout), or `None`.
fn parse_request(der: &[u8]) -> Option<([u8; 32], Option<Vec<u8>>)> {
    let body = der.get(2..)?;
    if der.first() != Some(&0x30) || body.get(..3)? != [0x02, 0x01, 0x01] {
        return None;
    }
    let mi = body.get(3..)?;
    let imprint: [u8; 32] = mi.get(19..51)?.try_into().ok()?;
    let rest = mi.get(51..)?;
    if rest.first() == Some(&0x02) {
        let len = usize::from(*rest.get(1)?);
        Some((imprint, Some(rest.get(2..2 + len)?.to_vec())))
    } else {
        Some((imprint, None))
    }
}

/// TEST-ONLY authorities `test-only-tsa-a` to `-d`: a token over the request's imprint, with its
/// nonce, `genTime` now.
fn tsa_handler() -> TsaHandler {
    Arc::new(|name: &str, body: &[u8]| {
        let cert = name.strip_prefix(PREFIX)?;
        if !["a", "b", "c", "d"].contains(&cert) {
            return None;
        }
        let (imprint, nonce) = parse_request(body)?;
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = tsa::token_with(
            cert,
            &imprint,
            secs,
            &tsa::TokenOptions {
                nonce: nonce.as_deref(),
                serial: None,
            },
        );
        let mut content = vec![0x30, 0x03, 0x02, 0x01, 0x00];
        content.extend_from_slice(&token);
        let mut resp = vec![0x30];
        resp.extend(der_len(content.len()));
        resp.extend(content);
        Some(resp)
    })
}

/// The test's view of the running Worker: its URL and its log file.
struct Worker {
    url: String,
    log: String,
    client: reqwest::Client,
}

impl Worker {
    fn log_len(&self) -> usize {
        std::fs::read(&self.log).map_or(0, |b| b.len())
    }

    /// Fires the cron scheduled at `time` and returns the Worker's log lines it printed,
    /// waiting until one contains `expect`.
    async fn fire(&self, time: u64, expect: &str) -> String {
        let from = self.log_len();
        let resp = self
            .client
            .get(format!(
                "{}/__scheduled?time={time}&cron=*/10+*+*+*+*",
                self.url
            ))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.text().await.unwrap();
        assert_eq!(status, 200, "/__scheduled: {body}");
        for _ in 0..100 {
            let all = std::fs::read(&self.log).unwrap_or_default();
            let new = String::from_utf8_lossy(&all[from.min(all.len())..]).to_string();
            if new.contains(expect) {
                println!("--- trigger at {time} ---\n{new}");
                return new;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let all = std::fs::read(&self.log).unwrap_or_default();
        panic!(
            "no {expect:?} in the Worker's log after the trigger at {time}:\n{}",
            String::from_utf8_lossy(&all[from.min(all.len())..])
        );
    }
}

/// Polls the log's `GET /checkpoint` until it covers `index`.
async fn covering(client: &reqwest::Client, base: &str, policy: &WitnessPolicy, index: u64) {
    for _ in 0..120 {
        let note = client
            .get(format!("{base}/checkpoint"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        if policy.open(&note).unwrap().checkpoint().size > index {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("no checkpoint covers {index}");
}

async fn add_entry(client: &reqwest::Client, base: &str, policy: &WitnessPolicy, what: &str) {
    let resp = client
        .post(format!("{base}/add-entry"))
        .header("authorization", format!("Bearer {}", env("SUBMIT_TOKEN")))
        .body(format!(
            "publisher worker e2e {what} {}",
            std::process::id()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "add-entry {what}");
    let index: u64 = resp.headers()["rpl-leaf-index"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    covering(client, base, policy, index).await;
}

/// `wrangler r2 object <args> --local` on the publisher's local state.
async fn r2(args: &[&str]) -> Vec<u8> {
    let out = tokio::process::Command::new(env("WRANGLER"))
        .args(["r2", "object"])
        .args(args)
        .args(["--local", "--persist-to", &env("PERSIST")])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "wrangler r2 object {args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// The state bucket's object for `name` (under the e2e's prefix).
fn object(name: &str) -> String {
    format!("{STATE_BUCKET}/{PREFIX_STATE}{name}")
}

/// Writes `bytes` to the state bucket's `name`.
async fn r2_put(dir: &std::path::Path, name: &str, bytes: &[u8]) {
    let file = dir.join(name);
    std::fs::write(&file, bytes).unwrap();
    r2(&["put", &object(name), "--file", file.to_str().unwrap()]).await;
}

/// Reads the state bucket's `name`.
async fn r2_get(dir: &std::path::Path, name: &str) -> Vec<u8> {
    let file = dir.join(format!("{name}.got"));
    r2(&["get", &object(name), "--file", file.to_str().unwrap()]).await;
    std::fs::read(&file).unwrap()
}

/// Deletes the safety latch (the operator's last step).
async fn delete_latch() {
    r2(&["delete", &object("stopped")]).await;
}

/// The mirror's head copy at the branch's tip, opened under the genesis.
fn mirrored_head(fake: &FakeGitHub, policy: &WitnessPolicy) -> CosignedCheckpoint {
    let r = fake.lock();
    let tip = r.tip(BRANCH);
    let copy = r.file_at(&tip, "checkpoint").expect("a head copy");
    let size = policy.open(&copy).unwrap().checkpoint().size;
    assert_eq!(
        r.file_at(&tip, &format!("checkpoints/{size:020}")).as_ref(),
        Some(&copy),
        "the copy is its entry"
    );
    policy.open(&copy).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs both Workers under `wrangler dev` (scripts/e2e.sh)"]
#[allow(clippy::too_many_lines)] // one scenario, step by step
async fn publisher_worker_end_to_end() {
    let base = env("BASE_URL").trim_end_matches('/').to_owned();
    let genesis =
        Genesis::from_bytes(&std::fs::read(env("RPL_PUBLISHER_GENESIS")).unwrap()).unwrap();
    let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
    let port: u16 = env("FAKE_PORT").parse().unwrap();
    let fake = FakeGitHub::start(port, BRANCH, &env("GITHUB_TOKEN"), Some(tsa_handler())).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let worker = Worker {
        url: env("PUB_URL").trim_end_matches('/').to_owned(),
        log: env("WRANGLER_LOG"),
        client: client.clone(),
    };
    let key = StateKey::from_secret(env("STATE_HMAC_KEY").as_bytes()).unwrap();
    let scratch = std::path::PathBuf::from(env("PERSIST")).join("e2e-objects");
    std::fs::create_dir_all(&scratch).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let today = u64::try_from(now.as_millis()).unwrap() / DAY_MS * DAY_MS;
    let at = |minutes: u64| today + 12 * HOUR_MS + minutes * MINUTE_MS;
    // A completed run's last line: the heartbeat's ping (after the audit's line).
    let done = "rpl-publisher-worker: heartbeat: pinged";
    let pings = || fake.lock().heartbeat_pings;
    let fails = || fake.lock().heartbeat_fails;

    // 1. The first trigger: an empty mirror (its commit becomes the verified one), the new
    //    entries sealed in one commit, the copy byte-identical to the new entry; then the
    //    rolling audit's first cycle, which on this small log completes in one step.
    add_entry(&client, &base, &policy, "first").await;
    let lines = worker.fire(at(0), done).await;
    assert!(lines.contains("rpl-publisher-worker: sealed: "), "{lines}");
    assert!(lines.contains("audit: cycle complete at size"), "{lines}");
    let first = mirrored_head(&fake, &policy);
    let (tip1, asked) = {
        let r = fake.lock();
        let tip = r.tip(BRANCH);
        assert_eq!(
            r.commits[&tip].2,
            format!("rpl-publisher: checkpoint {}", first.checkpoint().size)
        );
        (tip, r.tsa_requests)
    };
    assert_eq!(asked, 4, "one request per authority");
    assert_eq!(pings(), 1, "one heartbeat per completed run");

    // 2. A new entry, the next trigger: resumed from the R2 state, from the verified commit
    //    (the root tree listed once, never checkpoints/), one more commit on top of the first.
    add_entry(&client, &base, &policy, "second").await;
    let listings = fake.lock().count("GET", "/git/trees/");
    let lines = worker.fire(at(10), done).await;
    assert!(lines.contains("rpl-publisher-worker: sealed: "), "{lines}");
    assert!(lines.contains("scan state: resumed at size"), "{lines}");
    assert!(!lines.contains("full scan"), "{lines}");
    assert_eq!(
        fake.lock().count("GET", "/git/trees/"),
        listings + 1,
        "the root tree only"
    );
    let second = mirrored_head(&fake, &policy);
    assert!(second.checkpoint().size > first.checkpoint().size);
    {
        let r = fake.lock();
        let tip = r.tip(BRANCH);
        assert_eq!(r.commits[&tip].1, std::slice::from_ref(&tip1));
        assert_eq!(r.tsa_requests, asked + 4);
    }

    // 3. Nothing new: idle, nothing written; an idle run is a completed run, so it pings.
    let commits = fake.lock().commits.len();
    let lines = worker.fire(at(20), done).await;
    assert!(lines.contains("rpl-publisher-worker: idle: "), "{lines}");
    assert_eq!(fake.lock().commits.len(), commits);
    assert_eq!(pings(), 3);

    // 4. A forbidden commit: someone with the push token deletes the first entry. A safety
    //    stop, the latch set, nothing written, no authority asked.
    let first_path = format!("checkpoints/{:020}", first.checkpoint().size);
    let first_note = {
        let r = fake.lock();
        r.file_at(&r.tip(BRANCH), &first_path).unwrap()
    };
    let deleted = fake.lock().foreign_commit(BRANCH, &[(&first_path, None)]);
    add_entry(&client, &base, &policy, "third").await;
    let asked = fake.lock().tsa_requests;
    let lines = worker.fire(at(30), "SAFETY STOP").await;
    assert!(lines.contains("is removed"), "{lines}");
    assert!(
        lines.contains("The safety latch rpl-publisher/stopped is set"),
        "{lines}"
    );
    assert_eq!(fake.lock().tip(BRANCH), deleted, "nothing written");
    assert_eq!(fake.lock().tsa_requests, asked, "no authority asked");
    wait_for(&worker, "heartbeat: the safety stop was reported").await;
    assert_eq!(fails(), 1, "the safety stop reported to the outside check");

    //    The latch blocks the next trigger: no request to GitHub or an authority at all.
    let seen = fake.lock().seen.len();
    let lines = worker.fire(at(40), "STOPPED: the safety latch").await;
    assert!(lines.contains("is removed"), "{lines}");
    assert_eq!(fake.lock().seen.len(), seen, "no request to GitHub");
    assert_eq!(fake.lock().tsa_requests, asked);

    // 5. The runbook. Reverting the deletion and deleting the latch isn't enough: the forbidden
    //    commit stays in the history since the verified commit.
    let reverted = fake
        .lock()
        .foreign_commit(BRANCH, &[(&first_path, Some(&first_note))]);
    delete_latch().await;
    let lines = worker.fire(at(50), "SAFETY STOP").await;
    assert!(lines.contains("is removed"), "{lines}");
    //    After checking the mirror on a clone, the operator uploads the bootstrap's
    //    authenticated mirror-tip for the reverted tip, then deletes the latch: runs resume.
    let tip_object = seal_object(
        &key,
        &format!("{PREFIX_STATE}mirror-tip"),
        &MirrorTip {
            commit: reverted,
            head_size: Some(second.checkpoint().size),
        }
        .to_bytes(),
    );
    r2_put(&scratch, "mirror-tip", &tip_object).await;
    delete_latch().await;
    let lines = worker.fire(at(60), done).await;
    assert!(lines.contains("rpl-publisher-worker: sealed: "), "{lines}");
    assert!(!lines.contains("STOPPED"), "{lines}");
    assert_eq!(pings(), 4, "no ping for the three stopped runs in between");
    assert_eq!(
        fails(),
        2,
        "two safety stops (at 30 and 50), nothing for the latched run"
    );
    let third = mirrored_head(&fake, &policy);
    assert!(third.checkpoint().size > second.checkpoint().size);

    // 6. The R2 scan state rewritten by someone without STATE_HMAC_KEY (here: its payload
    //    re-tagged with another key): a safety stop before anything is sent.
    let good = r2_get(&scratch, "scan-state").await;
    let payload =
        rpl_publisher::worker_state::open_object(&key, &format!("{PREFIX_STATE}scan-state"), &good)
            .unwrap()
            .to_vec();
    let other = StateKey::new(b"TEST-ONLY-not-the-workers-key-0123456789").unwrap();
    r2_put(
        &scratch,
        "scan-state",
        &seal_object(&other, &format!("{PREFIX_STATE}scan-state"), &payload),
    )
    .await;
    add_entry(&client, &base, &policy, "fourth").await;
    let asked = fake.lock().tsa_requests;
    let lines = worker.fire(at(70), "SAFETY STOP").await;
    assert!(lines.contains("fails its authentication"), "{lines}");
    assert_eq!(fake.lock().tsa_requests, asked, "no authority asked");
    //    The object put back, the latch deleted: the next trigger resumes and seals.
    r2_put(&scratch, "scan-state", &good).await;
    delete_latch().await;
    let lines = worker.fire(at(80), done).await;
    assert!(lines.contains("rpl-publisher-worker: sealed: "), "{lines}");
    assert!(lines.contains("scan state: resumed at size"), "{lines}");
    assert!(mirrored_head(&fake, &policy).checkpoint().size > third.checkpoint().size);
    assert_eq!(pings(), 5, "no ping for the safety stop at 70");
    assert_eq!(fails(), 3, "the safety stop at 70 reported");
    assert_eq!(
        fake.lock().heartbeat_unexpected,
        0,
        "empty, credential-free requests"
    );
    let log = std::fs::read_to_string(env("WRANGLER_LOG")).unwrap();
    assert!(
        !log.contains("/hc/"),
        "the ping URL's path never in the Worker's log"
    );
}

/// Waits until the Worker's whole log contains `what` (a line logged after the one `fire`
/// waited for).
async fn wait_for(worker: &Worker, what: &str) {
    for _ in 0..100 {
        if std::fs::read_to_string(&worker.log)
            .unwrap_or_default()
            .contains(what)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no {what:?} in the Worker's log");
}

/// The first deployment (`crates/rpl-log-worker/scripts/e2e.sh`'s first phase): the log was
/// started by `POST /init` with `SUBMIT_TOKEN` unset and holds only the genesis. The first
/// trigger seals it (size 1) into the empty mirror in one commit, the head covering the seal
/// record (size 2); the next trigger is idle. The tip's files go to `$MIRROR_EXPORT`, where the
/// script runs `rpl-publisher check-mirror` over them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs both Workers under `wrangler dev`, the log fresh from POST /init (scripts/e2e.sh)"]
async fn publisher_worker_first_start() {
    let base = env("BASE_URL").trim_end_matches('/').to_owned();
    let genesis =
        Genesis::from_bytes(&std::fs::read(env("RPL_PUBLISHER_GENESIS")).unwrap()).unwrap();
    let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
    let port: u16 = env("FAKE_PORT").parse().unwrap();
    let fake = FakeGitHub::start(port, BRANCH, &env("GITHUB_TOKEN"), Some(tsa_handler())).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let worker = Worker {
        url: env("PUB_URL").trim_end_matches('/').to_owned(),
        log: env("WRANGLER_LOG"),
        client: client.clone(),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let today = u64::try_from(now.as_millis()).unwrap() / DAY_MS * DAY_MS;
    let at = |minutes: u64| today + 12 * HOUR_MS + minutes * MINUTE_MS;
    let done = "rpl-publisher-worker: heartbeat: pinged";

    // The log holds the genesis only.
    let note = client
        .get(format!("{base}/checkpoint"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(policy.open(&note).unwrap().checkpoint().size, 1);

    // The first trigger: the genesis sealed, the empty mirror's first commit.
    let commits = fake.lock().commits.len();
    let lines = worker.fire(at(0), done).await;
    assert!(lines.contains("rpl-publisher-worker: sealed: "), "{lines}");
    let head = mirrored_head(&fake, &policy);
    assert_eq!(
        head.checkpoint().size,
        2,
        "the head covers the genesis and the seal record"
    );
    let tip = {
        let r = fake.lock();
        assert_eq!(r.commits.len(), commits + 1, "one commit");
        let tip = r.tip(BRANCH);
        assert_eq!(r.commits[&tip].2, "rpl-publisher: checkpoint 2");
        assert_eq!(r.tsa_requests, 4, "one request per authority");
        tip
    };

    // Nothing new since (the seal record is the publisher's own): idle.
    let lines = worker.fire(at(10), done).await;
    assert!(lines.contains("rpl-publisher-worker: idle: "), "{lines}");
    assert_eq!(fake.lock().tip(BRANCH), tip, "nothing written");
    assert_eq!(
        fake.lock().heartbeat_pings,
        2,
        "one heartbeat per completed run"
    );

    // The mirror's files, for `rpl-publisher check-mirror`.
    let dir = std::path::PathBuf::from(env("MIRROR_EXPORT"));
    let r = fake.lock();
    let paths = r.paths(&tip);
    for path in &paths {
        let file = dir.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, r.file_at(&tip, path).unwrap()).unwrap();
    }
    println!(
        "first start: the genesis sealed, mirrored at size {} in one commit; {paths:?} exported",
        head.checkpoint().size
    );
}
