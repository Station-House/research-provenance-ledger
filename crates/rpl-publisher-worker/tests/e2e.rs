//! End-to-end: the publisher Worker under `wrangler dev --test-scheduled`, sealing a real
//! `wrangler dev` sequencer into a fake GitHub, with TEST-ONLY timestamp authorities. Ignored by
//! default; `scripts/e2e.sh` runs it (and `crates/rpl-log-worker/scripts/e2e.sh` runs that, with
//! the sequencer up):
//!
//! ```sh
//! BASE_URL=http://localhost:8787 SUBMIT_TOKEN=... PUB_URL=http://localhost:8788 FAKE_PORT=8789 \
//!   GITHUB_TOKEN=... RPL_PUBLISHER_GENESIS=<abs path> WRANGLER_LOG=<the Worker's log> \
//!   WRANGLER=<wrangler> PERSIST=<its --persist-to> \
//!   cargo test -p rpl-publisher-worker --test e2e -- --ignored --nocapture
//! ```
//!
//! This test serves, on `127.0.0.1:$FAKE_PORT`, the fake GitHub (`tests/common/fake_github.rs`)
//! and the TEST-ONLY authorities (`POST /tsa/test-only-tsa-<x>`, tokens by `rpl-tlog`'s fixture
//! keys), which the Worker's build-time config (`scripts/e2e.sh`'s `.dev/config.json`) names.
//! Nothing here contacts a real GitHub or a real authority.
//!
//! It fires the cron through `/__scheduled?time=<ms>`, with scheduled times on today's UTC
//! date after 03:00, so the first trigger is the day's forced full rescan and the later ones
//! aren't, and checks: a seal lands in the fake mirror as one commit; the second trigger resumes
//! from the R2 state and lists nothing; a tampered head copy is a safety stop that sets the
//! latch; the latch blocks the next trigger entirely (no request to GitHub or an authority);
//! and, once the copy is put back and the latch deleted (`wrangler r2 object delete --local`),
//! runs resume.

#![cfg(not(target_arch = "wasm32"))]

#[path = "../../rpl-tlog/tests/common/tsa.rs"]
mod tsa;

#[path = "common/fake_github.rs"]
mod fake_github;

use std::{sync::Arc, time::Duration};

use fake_github::{FakeGitHub, TsaHandler};
use rpl_tlog::{CosignedCheckpoint, Genesis, WitnessPolicy};

const PREFIX: &str = "test-only-tsa-";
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
    let index: u64 = resp.headers()["rpl-leaf-index"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    covering(client, base, policy, index).await;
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
async fn publisher_worker_end_to_end() {
    let base = env("BASE_URL").trim_end_matches('/').to_owned();
    let genesis =
        Genesis::from_bytes(&std::fs::read(env("RPL_PUBLISHER_GENESIS")).unwrap()).unwrap();
    let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
    let port: u16 = env("FAKE_PORT").parse().unwrap();
    let fake = FakeGitHub::start(port, BRANCH, &env("GITHUB_TOKEN"), Some(tsa_handler())).await;
    let client = reqwest::Client::new();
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

    // 1. The first trigger: the day's forced full rescan (nothing saved yet), which catches the
    //    empty mirror up and seals the new entry: one commit, the copy byte-identical to the
    //    new entry.
    add_entry(&client, &base, &policy, "first").await;
    let lines = worker.fire(at(0), "rpl-publisher-worker: sealed: ").await;
    assert!(lines.contains("the daily forced full rescan"), "{lines}");
    assert!(lines.contains("passed its audit"), "{lines}");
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

    // 2. A new entry, the next trigger: resumed from the R2 state, at the trusted commit (no
    //    listing of checkpoints/), one more commit on top of the first.
    add_entry(&client, &base, &policy, "second").await;
    let listings = fake.lock().count("GET", "/git/trees/");
    let lines = worker.fire(at(10), "rpl-publisher-worker: sealed: ").await;
    assert!(lines.contains("scan state: resumed at size"), "{lines}");
    assert!(!lines.contains("full scan"), "{lines}");
    assert_eq!(
        fake.lock().count("GET", "/git/trees/"),
        listings,
        "no listing"
    );
    let second = mirrored_head(&fake, &policy);
    assert!(second.checkpoint().size > first.checkpoint().size);
    {
        let r = fake.lock();
        let tip = r.tip(BRANCH);
        assert_eq!(r.commits[&tip].1, std::slice::from_ref(&tip1));
        assert_eq!(r.tsa_requests, asked + 4);
    }

    // 3. Nothing new: idle, nothing written.
    let commits = fake.lock().commits.len();
    worker.fire(at(20), "rpl-publisher-worker: idle: ").await;
    assert_eq!(fake.lock().commits.len(), commits);

    // 4. The mirror's head copy is tampered with: a safety stop, the latch set, the copy left.
    let tip = fake.lock().tip(BRANCH);
    let good = fake.lock().file_at(&tip, "checkpoint").unwrap();
    let mut forged = good.clone();
    let n = forged.len();
    forged[n - 10] ^= 1;
    let tampered = fake
        .lock()
        .foreign_commit(BRANCH, &[("checkpoint", Some(&forged))]);
    add_entry(&client, &base, &policy, "third").await;
    let asked = fake.lock().tsa_requests;
    let lines = worker.fire(at(30), "SAFETY STOP").await;
    assert!(
        lines.contains("The safety latch rpl-publisher/stopped is set"),
        "{lines}"
    );
    assert_eq!(fake.lock().tip(BRANCH), tampered, "never overwritten");
    assert_eq!(fake.lock().tsa_requests, asked, "no authority asked");

    // 5. The latch blocks the next trigger: no request to GitHub or an authority at all.
    let seen = fake.lock().seen.len();
    let lines = worker.fire(at(40), "STOPPED: the safety latch").await;
    assert!(lines.contains("published head"), "{lines}");
    assert_eq!(fake.lock().seen.len(), seen, "no request to GitHub");
    assert_eq!(fake.lock().tsa_requests, asked);

    // 6. The operator puts the copy back and deletes the latch: the next trigger seals the entry
    //    that waited.
    fake.lock()
        .foreign_commit(BRANCH, &[("checkpoint", Some(&good))]);
    let out = tokio::process::Command::new(env("WRANGLER"))
        .args([
            "r2",
            "object",
            "delete",
            "rpl-dev-local-publisher-state/rpl-publisher/stopped",
            "--local",
            "--persist-to",
            &env("PERSIST"),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "wrangler r2 object delete: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let lines = worker.fire(at(50), "rpl-publisher-worker: sealed: ").await;
    assert!(!lines.contains("STOPPED"), "{lines}");
    assert!(mirrored_head(&fake, &policy).checkpoint().size > second.checkpoint().size);
}
