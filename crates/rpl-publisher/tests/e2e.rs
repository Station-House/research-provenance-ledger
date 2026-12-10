//! End-to-end: the `rpl-publisher` CLI seals a real `wrangler dev` sequencer, with TEST-ONLY
//! timestamp authorities served by a small local HTTP server in this test. Ignored by default.
//!
//! `crates/rpl-log-worker/scripts/e2e.sh` runs it after the Worker's own end-to-end test:
//!
//! ```sh
//! BASE_URL=http://localhost:8787 SUBMIT_TOKEN=... SEAL_TOKEN=... \
//!   RPL_PUBLISHER_GENESIS=<abs path to the dev genesis> \
//!   cargo test -p rpl-publisher --features native --test e2e -- --ignored --nocapture
//! ```
//!
//! The dev genesis must pin the TEST-ONLY fixture authorities (`rpl-ops dev-setup
//! --test-only-tsa-dir`, as the script runs it). Nothing here contacts a real authority: every
//! authority URL is this test's own loopback server.
//!
//! The floor recovery uses the Worker's **TEST-ONLY** hook (compiled only with its
//! `test-only-hooks` feature, which the `dev` environment's build enables, and on only with the
//! script's `.dev/config.json`, whose `test_only_hooks` is set, and a TEST-ONLY genesis): a
//! `POST /seal` with
//! `rpl-test-only-drop-seal-record: 1` moves the seal floor and drops the record, leaving the idle
//! log stuck at the floor, as a crash before the record's round would.
//!
//! **Failover** (SPEC D61): the script's dev genesis pins two log keys (`rpl-ops dev-setup
//! --test-only-standby-key`), the active key A first. `failover_1_before_the_switch` runs
//! against the Worker signing with A; the script then restarts `wrangler dev` on the same local
//! state with the standby key B as `LOG_SIGNING_KEY`, and `failover_2_after_the_switch` checks
//! that the log carries on under B: checkpoints and receipts of both keys verify, the
//! publisher's scan from genesis counts the seals of both eras without an alarm, and the mirror
//! extends. Then the script simulates a crash in the first round under B (the Worker's README,
//! "Runbook"): with wrangler stopped, it puts A's older checkpoint back as the local bucket's
//! `checkpoint`, so the Durable Object's copy is B's and the bucket's A's, and restarts;
//! `failover_3_stalled` checks that the sequencer refuses to load (every `add-entry` is `503`,
//! and the bucket's checkpoint stays A's). The script then runs the runbook's recovery
//! (`rpl-ops resign-checkpoint` with B over the bucket's checkpoint, put back) and restarts, and
//! `failover_4_after_the_recovery` checks that the log carries on under B, past phase 2's
//! checkpoint, and that a seal is mirrored on top of phase 2's with no alarm. Every phase keeps
//! its state in `RPL_FAILOVER_DIR`.

#![cfg(feature = "native")]

#[path = "../../rpl-tlog/tests/common/tsa.rs"]
mod tsa;

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    process::Output,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use rpl_publisher::{
    DirMirror, LogConfig, Mirror, Options, check_mirror,
    native::{ReqwestHttp, TokioClock},
};
use rpl_tlog::{
    Checkpoint, CosignedCheckpoint, Genesis, SealRequest, SealScanState, WitnessPolicy,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const PREFIX: &str = "test-only-tsa-";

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

/// A TEST-ONLY authority: answers `POST /<authority name>` with a token by that fixture
/// authority over the request's imprint, carrying its nonce, `genTime` now.
async fn serve_tsa(mut stream: TcpStream, requests: Arc<AtomicU32>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > 65_536 {
            return;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let path = head
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    let len: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .unwrap_or(0);
    while buf.len() < header_end + len {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    requests.fetch_add(1, Ordering::SeqCst);
    let cert = path
        .trim_start_matches('/')
        .strip_prefix(PREFIX)
        .unwrap_or_default()
        .to_owned();
    let response = match parse_request(&buf[header_end..header_end + len]) {
        Some((imprint, nonce)) if ["a", "b", "c", "d"].contains(&cert.as_str()) => {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let token = tsa::token_with(
                &cert,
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
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                resp.len()
            )
            .into_bytes();
            out.extend(resp);
            out
        }
        _ => b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    };
    let _ = stream.write_all(&response).await;
    let _ = stream.shutdown().await;
}

/// Runs the CLI with `args`, `SEAL_TOKEN` in its environment, off the async threads.
async fn cli(args: &[&str]) -> Output {
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let token = env("SEAL_TOKEN");
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_rpl-publisher"))
            .args(&args)
            .env("SEAL_TOKEN", token)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

fn show(what: &str, out: &Output) -> String {
    let s = format!(
        "{what}: {}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    println!("{s}");
    s
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_config(dir: &Path, base: &str, origin: &str, genesis: &str, tsa_port: u16) -> PathBuf {
    let mut toml = format!(
        "log_url = \"{base}\"\norigin = \"{origin}\"\ngenesis_file = \"{genesis}\"\n\
         mirror_dir = \"mirror\"\n\n[options]\npoll_interval_ms = 500\npoll_attempts = 120\n"
    );
    for c in ["a", "b", "c", "d"] {
        write!(
            toml,
            "\n[[authority]]\nname = \"{PREFIX}{c}\"\nurl = \"http://127.0.0.1:{tsa_port}/{PREFIX}{c}\"\n"
        )
        .unwrap();
    }
    let path = dir.join("publisher.toml");
    std::fs::write(&path, toml).unwrap();
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a running `wrangler dev` (crates/rpl-log-worker/scripts/e2e.sh)"]
async fn publisher_end_to_end() {
    let base = env("BASE_URL").trim_end_matches('/').to_owned();
    let genesis_path = env("RPL_PUBLISHER_GENESIS");
    let genesis = Genesis::from_bytes(&std::fs::read(&genesis_path).unwrap()).unwrap();
    let policy = WitnessPolicy::from_genesis(&genesis).unwrap();

    // The TEST-ONLY authorities, on an ephemeral loopback port.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tsa_port = listener.local_addr().unwrap().port();
    let requests = Arc::new(AtomicU32::new(0));
    let counter = Arc::clone(&requests);
    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(serve_tsa(stream, Arc::clone(&counter)));
        }
    });

    let tmp = TempDir(std::env::temp_dir().join(format!(
        "rpl-publisher-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    // The mirror's root must exist (a mistyped path is never a new mirror); the first run
    // creates checkpoints/ in it.
    std::fs::create_dir_all(tmp.0.join("mirror")).unwrap();
    let config = write_config(&tmp.0, &base, genesis.origin(), &genesis_path, tsa_port);
    let config = config.to_str().unwrap();

    // A new entry, so there is something to seal whatever the log's state.
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base}/add-entry"))
        .header("authorization", format!("Bearer {}", env("SUBMIT_TOKEN")))
        .body(format!("publisher e2e {}", std::process::id()))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status() == 200 || resp.status() == 503,
        "add-entry: {}",
        resp.status()
    );
    let entry_index: u64 = resp.headers()["rpl-leaf-index"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    // A 503 means sequenced but its receipt not yet readable: wait until the checkpoint covers
    // the entry, so the seal below includes it.
    covering(&client, &base, &policy, entry_index).await;

    // 1. A real seal: tokens from the local authorities, POST /seal, the record counted, the
    //    checkpoint mirrored.
    let out = cli(&["seal-once", "--config", config]).await;
    let text = show("seal-once", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("sealed: "), "{text}");
    let asked = requests.load(Ordering::SeqCst);
    assert_eq!(asked, 4, "one request per authority");

    // 2. The mirror: its head opens under the genesis, covers a counted seal that includes the
    //    new entry, and everything re-verifies against the log.
    let mirror = DirMirror::open(tmp.0.join("mirror")).unwrap();
    let head = policy
        .open(&mirror.head().await.unwrap().expect("a head"))
        .unwrap();
    let log = LogConfig::new(&base, genesis.origin(), genesis.as_bytes()).unwrap();
    let http = ReqwestHttp::new(Duration::from_secs(60)).unwrap();
    let report = check_mirror(&log, &Options::default(), &http, &mirror, &TokioClock)
        .await
        .unwrap();
    let last = report.seals.last().expect("a counted seal");
    assert!(
        last.checkpoint.size > entry_index,
        "the seal includes the new entry"
    );
    assert!(
        head.checkpoint().size > last.leaf_index,
        "the head covers its record"
    );
    assert_eq!(report.mirrored.last(), Some(head.checkpoint()));
    assert_eq!(last.authorities.len(), 4);
    println!(
        "sealed size {} (record {}), mirrored size {}, T_ckpt {:?}",
        last.checkpoint.size,
        last.leaf_index,
        head.checkpoint().size,
        last.t_ckpt_ms
    );

    // 3. The CLI's own check.
    let out = cli(&["check-mirror", "--config", config]).await;
    let text = show("check-mirror", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("mirror ok"), "{text}");

    // 4. A second run with no new entries is a no-op: no authority asked, nothing mirrored.
    let before = mirror.history().await.unwrap();
    let out = cli(&["seal-once", "--config", config]).await;
    let text = show("seal-once (again)", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("idle: "),
        "{text}"
    );
    assert_eq!(requests.load(Ordering::SeqCst), asked, "no authority asked");
    assert_eq!(mirror.history().await.unwrap(), before, "nothing written");

    // 5. Usage errors exit 1.
    let out = cli(&["seal-once"]).await;
    assert_eq!(out.status.code(), Some(1));

    // 6. A seal lost on the idle log (TEST-ONLY hook), then one run recovers: refused at the
    //    floor, one nudge, a seal of the larger tree, mirrored.
    recover_from_a_lost_seal(&client, &base, &policy, config, &mirror, &requests).await;

    // 7. A crash between the mirror's entry and its head copy: repaired by an idle run.
    repair_after_a_crash(&tmp.0.join("mirror"), config).await;

    // 8. A head copy no publish wrote: a safety alarm (exit 4) for both commands, never
    //    overwritten.
    refuse_a_foreign_head_copy(&tmp.0.join("mirror"), config).await;

    // 9. A saved scan state (--state): saved, resumed, another log's discarded, a tampered root
    //    a safety stop.
    resume_from_saved_state(&client, &base, &policy, config, &tmp.0).await;

    server.abort();
}

/// A crash between the mirror's entry and its head copy: `check-mirror` reports the stale copy
/// (exit 5); an idle run repairs it; `check-mirror` passes again.
async fn repair_after_a_crash(mirror_dir: &Path, config: &str) {
    std::fs::remove_file(mirror_dir.join("checkpoint")).unwrap();
    let out = cli(&["check-mirror", "--config", config]).await;
    let text = show("check-mirror (head copy missing)", &out);
    assert_eq!(out.status.code(), Some(5), "{text}");
    let out = cli(&["seal-once", "--config", config]).await;
    let text = show("seal-once (repair)", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("repaired: "), "{text}");
    assert!(text.contains("idle: "), "{text}");
    let out = cli(&["check-mirror", "--config", config]).await;
    let text = show("check-mirror (repaired)", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
}

/// A head copy that is byte-identical to no entry: `seal-once` and `check-mirror` both exit 4
/// and leave it in place; once it is put back (the largest entry), `check-mirror` passes.
async fn refuse_a_foreign_head_copy(mirror_dir: &Path, config: &str) {
    let head = mirror_dir.join("checkpoint");
    let good = std::fs::read(&head).unwrap();
    let mut foreign = good.clone();
    let n = foreign.len();
    foreign[n - 10] ^= 0x01;
    std::fs::write(&head, &foreign).unwrap();
    let out = cli(&["seal-once", "--config", config]).await;
    let text = show("seal-once (foreign head copy)", &out);
    assert_eq!(out.status.code(), Some(4), "{text}");
    assert_eq!(std::fs::read(&head).unwrap(), foreign, "never overwritten");
    let out = cli(&["check-mirror", "--config", config]).await;
    let text = show("check-mirror (foreign head copy)", &out);
    assert_eq!(out.status.code(), Some(4), "{text}");
    std::fs::write(&head, &good).unwrap();
    let out = cli(&["check-mirror", "--config", config]).await;
    let text = show("check-mirror (head copy put back)", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
}

/// Polls `GET /checkpoint` until it covers `index`.
async fn covering(
    client: &reqwest::Client,
    base: &str,
    policy: &WitnessPolicy,
    index: u64,
) -> CosignedCheckpoint {
    for _ in 0..120 {
        let cp = checkpoint(client, base, policy).await;
        if cp.checkpoint().size > index {
            return cp;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("no checkpoint covers {index}");
}

async fn checkpoint(
    client: &reqwest::Client,
    base: &str,
    policy: &WitnessPolicy,
) -> CosignedCheckpoint {
    let note = client
        .get(format!("{base}/checkpoint"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    policy.open(&note).expect("the checkpoint opens")
}

/// **TEST-ONLY.** A seal of `cp` whose record the Worker drops after moving its floor.
async fn lose_seal(client: &reqwest::Client, base: &str, cp: &Checkpoint) {
    let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let body = SealRequest {
        checkpoint: cp.clone(),
        tokens: ["a", "b", "c"]
            .iter()
            .map(|c| tsa::token(c, &imprint, secs))
            .collect(),
    }
    .to_bytes()
    .unwrap();
    let resp = client
        .post(format!("{base}/seal"))
        .header("authorization", format!("Bearer {}", env("SEAL_TOKEN")))
        .header("rpl-test-only-drop-seal-record", "1")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        503,
        "the TEST-ONLY hook dropped the record (built with the test-only-hooks feature and \
         .dev/config.json?)"
    );
}

async fn recover_from_a_lost_seal(
    client: &reqwest::Client,
    base: &str,
    policy: &WitnessPolicy,
    config: &str,
    mirror: &DirMirror,
    requests: &AtomicU32,
) {
    // A new entry to seal, then a seal of the whole (idle) log lost after the floor moved.
    let resp = client
        .post(format!("{base}/add-entry"))
        .header("authorization", format!("Bearer {}", env("SUBMIT_TOKEN")))
        .body(format!("publisher e2e lost seal {}", std::process::id()))
        .send()
        .await
        .unwrap();
    let entry_index: u64 = resp.headers()["rpl-leaf-index"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let stuck = covering(client, base, policy, entry_index)
        .await
        .checkpoint()
        .clone();
    lose_seal(client, base, &stuck).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        checkpoint(client, base, policy).await.checkpoint().size,
        stuck.size,
        "the log is idle at the floor"
    );

    let asked = requests.load(Ordering::SeqCst);
    let out = cli(&["seal-once", "--config", config]).await;
    let text = show("seal-once (stuck at the floor)", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains(&format!(
            "recovered: the seal of size {} was refused at the sequencer's seal floor {}; \
             nudged the idle log (nudge at {})",
            stuck.size, stuck.size, stuck.size
        )),
        "{text}"
    );
    assert!(text.contains("sealed: "), "{text}");
    assert_eq!(
        requests.load(Ordering::SeqCst),
        asked + 8,
        "tokens for S (refused), then for S'"
    );
    // The mirror covers the recovery's seal, which includes the entry.
    let log = LogConfig::new(
        base,
        policy.origin(),
        &std::fs::read(env("RPL_PUBLISHER_GENESIS")).unwrap(),
    )
    .unwrap();
    let http = ReqwestHttp::new(Duration::from_secs(60)).unwrap();
    let report = check_mirror(&log, &Options::default(), &http, mirror, &TokioClock)
        .await
        .unwrap();
    let last = report.seals.last().unwrap();
    assert_eq!(
        last.checkpoint.size,
        stuck.size + 1,
        "S' includes the nudge"
    );
    assert!(last.checkpoint.size > entry_index);
    let head = policy.open(&mirror.head().await.unwrap().unwrap()).unwrap();
    assert!(head.checkpoint().size > last.leaf_index);
    // And the next run is idle.
    let out = cli(&["seal-once", "--config", config]).await;
    let text = show("seal-once (after the recovery)", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("idle: "),
        "{text}"
    );
}

/// Adds an ordinary entry and waits until a checkpoint covers it.
async fn add_entry(client: &reqwest::Client, base: &str, policy: &WitnessPolicy, what: &str) {
    let resp = client
        .post(format!("{base}/add-entry"))
        .header("authorization", format!("Bearer {}", env("SUBMIT_TOKEN")))
        .body(format!("publisher e2e {what} {}", std::process::id()))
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

/// The saved state's bytes with line `i` replaced by `with`.
fn state_with_line(bytes: &[u8], i: usize, with: &str) -> Vec<u8> {
    let mut lines: Vec<String> = String::from_utf8(bytes.to_vec())
        .unwrap()
        .split_inclusive('\n')
        .map(str::to_owned)
        .collect();
    lines[i] = format!("{with}\n");
    lines.concat().into_bytes()
}

/// `seal-once --state`: the first run scans from leaf 0 and saves at the mirror's head, then at
/// `M`; the second resumes, reading
/// only the entries after the saved head; a state of another log is discarded (a full scan); a
/// tampered saved root is a safety stop (exit 4) that leaves the file as it was.
async fn resume_from_saved_state(
    client: &reqwest::Client,
    base: &str,
    policy: &WitnessPolicy,
    config: &str,
    dir: &Path,
) {
    let path = dir.join("scan-state");
    let state = path.to_str().unwrap();
    let saved = || SealScanState::from_bytes(&std::fs::read(&path).unwrap()).unwrap();

    add_entry(client, base, policy, "state 1").await;
    let out = cli(&["seal-once", "--config", config, "--state", state]).await;
    let text = show("seal-once --state (first)", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains("scan state: not used (nothing saved); full scan"),
        "{text}"
    );
    assert!(text.contains("sealed: "), "{text}");
    let first = saved();
    assert!(
        text.contains(&format!("scan state: saved at size {}", first.head().size)),
        "{text}"
    );
    assert_eq!(first.binding(), policy.binding());
    // Decision (a): saved only for checkpoints the mirror holds, first its head `H` (once the
    // scan reached it clean), then `M` once mirrored.
    assert_eq!(
        text.matches("scan state: saved at size").count(),
        2,
        "{text}"
    );

    add_entry(client, base, policy, "state 2").await;
    let log_size = checkpoint(client, base, policy).await.checkpoint().size;
    let out = cli(&["seal-once", "--config", config, "--state", state]).await;
    let text = show("seal-once --state (resumed)", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    let from = first.head().size;
    assert!(
        text.contains(&format!(
            "scan state: resumed at size {from}, read entries {from}..{log_size}"
        )),
        "{text}"
    );
    assert!(text.contains("sealed: "), "{text}");
    assert!(!text.contains("full scan"), "{text}");
    let second = saved();
    assert!(second.head().size > log_size, "the state is M's");
    assert!(second.counted_at().len() > first.counted_at().len());

    // Another log's state (its origin line changed): a full scan, then this log's state saved.
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, state_with_line(&good, 5, "other.example/log")).unwrap();
    let out = cli(&["seal-once", "--config", config, "--state", state]).await;
    let text = show("seal-once --state (another log's)", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains("scan state: not used (it is another log's); full scan"),
        "{text}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("idle: "),
        "{text}"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        good,
        "this log's state saved again"
    );

    // A tampered saved root: a safety stop, the file left as it was.
    let tampered = state_with_line(&good, 8, "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");
    std::fs::write(&path, &tampered).unwrap();
    let out = cli(&["seal-once", "--config", config, "--state", state]).await;
    let text = show("seal-once --state (tampered root)", &out);
    assert_eq!(out.status.code(), Some(4), "{text}");
    assert!(
        text.contains("doesn't extend the saved scan's head"),
        "{text}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), tampered);

    // Put back, an idle run resumes; check-mirror (never reading the state) passes.
    std::fs::write(&path, &good).unwrap();
    let out = cli(&["seal-once", "--config", config, "--state", state]).await;
    let text = show("seal-once --state (put back)", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("scan state: resumed at size"), "{text}");
    let out = cli(&["check-mirror", "--config", config]).await;
    let text = show("check-mirror (after the state runs)", &out);
    assert_eq!(out.status.code(), Some(0), "{text}");
}

/// The failover phases' shared setup: the two-key genesis, its policy, the TEST-ONLY
/// authorities on a fresh loopback port, and the persistent directory with the mirror.
struct Failover {
    base: String,
    genesis: Genesis,
    policy: WitnessPolicy,
    /// The signed-note key IDs of genesis log keys A (the first) and B (the standby).
    ids: [u32; 2],
    dir: PathBuf,
    config: String,
    client: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
}

impl Failover {
    async fn new() -> Self {
        let base = env("BASE_URL").trim_end_matches('/').to_owned();
        let genesis_path = env("RPL_PUBLISHER_GENESIS");
        let genesis = Genesis::from_bytes(&std::fs::read(&genesis_path).unwrap()).unwrap();
        let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
        let name = rpl_tlog::KeyName::new(genesis.origin().to_owned()).unwrap();
        let [a, b] = genesis.log_keys() else {
            panic!(
                "the failover needs a genesis with two log keys (rpl-ops dev-setup \
                 --test-only-standby-key), not {}",
                genesis.log_keys().len()
            );
        };
        let ids = [
            rpl_tlog::composite::note_key_id(&name, a),
            rpl_tlog::composite::note_key_id(&name, b),
        ];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tsa_port = listener.local_addr().unwrap().port();
        let counter = Arc::new(AtomicU32::new(0));
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(serve_tsa(stream, Arc::clone(&counter)));
            }
        });
        let dir = PathBuf::from(env("RPL_FAILOVER_DIR"));
        std::fs::create_dir_all(dir.join("mirror")).unwrap();
        let config = write_config(&dir, &base, genesis.origin(), &genesis_path, tsa_port)
            .to_str()
            .unwrap()
            .to_owned();
        Self {
            base,
            genesis,
            policy,
            ids,
            dir,
            config,
            client: reqwest::Client::new(),
            server,
        }
    }

    /// Which genesis log keys (0 = A, 1 = B) carry a signature line in `note`.
    fn signers(&self, note: &[u8]) -> Vec<usize> {
        let note = rpl_tlog::Note::from_bytes(note).unwrap();
        (0..2)
            .filter(|&i| {
                note.signatures()
                    .iter()
                    .any(|l| l.name().as_str() == self.genesis.origin() && l.id() == self.ids[i])
            })
            .collect()
    }

    /// Submits an entry: its leaf index and wire receipt (from the response, or by index after
    /// a `503`).
    async fn submit(&self, entry: String) -> (u64, Vec<u8>) {
        let resp = self
            .client
            .post(format!("{}/add-entry", self.base))
            .header("authorization", format!("Bearer {}", env("SUBMIT_TOKEN")))
            .body(entry)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let index: u64 = resp.headers()["rpl-leaf-index"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        match status.as_u16() {
            200 => (index, resp.bytes().await.unwrap().to_vec()),
            503 => (index, self.receipt_by_index(index).await),
            s => panic!("add-entry: {s}"),
        }
    }

    /// `GET /receipt/<index>`, retrying while it is `503`.
    async fn receipt_by_index(&self, index: u64) -> Vec<u8> {
        for _ in 0..120 {
            let resp = self
                .client
                .get(format!("{}/receipt/{index}", self.base))
                .send()
                .await
                .unwrap();
            match resp.status().as_u16() {
                200 => return resp.bytes().await.unwrap().to_vec(),
                503 => tokio::time::sleep(Duration::from_millis(500)).await,
                s => panic!("GET /receipt/{index}: {s}"),
            }
        }
        panic!("GET /receipt/{index}: still unavailable");
    }

    /// Submits three entries; each receipt opens under the genesis and its batch is signed by
    /// key `era` only. Returns them by leaf index.
    async fn entries(&self, era: usize, tag: &str) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        for i in 0..3 {
            let (index, wire) = self
                .submit(format!("failover {tag} {i} {}", std::process::id()))
                .await;
            let receipt = rpl_tlog::Receipt::from_wire(&wire, &self.policy)
                .unwrap_or_else(|e| panic!("receipt {index} ({tag}): {e}"));
            assert_eq!(receipt.leaf_index(), index);
            assert_eq!(self.signers(receipt.batch_note()), [era], "receipt {index}");
            out.push((index, wire));
        }
        out
    }

    /// Runs `seal-once` and expects a seal.
    async fn seal(&self, what: &str) {
        let out = cli(&["seal-once", "--config", &self.config]).await;
        let text = show(what, &out);
        assert_eq!(out.status.code(), Some(0), "{text}");
        assert!(text.contains("sealed: "), "{text}");
    }

    /// `check-mirror`, by the library and by the CLI: the scan from genesis raises no alarm
    /// (else it errs) and the mirror's history is consistent with the log.
    async fn check_mirror(&self) -> rpl_publisher::MirrorReport {
        let mirror = DirMirror::open(self.dir.join("mirror")).unwrap();
        let log =
            LogConfig::new(&self.base, self.genesis.origin(), self.genesis.as_bytes()).unwrap();
        let http = ReqwestHttp::new(Duration::from_secs(60)).unwrap();
        let report = check_mirror(&log, &Options::default(), &http, &mirror, &TokioClock)
            .await
            .unwrap();
        let out = cli(&["check-mirror", "--config", &self.config]).await;
        let text = show("check-mirror", &out);
        assert_eq!(out.status.code(), Some(0), "{text}");
        assert!(text.contains("mirror ok"), "{text}");
        report
    }

    fn save(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.dir.join(name), bytes).unwrap();
    }

    fn load(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.dir.join(name))
            .unwrap_or_else(|e| panic!("{name} (run failover_1_before_the_switch first): {e}"))
    }
}

/// Failover, phase 1: the Worker signs with genesis key A. Entries, their receipts and the
/// checkpoint are A's; a seal is mirrored. Saves what phase 2 re-checks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a running `wrangler dev` (crates/rpl-log-worker/scripts/e2e.sh)"]
async fn failover_1_before_the_switch() {
    let f = Failover::new().await;
    let receipts = f.entries(0, "A").await;
    let last = receipts.last().unwrap().0;
    let cp = covering(&f.client, &f.base, &f.policy, last).await;
    assert_eq!(f.signers(cp.note()), [0], "the checkpoint is A's");
    f.seal("seal-once (key A)").await;
    let report = f.check_mirror().await;
    let seal = report.seals.last().unwrap();
    assert!(seal.checkpoint.size > last, "A's seal covers A's entries");
    let mirror = DirMirror::open(f.dir.join("mirror")).unwrap();
    let head = mirror.head().await.unwrap().unwrap();
    assert_eq!(f.signers(&head), [0], "the mirrored head is A's");
    f.save("checkpoint-a", cp.note());
    f.save("seal-a", seal.leaf_index.to_string().as_bytes());
    f.save("history-a", &mirror.history().await.unwrap().concat());
    f.save(
        "history-a-len",
        mirror.history().await.unwrap().len().to_string().as_bytes(),
    );
    for (index, wire) in &receipts {
        f.save(&format!("receipt-a-{index}"), wire);
    }
    f.save(
        "receipts-a",
        receipts
            .iter()
            .map(|(i, _)| i.to_string())
            .collect::<Vec<_>>()
            .join(" ")
            .as_bytes(),
    );
    println!(
        "failover phase 1: entries {:?} under key A, sealed at leaf {}, mirrored size {}",
        receipts.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        seal.leaf_index,
        f.policy.open(&head).unwrap().checkpoint().size
    );
    f.server.abort();
}

/// Failover, phase 2: the Worker restarted on the same state with the standby key B as its
/// secret. Its checkpoints are now B's and extend A's; A's checkpoint and receipts still
/// verify (as saved, and as the Worker serves them again); new receipts are B's; a seal under B
/// is mirrored on top of A's; the scan from genesis counts the seals of both eras with no
/// alarm.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a running `wrangler dev` (crates/rpl-log-worker/scripts/e2e.sh)"]
async fn failover_2_after_the_switch() {
    let f = Failover::new().await;
    let checkpoint_a = f.policy.open(&f.load("checkpoint-a")).unwrap();
    assert_eq!(f.signers(checkpoint_a.note()), [0]);
    // The Worker's first round under B (an idle one too) signs with B.
    let mut cp = checkpoint(&f.client, &f.base, &f.policy).await;
    for _ in 0..120 {
        if f.signers(cp.note()) == [1] {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        cp = checkpoint(&f.client, &f.base, &f.policy).await;
    }
    assert_eq!(
        f.signers(cp.note()),
        [1],
        "the checkpoint is B's after the restart"
    );
    assert!(cp.checkpoint().size >= checkpoint_a.checkpoint().size);
    // A's receipts: as saved, and as the Worker serves them again.
    let indices: Vec<u64> = String::from_utf8(f.load("receipts-a"))
        .unwrap()
        .split(' ')
        .map(|i| i.parse().unwrap())
        .collect();
    for index in &indices {
        for wire in [
            f.load(&format!("receipt-a-{index}")),
            f.receipt_by_index(*index).await,
        ] {
            let receipt = rpl_tlog::Receipt::from_wire(&wire, &f.policy).unwrap();
            assert_eq!(receipt.leaf_index(), *index);
            assert_eq!(
                f.signers(receipt.batch_note()),
                [0],
                "receipt {index} is A's"
            );
        }
    }
    // New entries under B, then a seal.
    let receipts = f.entries(1, "B").await;
    let last = receipts.last().unwrap().0;
    let cp = covering(&f.client, &f.base, &f.policy, last).await;
    assert_eq!(f.signers(cp.note()), [1]);
    f.seal("seal-once (key B)").await;
    let report = f.check_mirror().await;
    // Both eras' seals count in the scan from genesis.
    let seal_a: u64 = String::from_utf8(f.load("seal-a"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        report.seals.iter().any(|s| s.leaf_index == seal_a),
        "A's seal still counts"
    );
    let seal_b = report.seals.last().unwrap();
    assert!(
        seal_b.leaf_index > seal_a && seal_b.checkpoint.size > last,
        "B's seal counts"
    );
    // The mirror extends: phase 1's history is a prefix, and the new head is B's.
    let mirror = DirMirror::open(f.dir.join("mirror")).unwrap();
    let history = mirror.history().await.unwrap();
    let len_a: usize = String::from_utf8(f.load("history-a-len"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(history.len() > len_a);
    assert_eq!(history[..len_a].concat(), f.load("history-a"));
    let head = mirror.head().await.unwrap().unwrap();
    assert_eq!(f.signers(&head), [1], "the new mirrored head is B's");
    assert_eq!(f.signers(&history[len_a - 1]), [0], "phase 1's head is A's");
    f.save("checkpoint-b", cp.note());
    f.save("history-b", &history.concat());
    f.save("history-b-len", history.len().to_string().as_bytes());
    f.save("seals-b", report.seals.len().to_string().as_bytes());
    println!(
        "failover phase 2: entries {:?} under key B, sealed at leaf {} (A's at {seal_a}), \
         mirrored size {}, {} counted seals",
        receipts.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        seal_b.leaf_index,
        f.policy.open(&head).unwrap().checkpoint().size,
        report.seals.len()
    );
    f.server.abort();
}

/// Failover, phase 3: the script put A's older checkpoint back as the bucket's `checkpoint`
/// while the Durable Object's copy is B's (a crash in the first round under B, simulated) and
/// restarted the Worker. The sequencer refuses to load: every `add-entry` fails with `503`
/// (no leaf index), and nothing is written to the bucket's checkpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a running `wrangler dev` (crates/rpl-log-worker/scripts/e2e.sh)"]
async fn failover_3_stalled() {
    let f = Failover::new().await;
    let checkpoint_a = f.load("checkpoint-a");
    let raw = async || {
        f.client
            .get(format!("{}/checkpoint", f.base))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap()
            .to_vec()
    };
    assert_eq!(
        raw().await,
        checkpoint_a,
        "the bucket's checkpoint is A's again"
    );
    for i in 0..3 {
        let resp = f
            .client
            .post(format!("{}/add-entry", f.base))
            .header("authorization", format!("Bearer {}", env("SUBMIT_TOKEN")))
            .body(format!("failover stalled {i} {}", std::process::id()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 503, "add-entry {i} while stalled");
        assert!(
            resp.headers().get("rpl-leaf-index").is_none(),
            "nothing is sequenced while stalled"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(
        raw().await,
        checkpoint_a,
        "nothing wrote the bucket's checkpoint"
    );
    println!(
        "failover phase 3: the sequencer refuses to load (the bucket's checkpoint is A's at size \
         {}, the Durable Object's is B's)",
        f.policy.open(&checkpoint_a).unwrap().checkpoint().size
    );
    f.server.abort();
}

/// Failover, phase 4: the script ran the runbook's recovery (the bucket's checkpoint re-signed
/// by B with `rpl-ops resign-checkpoint` and put back) and restarted the Worker. The sequencer
/// loads again (Azul replays the staged round and brings the bucket's checkpoint up to the
/// Durable Object's), new entries get B's receipts past phase 2's checkpoint, A's receipts are
/// still served, and a seal under B is mirrored on top of phase 2's with no alarm.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a running `wrangler dev` (crates/rpl-log-worker/scripts/e2e.sh)"]
async fn failover_4_after_the_recovery() {
    let f = Failover::new().await;
    let checkpoint_b = f.policy.open(&f.load("checkpoint-b")).unwrap();
    let receipts = f.entries(1, "recovered").await;
    let last = receipts.last().unwrap().0;
    assert!(
        last >= checkpoint_b.checkpoint().size,
        "past phase 2's tree"
    );
    let cp = covering(&f.client, &f.base, &f.policy, last).await;
    assert_eq!(f.signers(cp.note()), [1], "the checkpoint is B's");
    // A's receipts, as the Worker serves them again.
    let indices: Vec<u64> = String::from_utf8(f.load("receipts-a"))
        .unwrap()
        .split(' ')
        .map(|i| i.parse().unwrap())
        .collect();
    for index in indices {
        let wire = f.receipt_by_index(index).await;
        let receipt = rpl_tlog::Receipt::from_wire(&wire, &f.policy).unwrap();
        assert_eq!(
            f.signers(receipt.batch_note()),
            [0],
            "receipt {index} is A's"
        );
    }
    // A seal: its publisher proves the new checkpoint extends phase 2's mirrored head.
    f.seal("seal-once (after the recovery)").await;
    let report = f.check_mirror().await;
    let seals_b: usize = String::from_utf8(f.load("seals-b"))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(report.seals.len(), seals_b + 1, "one more counted seal");
    let mirror = DirMirror::open(f.dir.join("mirror")).unwrap();
    let history = mirror.history().await.unwrap();
    let len_b: usize = String::from_utf8(f.load("history-b-len"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(history.len() > len_b);
    assert_eq!(history[..len_b].concat(), f.load("history-b"));
    let head = mirror.head().await.unwrap().unwrap();
    assert_eq!(f.signers(&head), [1]);
    println!(
        "failover phase 4: recovered; entries {:?} under key B, sealed at leaf {}, mirrored size \
         {}, {} counted seals",
        receipts.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        report.seals.last().unwrap().leaf_index,
        f.policy.open(&head).unwrap().checkpoint().size,
        report.seals.len()
    );
    f.server.abort();
}
