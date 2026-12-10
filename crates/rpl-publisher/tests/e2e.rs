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
use rpl_tlog::{Genesis, WitnessPolicy};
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
    std::fs::create_dir_all(&tmp.0).unwrap();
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

    server.abort();
}
