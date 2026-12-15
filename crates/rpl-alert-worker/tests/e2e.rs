//! End-to-end: the alert Worker under `wrangler dev` (Miniflare, local only), as the tail
//! consumer of a TEST-ONLY producer (`tests/e2e-producer`), posting to a fake Slack webhook this
//! test serves on loopback. Ignored by default; `scripts/e2e.sh` runs it:
//!
//! ```sh
//! PRODUCER_URL=http://127.0.0.1:8866 FAKE_PORT=8867 WEBHOOK_PATH=/services/... \
//!   WRANGLER_LOG=<wrangler's output> cargo test -p rpl-alert-worker --test e2e -- --ignored
//! ```
//!
//! It checks, through the **real `tail` handler** (Cloudflare's tail delivery as Miniflare
//! simulates it):
//!
//! 1. an `ALERT` line posts one `FIRING` message to the webhook's exact path;
//! 2. the same alert again posts nothing (de-duplicated by the Durable Object), nor does a line
//!    of an ignored kind (`IGNORED_KINDS`);
//! 3. a line holding `<!channel>` and a link is escaped;
//! 4. an uncaught exception posts the exception and the abnormal outcome;
//!
//! and through the TEST-ONLY hook (`POST /__test/tail`, the same `handle` as the `tail`
//! handler), with the deployed-shape fixtures (`tests/fixtures`) Miniflare can't produce:
//!
//! 5. ordinary traffic posts nothing; the publisher's failing run posts `FIRING`, its repeat
//!    nothing, and a clean run `CLEARED`;
//! 6. a webhook answering `500`: the Worker logs the failure (without the URL), and the next
//!    occurrence posts the alert again;
//! 7. the webhook's URL (its secret path) never appears in the Worker's output.
//!
//! Nothing here contacts Slack or Cloudflare.

#![cfg(not(target_arch = "wasm32"))]

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// What the fake webhook received: (path, JSON body).
type Posts = Arc<Mutex<Vec<(String, Value)>>>;

struct FakeWebhook {
    posts: Posts,
    status: Arc<AtomicU16>,
}

impl FakeWebhook {
    async fn start(port: u16) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let posts: Posts = Arc::default();
        let status = Arc::new(AtomicU16::new(200));
        let (p, s) = (posts.clone(), status.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(serve(stream, p.clone(), s.clone()));
            }
        });
        Self { posts, status }
    }

    fn count(&self) -> usize {
        self.posts.lock().unwrap().len()
    }

    fn text(&self, i: usize) -> String {
        let posts = self.posts.lock().unwrap();
        posts[i].1["text"].as_str().unwrap().to_owned()
    }

    /// Waits until at least `n` posts have arrived (at most 20 s).
    async fn wait_for(&self, n: usize) {
        for _ in 0..200 {
            if self.count() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("expected {n} posts, got {}", self.count());
    }

    /// Asserts that no post beyond `n` arrives within 3 s.
    async fn quiet(&self, n: usize) {
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(self.count(), n, "an unexpected post");
    }
}

/// One HTTP/1.1 request: records it and answers with the current status, as Slack does (`ok`).
async fn serve(mut stream: TcpStream, posts: Posts, status: Arc<AtomicU16>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let (head_end, len) = loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break (i + 4, len);
        }
    };
    while buf.len() < head_end + len {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let path = head
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    let body = serde_json::from_slice(&buf[head_end..]).unwrap_or(Value::Null);
    posts.lock().unwrap().push((path, body));
    let code = status.load(Ordering::SeqCst);
    let text = if code == 200 { "ok" } else { "no_service" };
    let resp = format!(
        "HTTP/1.1 {code} X\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: \
         close\r\n\r\n{text}",
        text.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set (run scripts/e2e.sh)"))
}

struct Producer {
    url: String,
    http: reqwest::Client,
}

impl Producer {
    async fn post(&self, path: &str, body: String) {
        let resp = self
            .http
            .post(format!("{}{path}", self.url))
            .body(body)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{path}: {}", resp.status());
    }

    /// Logs `text` at error level in a request of the producer.
    async fn error_line(&self, text: &str) {
        let body = serde_json::json!([{"level": "error", "text": text}]).to_string();
        self.post("/emit", body).await;
    }

    /// Feeds a fixture through the alert Worker's TEST-ONLY hook.
    async fn fixture(&self, name: &str) {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        self.post("/__test/tail", std::fs::read_to_string(path).unwrap())
            .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs wrangler dev: run scripts/e2e.sh"]
#[allow(clippy::too_many_lines)] // one scenario, step by step
async fn alerts_end_to_end() {
    let fake = FakeWebhook::start(env("FAKE_PORT").parse().unwrap()).await;
    let webhook_path = env("WEBHOOK_PATH");
    let p = Producer {
        url: env("PRODUCER_URL"),
        http: reqwest::Client::new(),
    };

    // 1. The real tail path: an ALERT line.
    p.error_line(
        "rpl-publisher-worker: ALERT: 3 consecutive failed runs (alert at 3): receipted entries \
         stay unsealed and can pass P_mmd. Last: e2e",
    )
    .await;
    fake.wait_for(1).await;
    assert_eq!(fake.posts.lock().unwrap()[0].0, webhook_path);
    let t = fake.text(0);
    assert!(t.starts_with("[RPL dev] 1 alert\n\n*FIRING* "), "{t}");
    assert!(
        t.contains("(POST /emit): `ALERT: # consecutive failed runs`"),
        "{t}"
    );
    assert!(
        t.contains("> rpl-publisher-worker: ALERT: 3 consecutive"),
        "{t}"
    );

    // 2. Its repeat is de-duplicated.
    p.error_line(
        "rpl-publisher-worker: ALERT: 4 consecutive failed runs (alert at 3): receipted entries \
         stay unsealed and can pass P_mmd. Last: e2e",
    )
    .await;
    fake.quiet(1).await;
    // An ignored kind (the dev environment's IGNORED_KINDS, as production's) posts nothing.
    p.error_line("dev: SUBMIT_TOKEN is unset: refusing every request it gates")
        .await;
    fake.quiet(1).await;
    p.error_line(
        "dev: writer token is unset (WRITER_TOKEN_PLATFORM, writer platform): refusing that \
         writer's records",
    )
    .await;
    fake.quiet(1).await;

    // 3. Mentions and links are escaped.
    p.error_line("e2e <!channel> see <https://example.invalid|here> & more")
        .await;
    fake.wait_for(2).await;
    let t = fake.text(1);
    assert!(!t.contains("<!channel>") && !t.contains("<https"), "{t}");
    assert!(
        t.contains("&lt;!channel&gt; see &lt;https://example.invalid|here&gt; &amp; more"),
        "{t}"
    );

    // 4. An uncaught exception in a Cron Trigger run.
    p.post(
        "/next-run",
        serde_json::json!([{"throw": "boom"}]).to_string(),
    )
    .await;
    let resp = p
        .http
        .get(format!("{}/__scheduled?cron=*/10+*+*+*+*", p.url))
        .send()
        .await
        .unwrap();
    assert!(!resp.status().is_success());
    fake.wait_for(3).await;
    let t = fake.text(2);
    assert!(t.contains("`uncaught exception Error: boom`"), "{t}");
    assert!(t.contains("`outcome exception`"), "{t}");

    // 5. Deployed-shape fixtures through the TEST-ONLY hook.
    p.fixture("idle-traffic.json").await;
    fake.quiet(3).await;
    p.fixture("publisher-failing-run.json").await;
    fake.wait_for(4).await;
    let t = fake.text(3);
    assert!(
        t.contains("*FIRING* rpl-publisher (scheduled): `ALERT: # consecutive failed runs`"),
        "{t}"
    );
    p.fixture("publisher-failing-run-again.json").await;
    p.fixture("publisher-warning-run.json").await;
    fake.quiet(4).await;
    p.fixture("publisher-clean-run.json").await;
    fake.wait_for(5).await;
    let t = fake.text(4);
    assert!(
        t.starts_with("[RPL dev] 1 cleared\n\n*CLEARED* rpl-publisher"),
        "{t}"
    );
    assert!(t.contains("2 occurrences"), "{t}");

    // 6. Slack down: logged, not retried in a loop; the next occurrence posts again.
    fake.status.store(500, Ordering::SeqCst);
    p.error_line("alert-e2e: slack is down").await;
    fake.wait_for(6).await;
    fake.quiet(6).await;
    let log = std::fs::read_to_string(env("WRANGLER_LOG")).unwrap();
    assert!(
        log.contains("the Slack post failed (Slack answered 500: no_service)"),
        "the failure isn't logged"
    );
    fake.status.store(200, Ordering::SeqCst);
    p.error_line("alert-e2e: slack is down").await;
    fake.wait_for(7).await;
    let t = fake.text(6);
    assert!(t.contains("`slack is down`"), "{t}");
    assert!(t.contains(", 2 times"), "{t}");

    // 7. The webhook's secret path never reaches the Worker's output.
    let log = std::fs::read_to_string(env("WRANGLER_LOG")).unwrap();
    let token = webhook_path.rsplit('/').next().unwrap();
    assert!(token.len() >= 16);
    assert!(
        !log.contains(token),
        "the webhook's secret appears in the log"
    );
    assert!(
        fake.posts
            .lock()
            .unwrap()
            .iter()
            .all(|(p, _)| *p == webhook_path)
    );
}
