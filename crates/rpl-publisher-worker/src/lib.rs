#![doc = include_str!("../README.md")]

use std::sync::LazyLock;

use rpl_publisher::{OsEntropy, SecretToken, worker_state::StateKey};
use worker::{Env, ScheduleContext, ScheduledEvent, event};

mod config;
pub mod github;
pub mod heartbeat;
mod host;
pub mod run;

#[cfg(test)]
mod tests;

use github::{GitHubMirror, GitHubToken, Repo};
use host::{FetchHttp, WorkerClock};
use run::{Bucket, Level, Logger, Setup, Trigger};

/// The deployment's configuration, `config.<DEPLOY_ENV>.json`, embedded and validated by
/// `build.rs`.
static CONFIG: LazyLock<config::Config> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/config.json")))
        .expect("build.rs validated the config")
});

/// The deployment's genesis bytes (entry 0), embedded by `build.rs`.
static GENESIS_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/genesis.bin"));

/// The state bucket's binding (a dedicated R2 bucket, never the log's public tile bucket).
const STATE_BUCKET: &str = "publisher_state";

/// The sequencer's seal credential (`POST /seal`, `POST /seal/nudge`).
const SEAL_TOKEN: &str = "SEAL_TOKEN";

/// The mirror's push token (fine-grained, `contents: write` on the mirror repository only).
const GITHUB_TOKEN: &str = "GITHUB_TOKEN";

/// The key that authenticates the state objects (`run`): at least 32 bytes, for example
/// `openssl rand -hex 32`.
const STATE_HMAC_KEY: &str = "STATE_HMAC_KEY";

/// The state bucket, through the R2 binding.
struct R2Bucket(worker::Bucket);

impl Bucket for R2Bucket {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        let Some(object) = self.0.get(key).execute().await.map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        match object.body() {
            Some(body) => body.bytes().await.map(Some).map_err(|e| e.to_string()),
            None => Ok(Some(Vec::new())),
        }
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<(), String> {
        self.0
            .put(key, value.to_vec())
            .execute()
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Log lines to the Workers console (Workers Logs / Logpush), each prefixed with the Worker's
/// name, errors at `console.error`.
struct Console;

impl Logger for Console {
    fn log(&self, level: Level, message: &str) {
        match level {
            Level::Info => worker::console_log!("rpl-publisher-worker: {message}"),
            Level::Warn => worker::console_warn!("rpl-publisher-worker: {message}"),
            Level::Error => worker::console_error!("rpl-publisher-worker: {message}"),
        }
    }
}

/// A secret's value, or why it's missing (never the value).
fn secret(env: &Env, name: &str) -> Result<String, String> {
    env.secret(name)
        .map(|s| s.to_string())
        .map_err(|_| format!("the secret {name} is not set"))
}

/// The publisher's configuration, the mirror and the state key, from the embedded config and
/// the secrets.
fn setup(env: &Env, http: FetchHttp) -> Result<Setup<FetchHttp>, String> {
    // One trailing line ending is dropped, as `bootstrap-worker-state` drops it.
    let raw = zeroize::Zeroizing::new(secret(env, STATE_HMAC_KEY)?);
    let state_key =
        StateKey::from_secret(raw.as_bytes()).map_err(|e| format!("{STATE_HMAC_KEY}: {e}"))?;
    let seal = SecretToken::new(secret(env, SEAL_TOKEN)?).map_err(|e| e.to_string())?;
    let publisher = CONFIG
        .publisher(GENESIS_BYTES, seal)
        .map_err(|e| e.to_string())?;
    let token = GitHubToken::new(secret(env, GITHUB_TOKEN)?)?;
    let m = &CONFIG.mirror;
    let repo = Repo {
        api_base: m.api_base.clone(),
        owner: m.owner.clone(),
        repo: m.repo.clone(),
        branch: m.branch.clone(),
    };
    Ok(Setup {
        publisher,
        mirror: GitHubMirror::new(http, repo, token),
        state_key,
    })
}

/// The Cron Trigger (`*/10 * * * *`, `P_seal`): one run (see [`run`]).
#[event(scheduled)]
pub async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let log = Console;
    let bucket = match env.bucket(STATE_BUCKET) {
        Ok(b) => R2Bucket(b),
        Err(e) => {
            log.log(
                Level::Error,
                &format!("ALERT: the state bucket binding {STATE_BUCKET} is missing ({e})"),
            );
            return;
        }
    };
    let http = FetchHttp::new(CONFIG.fetch_backstop_ms());
    let ping_http = FetchHttp::new(heartbeat::TIMEOUT_MS);
    // A scheduled time is a whole number of ms since the epoch, well inside f64's exact range.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let scheduled_ms = event.schedule().max(0.0) as u64;
    let trigger = Trigger {
        config: &CONFIG,
        bucket: &bucket,
        http: &http,
        clock: &WorkerClock,
        entropy: &OsEntropy,
        log: &log,
        scheduled_ms,
    };
    let verdict = trigger.run(setup(&env, http)).await;
    // The outside heartbeat (`heartbeat`): a ping after a completed run, a `/fail` report
    // after a safety stop, nothing otherwise. The secret is optional.
    let ping_url = env
        .secret(heartbeat::PING_URL_SECRET)
        .ok()
        .map(|s| zeroize::Zeroizing::new(s.to_string()));
    heartbeat::after_run(
        &ping_http,
        ping_url.as_ref().map(|u| u.as_str()),
        CONFIG.test_only_fake_github,
        &verdict,
        &log,
    )
    .await;
}
