//! The Research Provenance Ledger's alerting **Tail Worker**: Cloudflare delivers the log
//! events of the sequencer (`rpl-log-worker`) and the seal publisher (`rpl-publisher-worker`)
//! to its `tail` handler; it forwards their alerts to a Slack incoming webhook, de-duplicated.
//!
//! - [`trace`] parses a batch of tail events (`TraceItem`s, as JSON);
//! - [`classify`] decides what pages and under which kind: every error-level line (which, for
//!   the publisher, is exactly its `ALERT`, `SAFETY STOP` and `STOPPED` lines), a tagged line at
//!   any level, every uncaught exception and every abnormal outcome;
//! - [`dedup`] decides which alerts become notices: the first occurrence, then at most once per
//!   [`dedup::ALERT_REPEAT_HOURS`] while it repeats, and `CLEARED` after a clean publisher run;
//! - [`slack`] builds the webhook's payload, escaping everything taken from a log line.
//!
//! # The Worker
//!
//! The `tail` handler parses and classifies the batch in memory and, only if the batch shows
//! an alert or a clean publisher run, sends the observation to the [`AlertState`] Durable
//! Object (one per deployment, named [`OBJECT_NAME`]), which applies [`dedup`] to its state and
//! posts the message, if any, to `SLACK_WEBHOOK_URL` (a Worker secret). Every other invocation
//! of the producers (the sequencer's alarm every `P_batch`, every read of a tile) costs one
//! Tail Worker invocation and no storage or network request.
//!
//! **Fail-safe.** A Tail Worker runs after the producer's invocation has finished and can't
//! affect it. Every error here (an unparsable batch, the Durable Object, Slack) is logged once
//! with `console.error` and dropped: nothing retries in a loop. A failed post marks its alerts
//! unposted, so the next occurrence posts again ([`dedup::unposted`]). The webhook's URL is a
//! credential: it is never logged, never in an error's text (an error from the runtime that
//! contains it is redacted), never followed through a redirect, and it must start with the
//! `WEBHOOK_PREFIX` variable (`https://hooks.slack.com/services/` in staging and production).
//! The Tail Worker's own errors don't page (it has no tail consumer); the independent
//! freshness check (`.github/workflows/rpl-freshness.yml`) is the backstop for an outage of
//! the Workers, the cron or this Worker.
//!
//! **Why Rust, and how the `tail` handler is exported.** workers-rs 0.8.5 (the workspace's
//! pinned `worker`) has no `#[event(tail)]`, but worker-build 0.8.5 exports every
//! `#[wasm_bindgen]` function of the crate as a method of the Worker's entrypoint class, so
//! [`tail`] is the `tail(events)` handler. That method gets no `env`; the handler reads it from
//! the Workers runtime's `import { env } from "cloudflare:workers"`.

pub mod classify;
pub mod dedup;
mod object;
pub mod slack;
pub mod trace;

pub use object::AlertState;

use wasm_bindgen::{JsCast as _, prelude::*};
use worker::{Env, Method, Request, RequestInit, console_error};

use crate::{classify::Producers, trace::TraceItem};

/// The Durable Object binding holding the de-duplication state.
pub const STATE_BINDING: &str = "ALERT_STATE";
/// The one [`AlertState`] object's name.
pub const OBJECT_NAME: &str = "alerts";
/// The secret holding the Slack incoming webhook's URL.
pub const WEBHOOK_SECRET: &str = "SLACK_WEBHOOK_URL";
/// The variable naming the environment in messages (`staging`, `production`).
pub const ENV_VAR: &str = "RPL_ENV";
/// The variable naming the seal publisher's script, whose clean runs clear its alerts.
pub const PUBLISHER_VAR: &str = "PUBLISHER_SCRIPT";
/// The variable listing the kinds that never page (`|`-separated, [`Producers::ignored`]).
pub const IGNORED_VAR: &str = "IGNORED_KINDS";
/// The variable every webhook URL must start with.
pub const WEBHOOK_PREFIX_VAR: &str = "WEBHOOK_PREFIX";
/// The most alerts one observation carries to the Durable Object.
pub const MAX_ALERTS_PER_BATCH: usize = 64;
/// The webhook request's timeout.
pub const SLACK_TIMEOUT_MS: u64 = 10_000;
/// The most bytes of Slack's error body quoted in a log line.
pub(crate) const MAX_ERROR_BODY: usize = 200;
/// The Durable Object's storage key.
pub(crate) const STATE_KEY: &str = "state";

#[wasm_bindgen(module = "cloudflare:workers")]
extern "C" {
    /// The Worker's bindings (`import { env } from "cloudflare:workers"`).
    #[wasm_bindgen(thread_local_v2, js_name = env)]
    static WORKER_ENV: JsValue;
}

/// The `tail` handler: one batch of the producers' trace items. Never throws.
#[wasm_bindgen]
pub async fn tail(events: JsValue) {
    let Ok(json) = js_sys::JSON::stringify(&events).map(String::from) else {
        console_error!("rpl-alert-worker: the tail events don't serialise; dropped");
        return;
    };
    let env: Env = WORKER_ENV.with(|e| e.clone().unchecked_into());
    if let Err(e) = handle(&env, json.as_bytes()).await {
        console_error!("rpl-alert-worker: {e}");
    }
}

/// Parses and classifies one batch (JSON) and hands what it shows to the state object.
///
/// # Errors
///
/// The batch doesn't parse, or the state object can't be reached or fails; the text never
/// holds the webhook's URL.
pub async fn handle(env: &Env, json: &[u8]) -> core::result::Result<(), String> {
    let items =
        TraceItem::parse_batch(json).map_err(|e| format!("the tail events don't parse: {e}"))?;
    let producers = Producers::new(
        &var(env, PUBLISHER_VAR).unwrap_or_default(),
        &var(env, IGNORED_VAR).unwrap_or_default(),
    );
    let mut obs = classify::observe(&items, &producers);
    if obs.is_empty() {
        return Ok(());
    }
    obs.alerts.truncate(MAX_ALERTS_PER_BATCH);
    let body = serde_json::to_string(&obs).map_err(|e| e.to_string())?;
    let stub = env
        .durable_object(STATE_BINDING)
        .and_then(|ns| ns.get_by_name(OBJECT_NAME))
        .map_err(|e| format!("the {STATE_BINDING} binding: {e}"))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_body(Some(JsValue::from_str(&body)));
    let req =
        Request::new_with_init("https://alert-state/observe", &init).map_err(|e| e.to_string())?;
    let resp = stub
        .fetch_with_request(req)
        .await
        .map_err(|e| format!("the state object: {e}"))?;
    if resp.status_code() == 200 {
        Ok(())
    } else {
        Err(format!("the state object answered {}", resp.status_code()))
    }
}

pub(crate) fn var(env: &Env, name: &str) -> Option<String> {
    env.var(name).ok().map(|v| v.to_string())
}

/// `text` with every occurrence of the webhook's URL, and of its path, replaced.
#[must_use]
pub fn redact(text: &str, url: &str) -> String {
    let mut out = text.to_owned();
    if !url.is_empty() {
        out = out.replace(url, "<redacted>");
    }
    if let Some(path) = url
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
        .filter(|p| p.len() > 1)
    {
        out = out.replace(path, "<redacted>");
    }
    out
}

/// At most `MAX_ERROR_BODY` (200) characters of an error body (Slack's answer) for a log line,
/// with the webhook's URL and its path redacted **before** it is cut, so a cut can never leave
/// a prefix of the secret that no longer matches.
#[must_use]
pub fn error_body(text: &str, url: &str) -> String {
    classify::clip(&redact(text.trim(), url), MAX_ERROR_BODY)
}

/// **TEST-ONLY** (`test-only-hooks`, the `dev` environment's build only): `POST /__test/tail`
/// runs a JSON array of recorded trace items through [`handle`], as the `tail` handler does.
///
/// # Errors
///
/// Reading the request's body; [`handle`]'s errors are answered as `500` with their text.
#[cfg(feature = "test-only-hooks")]
#[worker::event(fetch)]
pub async fn fetch(
    mut req: Request,
    env: Env,
    _ctx: worker::Context,
) -> worker::Result<worker::Response> {
    use worker::Response;
    if req.method() != Method::Post || req.path() != "/__test/tail" {
        return Response::error("not found", 404);
    }
    let body = req.bytes().await?;
    match handle(&env, &body).await {
        Ok(()) => Response::ok("handled"),
        Err(e) => Response::error(e, 500),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction() {
        let url = "https://hooks.slack.com/services/T0/B0/secret";
        assert_eq!(
            redact(&format!("fetch {url} failed"), url),
            "fetch <redacted> failed"
        );
        assert_eq!(
            redact("POST /services/T0/B0/secret: 404", url),
            "POST <redacted>: 404"
        );
        assert_eq!(redact("x", ""), "x");
        assert_eq!(redact("a / b", "https://h/"), "a / b");
    }

    /// Review m1: redacted before it is cut, so a URL straddling the cut leaves no prefix.
    #[test]
    fn an_error_body_is_redacted_before_it_is_cut() {
        let url = "https://hooks.slack.com/services/T0/B0/secret";
        for pad in 150..MAX_ERROR_BODY {
            let body = format!("{} {url} tail", "e".repeat(pad));
            let out = error_body(&body, url);
            assert!(out.chars().count() <= MAX_ERROR_BODY);
            assert!(!out.contains("/services/"), "{pad}: {out}");
            assert!(!out.contains("T0/B0"), "{pad}: {out}");
        }
        let path = "/services/T0/B0/secret";
        let out = error_body(&format!("{}{path}", "e".repeat(185)), url);
        assert!(!out.contains("/services/T0"), "{out}");
    }
}
