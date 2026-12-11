//! The [`AlertState`] Durable Object and the webhook post.

// The `#[durable_object]` macro generates public methods without documentation.
#![allow(missing_docs)]

use core::{cell::RefCell, pin::pin, time::Duration};

use futures_util::future::{Either, select};
use wasm_bindgen::JsValue;
use worker::{
    AbortController, Date, Delay, DurableObject, Env, Fetch, Headers, Method, Request, RequestInit,
    RequestRedirect, Response, Result, State, console_error, durable_object,
};

use crate::{
    ENV_VAR, SLACK_TIMEOUT_MS, STATE_KEY, WEBHOOK_PREFIX_VAR, WEBHOOK_SECRET,
    classify::Observation,
    dedup::{self, Message},
    error_body, redact, slack, var,
};

/// The de-duplication state, one object per deployment: applies each observation and posts the
/// resulting message. The state is held in memory and written through to storage after every
/// change; each observation is applied without an `await` in between, so concurrent
/// observations never lose an update.
///
/// **Accepted edge case** (review nit 1): the object's input gate serialises storage
/// operations, not the outgoing `fetch` to Slack. While one request awaits its post (up to
/// [`SLACK_TIMEOUT_MS`]), another can apply its observation to the already updated state: for
/// example a clean run posting `CLEARED` before (or although) the `FIRING` it clears has been
/// delivered, or a failed post restoring a record another request updated meanwhile. With the
/// publisher's trigger every 10 minutes and a post bounded by 10 s, this needs two batches of
/// the same script within seconds; the worst outcome is one notice out of order or repeated.
#[durable_object]
pub struct AlertState {
    state: State,
    env: Env,
    cache: RefCell<Option<dedup::State>>,
}

impl DurableObject for AlertState {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            cache: RefCell::new(None),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let obs: Observation = match req.json().await {
            Ok(o) => o,
            Err(e) => return Response::error(format!("bad observation: {e}"), 400),
        };
        if self.cache.borrow().is_none() {
            let loaded = match self.state.storage().get::<String>(STATE_KEY).await {
                Ok(Some(s)) => serde_json::from_str(&s).unwrap_or_else(|e| {
                    console_error!("rpl-alert-worker: the saved state doesn't decode ({e}); reset");
                    dedup::State::default()
                }),
                Ok(None) => dedup::State::default(),
                Err(e) => return Response::error(format!("reading the state: {e}"), 500),
            };
            self.cache.borrow_mut().get_or_insert(loaded);
        }
        let now = Date::now().as_millis();
        let (message, snapshot) = {
            let mut cache = self.cache.borrow_mut();
            let st = cache.get_or_insert_with(dedup::State::default);
            (dedup::apply(st, &obs, now), st.clone())
        };
        self.save(&snapshot).await;
        if let Some(m) = message
            && let Err(e) = post(&self.env, &m).await
        {
            console_error!(
                "rpl-alert-worker: the Slack post failed ({e}); {} notice(s) not delivered, \
                 posted again at the next occurrence",
                m.notices.len()
            );
            let snapshot = {
                let mut cache = self.cache.borrow_mut();
                let st = cache.get_or_insert_with(dedup::State::default);
                dedup::post_failed(st, &m);
                st.clone()
            };
            self.save(&snapshot).await;
        }
        Response::ok("ok")
    }
}

impl AlertState {
    async fn save(&self, st: &dedup::State) {
        let json = match serde_json::to_string(st) {
            Ok(j) => j,
            Err(e) => {
                console_error!("rpl-alert-worker: the state doesn't encode: {e}");
                return;
            }
        };
        if let Err(e) = self.state.storage().put(STATE_KEY, json).await {
            console_error!("rpl-alert-worker: saving the state failed: {e}");
        }
    }
}

/// Posts `message` to the webhook, once, with a timeout.
async fn post(env: &Env, message: &Message) -> core::result::Result<(), String> {
    let url = env
        .secret(WEBHOOK_SECRET)
        .map(|s| s.to_string().trim().to_owned())
        .map_err(|_| format!("the secret {WEBHOOK_SECRET} is not set"))?;
    let prefix = var(env, WEBHOOK_PREFIX_VAR)
        .ok_or_else(|| format!("the variable {WEBHOOK_PREFIX_VAR} is not set"))?;
    if prefix.is_empty() || !url.starts_with(&prefix) {
        return Err(format!(
            "{WEBHOOK_SECRET} doesn't start with {WEBHOOK_PREFIX_VAR}; not posting"
        ));
    }
    let rpl_env = var(env, ENV_VAR).unwrap_or_else(|| "unknown environment".to_owned());
    let body = slack::payload(&rpl_env, message);
    let redact = |s: String| redact(&s, &url);
    let headers = Headers::new();
    headers
        .set("content-type", "application/json")
        .map_err(|e| redact(e.to_string()))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual)
        .with_body(Some(JsValue::from_str(&body)));
    let req = Request::new_with_init(&url, &init)
        .map_err(|_| "the webhook request couldn't be built".to_owned())?;
    let controller = AbortController::default();
    let signal = controller.signal();
    let send = pin!(async {
        let mut resp = Fetch::Request(req)
            .send_with_signal(&signal)
            .await
            .map_err(|e| redact(e.to_string()))?;
        let status = resp.status_code();
        if (200..300).contains(&status) {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        Err(format!(
            "Slack answered {status}: {}",
            error_body(&text, &url)
        ))
    });
    let timeout = pin!(Delay::from(Duration::from_millis(SLACK_TIMEOUT_MS)));
    match select(send, timeout).await {
        Either::Left((r, _)) => r,
        Either::Right(((), _)) => {
            controller.abort();
            Err(format!("no answer within {SLACK_TIMEOUT_MS} ms"))
        }
    }
}
