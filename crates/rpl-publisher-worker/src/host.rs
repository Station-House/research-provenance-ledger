//! The Workers host's I/O for `rpl-publisher`'s core: HTTP through `fetch` ([`FetchHttp`],
//! both `rpl_publisher::Http` and the mirror's [`GitHubHttp`]) and time through `Date.now()`
//! and `setTimeout` ([`WorkerClock`]). Randomness is `rpl_publisher::OsEntropy`: `getrandom`'s
//! `wasm_js` backend, `crypto.getRandomValues`, as in the rest of the workspace.

use core::{pin::pin, time::Duration};

use futures_util::{
    StreamExt as _,
    future::{Either, select},
};
use rpl_publisher::{Clock, Http, HttpError, HttpResponse};
use worker::{
    AbortController, Delay, Fetch, Headers, Request, RequestInit, RequestRedirect,
    js_sys::Uint8Array,
};

use crate::github::{GitHubHttp, Method};

/// HTTP through the Workers runtime's `fetch`: never follows a redirect (`redirect: "manual"`, so
/// a `3xx` comes back as is and no credential travels to another origin), refuses a body over
/// the caller's cap as soon as its announced length or the bytes read exceed it, and aborts any
/// request still open after the backstop timeout (the core applies its own, shorter, timeouts).
/// A request is also aborted, with its response stream, whenever it ends without a complete
/// response: a body over the cap, a transport error, or the caller dropping the future (the
/// core's own timeout), so no connection slot is left held. Errors never carry a header, and
/// every `Authorization` value sent (the whole value, and the credential after `Bearer `) is
/// replaced by `<redacted>` in any error text the runtime returns.
#[derive(Clone, Copy, Debug)]
pub struct FetchHttp {
    backstop_ms: u64,
}

impl FetchHttp {
    /// With `backstop_ms` per request.
    #[must_use]
    pub fn new(backstop_ms: u64) -> Self {
        Self { backstop_ms }
    }

    async fn fetch(
        &self,
        method: worker::Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        max_len: usize,
    ) -> Result<HttpResponse, HttpError> {
        let h = Headers::new();
        for (k, v) in headers {
            h.set(k, v)
                .map_err(|_| HttpError::Transport("invalid header".into()))?;
        }
        let mut init = RequestInit::new();
        init.with_method(method)
            .with_headers(h)
            .with_redirect(RequestRedirect::Manual);
        if let Some(b) = body {
            init.with_body(Some(Uint8Array::from(b).into()));
        }
        let secrets = authorization_values(headers);
        let redact = |e: HttpError| redact(e, &secrets);
        let request = Request::new_with_init(url, &init)
            .map_err(|e| redact(HttpError::Transport(format!("request: {e}"))))?;
        // Aborted on every way out but a complete response (dropped with the future, too).
        let mut guard = AbortOnDrop(Some(AbortController::default()));
        let signal = guard.signal();
        let exchange = pin!(async {
            let mut resp = Fetch::Request(request)
                .send_with_signal(&signal)
                .await
                .map_err(|e| HttpError::Transport(e.to_string()))?;
            read(&mut resp, max_len).await
        });
        let backstop = pin!(Delay::from(Duration::from_millis(self.backstop_ms)));
        match select(exchange, backstop).await {
            Either::Left((Ok(resp), _)) => {
                guard.disarm();
                Ok(resp)
            }
            Either::Left((Err(e), _)) => Err(redact(e)),
            Either::Right(((), _)) => Err(HttpError::Timeout),
        }
    }
}

/// An `AbortController` that aborts its request when dropped, unless disarmed after a complete
/// response.
struct AbortOnDrop(Option<AbortController>);

impl AbortOnDrop {
    fn signal(&self) -> worker::AbortSignal {
        self.0
            .as_ref()
            .map_or_else(worker::AbortSignal::abort, AbortController::signal)
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            c.abort();
        }
    }
}

/// The `Authorization` values among `headers`: each whole value and, for `Bearer <token>`, the
/// token alone.
pub(crate) fn authorization_values(headers: &[(&str, &str)]) -> Vec<String> {
    let mut out = Vec::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("authorization") && !value.is_empty() {
            out.push((*value).to_owned());
            if let Some((_, token)) = value.split_once(' ')
                && !token.trim().is_empty()
            {
                out.push(token.trim().to_owned());
            }
        }
    }
    out
}

/// `e` with every one of `secrets` replaced by `<redacted>` in its text.
pub(crate) fn redact(e: HttpError, secrets: &[String]) -> HttpError {
    match e {
        HttpError::Transport(mut s) => {
            for secret in secrets {
                s = s.replace(secret.as_str(), "<redacted>");
            }
            HttpError::Transport(s)
        }
        other => other,
    }
}

/// The response's status, headers and body, reading at most `max_len` body bytes.
async fn read(resp: &mut worker::Response, max_len: usize) -> Result<HttpResponse, HttpError> {
    let status = resp.status_code();
    let headers: Vec<(String, String)> = resp
        .headers()
        .entries()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect();
    let announced = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.trim().parse::<u64>().ok());
    if announced.is_some_and(|n| usize::try_from(n).map_or(true, |n| n > max_len)) {
        return Err(HttpError::TooLarge { max: max_len });
    }
    let mut body = Vec::new();
    // A response without a body (`204`, `304`) has no stream.
    if let Ok(mut stream) = resp.stream() {
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| HttpError::Transport(e.to_string()))?;
            if body.len().saturating_add(chunk.len()) > max_len {
                return Err(HttpError::TooLarge { max: max_len });
            }
            body.extend_from_slice(&chunk);
        }
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

impl Http for FetchHttp {
    async fn get(&self, url: &str, max_len: usize) -> Result<HttpResponse, HttpError> {
        self.fetch(worker::Method::Get, url, &[], None, max_len)
            .await
    }

    async fn post(
        &self,
        url: &str,
        content_type: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        max_len: usize,
    ) -> Result<HttpResponse, HttpError> {
        let mut all = Vec::with_capacity(headers.len() + 1);
        all.push(("content-type", content_type));
        all.extend_from_slice(headers);
        self.fetch(worker::Method::Post, url, &all, Some(body), max_len)
            .await
    }
}

impl GitHubHttp for FetchHttp {
    async fn send(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        max_len: usize,
    ) -> Result<HttpResponse, HttpError> {
        let method = match method {
            Method::Get => worker::Method::Get,
            Method::Post => worker::Method::Post,
            Method::Patch => worker::Method::Patch,
        };
        self.fetch(method, url, headers, body, max_len).await
    }
}

/// `Date.now()` and `setTimeout`. (In a Worker, `Date.now()` advances only across I/O, which is
/// all the core needs: it times out network waits.)
#[derive(Clone, Copy, Debug, Default)]
pub struct WorkerClock;

impl Clock for WorkerClock {
    fn now_ms(&self) -> u64 {
        worker::Date::now().as_millis()
    }

    async fn sleep_ms(&self, ms: u64) {
        Delay::from(Duration::from_millis(ms)).await;
    }
}
