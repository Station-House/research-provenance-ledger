//! The native host's adapters (the `native` feature): HTTP with `reqwest` (rustls, no
//! redirects, a hard size cap) and a `tokio` clock.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::io::{Clock, Http, HttpError, HttpResponse};

/// HTTP over `reqwest`: never follows redirects, stops reading at the caller's cap, and times
/// out every request (a backstop under the core's own timeouts).
#[derive(Clone, Debug)]
pub struct ReqwestHttp {
    client: reqwest::Client,
}

impl ReqwestHttp {
    /// A client with `timeout` per request.
    ///
    /// # Errors
    ///
    /// The client can't be built (TLS initialisation).
    pub fn new(timeout: Duration) -> Result<Self, HttpError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .user_agent(concat!("rpl-publisher/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        Ok(Self { client })
    }

    async fn read(resp: reqwest::Response, max_len: usize) -> Result<HttpResponse, HttpError> {
        let status = resp.status().as_u16();
        if resp
            .content_length()
            .is_some_and(|n| usize::try_from(n).map_or(true, |n| n > max_len))
        {
            return Err(HttpError::TooLarge { max: max_len });
        }
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        let mut resp = resp;
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(transport)? {
            if body.len().saturating_add(chunk.len()) > max_len {
                return Err(HttpError::TooLarge { max: max_len });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// A `reqwest` error, without the URL (it may name a host the operator considers private, and
/// never carries a header).
fn transport(e: reqwest::Error) -> HttpError {
    if e.is_timeout() {
        HttpError::Timeout
    } else {
        HttpError::Transport(e.without_url().to_string())
    }
}

impl Http for ReqwestHttp {
    async fn get(&self, url: &str, max_len: usize) -> Result<HttpResponse, HttpError> {
        let resp = self.client.get(url).send().await.map_err(transport)?;
        Self::read(resp, max_len).await
    }

    async fn post(
        &self,
        url: &str,
        content_type: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        max_len: usize,
    ) -> Result<HttpResponse, HttpError> {
        let mut req = self
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(body.to_vec());
        for (k, v) in headers {
            let mut value = reqwest::header::HeaderValue::from_str(v)
                .map_err(|_| HttpError::Transport("invalid header value".into()))?;
            value.set_sensitive(true);
            req = req.header(*k, value);
        }
        let resp = req.send().await.map_err(transport)?;
        Self::read(resp, max_len).await
    }
}

/// The system clock and `tokio`'s timer.
#[derive(Clone, Copy, Debug, Default)]
pub struct TokioClock;

impl Clock for TokioClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0)
    }

    async fn sleep_ms(&self, ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}
