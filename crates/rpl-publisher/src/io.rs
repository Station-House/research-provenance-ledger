//! The host's I/O, as traits: HTTP, time and randomness. The core never touches a socket, a
//! clock or a file itself, so the same code runs natively (the `native` feature's
//! `native` module's adapters) and on wasm32 (a Worker supplies its own).
//!
//! The traits use `async fn` without a `Send` bound on purpose: a Cloudflare Worker's futures
//! aren't `Send`, and the native CLI drives everything on one thread.

use core::{future::Future, pin::pin};

use futures_util::future::{Either, select};
use thiserror::Error;

/// An HTTP response: the status, the headers the core reads, and the body (at most the cap the
/// request named).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// Header names (lowercase) and values. The core reads only `rpl-leaf-index`.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// The first value of header `name` (compared case-insensitively).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Why an HTTP request failed before a complete response arrived.
#[non_exhaustive]
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum HttpError {
    /// The body (or its announced length) exceeds the cap the request named. The implementation
    /// stops reading at the cap.
    #[error("response body exceeds {max} bytes")]
    TooLarge {
        /// The cap.
        max: usize,
    },
    /// No complete response within the time allowed.
    #[error("timed out")]
    Timeout,
    /// A connection, TLS or protocol error.
    #[error("transport: {0}")]
    Transport(String),
}

/// HTTP, as the publisher uses it. Implementations must:
///
/// - never read more than `max_len` body bytes (refuse with [`HttpError::TooLarge`] as soon as
///   the announced length or the bytes read exceed it);
/// - not follow redirects (a redirect is returned as its `3xx` status), so a bearer credential
///   never travels to another origin;
/// - send the given headers verbatim, and never log them (one carries the operator's
///   `SEAL_TOKEN`).
///
/// The core applies its own timeouts on top (through [`Clock`]), so an implementation's own
/// timeout is a backstop.
#[allow(async_fn_in_trait)]
pub trait Http {
    /// `GET url`.
    ///
    /// # Errors
    ///
    /// [`HttpError`].
    async fn get(&self, url: &str, max_len: usize) -> Result<HttpResponse, HttpError>;

    /// `POST url` with `body`, `Content-Type: content_type` and `headers`.
    ///
    /// # Errors
    ///
    /// [`HttpError`].
    async fn post(
        &self,
        url: &str,
        content_type: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        max_len: usize,
    ) -> Result<HttpResponse, HttpError>;
}

/// Wall-clock time and sleeping.
#[allow(async_fn_in_trait)]
pub trait Clock {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;

    /// Resolves after `ms` milliseconds.
    async fn sleep_ms(&self, ms: u64);
}

/// A source of unpredictable bytes, for the RFC 3161 request nonces.
pub trait Entropy {
    /// Fills `buf` with unpredictable bytes.
    ///
    /// # Errors
    ///
    /// A failing source: the core then sends nothing.
    fn fill(&self, buf: &mut [u8]) -> Result<(), String>;
}

/// The operating system's (or, on wasm32, the Workers runtime's) random source.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&self, buf: &mut [u8]) -> Result<(), String> {
        getrandom::fill(buf).map_err(|e| e.to_string())
    }
}

/// `fut`, or `None` if `clock` reaches `ms` milliseconds first. `fut` is polled first, so a
/// future that is already complete always wins.
pub(crate) async fn with_timeout<C: Clock, F: Future>(
    clock: &C,
    ms: u64,
    fut: F,
) -> Option<F::Output> {
    let fut = pin!(fut);
    let sleep = pin!(clock.sleep_ms(ms));
    match select(fut, sleep).await {
        Either::Left((out, _)) => Some(out),
        Either::Right(((), _)) => None,
    }
}
