//! Fetching a checkpoint's RFC 3161 tokens from the configured authorities, and fitting them to
//! the seal record's size budget.

use futures_util::future::join_all;
use rpl_tlog::{
    Checkpoint, SealRequest, TimestampAuthority, TsaPinKind,
    rpl_sig::Algorithm,
    rpl_tsa::{
        TimeAttestation, TimeStampRequest, TsaError, checkpoint_imprint, limits::MAX_RESPONSE_LEN,
        token_from_response, verify_token_with_pin_kind,
    },
};
use thiserror::Error;

use crate::{
    config::{AuthorityEndpoint, PublisherConfig},
    io::{Clock, Entropy, Http, HttpError, with_timeout},
};

/// The RFC 3161 request content type (RFC 3161 §3.4).
pub const TIMESTAMP_QUERY: &str = "application/timestamp-query";

/// One authority's valid token over the checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedToken {
    /// The authority's name (as the genesis lists it).
    pub authority: String,
    /// The token (DER `ContentInfo`), as it will be logged.
    pub token: Vec<u8>,
    /// What `rpl-tsa` verified: the authority, `genTime`, the certificate.
    pub attestation: TimeAttestation,
}

/// Why one authority gave no usable token.
#[non_exhaustive]
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum AuthorityFailure {
    /// No randomness for the nonce: the request wasn't sent.
    #[error("no nonce: {0}")]
    Entropy(String),
    /// No response within the per-request timeout.
    #[error("timed out")]
    Timeout,
    /// The request failed (transport, or a response over the size cap).
    #[error("http: {0}")]
    Http(HttpError),
    /// The authority answered with a status other than `200`.
    #[error("http status {0}")]
    Status(u16),
    /// The response or its token failed `rpl-tsa`'s checks under this authority's genesis pins
    /// (including the imprint and the nonce).
    #[error("invalid: {0}")]
    Invalid(TsaError),
}

/// The tokens to log, and what happened to every authority asked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenSet {
    /// The tokens to send, one per authority, in the genesis's authority order.
    pub tokens: Vec<FetchedToken>,
    /// Authorities that gave no valid token, with the reason, in the genesis's order.
    pub failures: Vec<(String, AuthorityFailure)>,
    /// Valid tokens left out to fit the size budget: the authority and the token's length.
    pub dropped: DroppedTokens,
}

/// Tokens left out to fit the size budget: each authority and its token's length, in drop
/// order.
pub type DroppedTokens = Vec<(String, usize)>;

/// Why no token set could be assembled. Nothing is sent to the log.
#[non_exhaustive]
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum TokenError {
    /// Fewer than `P_k_tsa` authorities gave a valid token.
    #[error("{have} of the {need} authorities required gave a valid token")]
    Insufficient {
        /// Authorities with a valid token.
        have: usize,
        /// `P_k_tsa`.
        need: usize,
        /// Every failure, by authority.
        failures: Vec<(String, AuthorityFailure)>,
    },
    /// Even the `P_k_tsa` smallest tokens make a record over `max_entry_size`.
    #[error("a seal record with {count} tokens would be {len} bytes, over {max}")]
    TooLarge {
        /// Tokens kept.
        count: usize,
        /// The record's length.
        len: usize,
        /// `max_entry_size`.
        max: usize,
    },
}

/// Asks one authority for a token over `checkpoint` and verifies it under that authority's
/// pins (of the genesis's kind, `pinned.1`), with the nonce sent.
async fn fetch_one<H: Http, C: Clock, E: Entropy>(
    http: &H,
    clock: &C,
    entropy: &E,
    timeout_ms: u64,
    endpoint: &AuthorityEndpoint,
    pinned: (&TimestampAuthority, TsaPinKind),
    checkpoint: &Checkpoint,
) -> Result<FetchedToken, AuthorityFailure> {
    let mut nonce = [0u8; 16];
    entropy
        .fill(&mut nonce)
        .map_err(AuthorityFailure::Entropy)?;
    let request = TimeStampRequest::for_checkpoint(
        &checkpoint.origin,
        checkpoint.size,
        &checkpoint.root.0,
        Some(nonce),
    );
    let response = with_timeout(
        clock,
        timeout_ms,
        http.post(
            &endpoint.url,
            TIMESTAMP_QUERY,
            &[],
            &request,
            MAX_RESPONSE_LEN,
        ),
    )
    .await
    .ok_or(AuthorityFailure::Timeout)?
    .map_err(AuthorityFailure::Http)?;
    if response.status != 200 {
        return Err(AuthorityFailure::Status(response.status));
    }
    if response.body.len() > MAX_RESPONSE_LEN {
        return Err(AuthorityFailure::Http(HttpError::TooLarge {
            max: MAX_RESPONSE_LEN,
        }));
    }
    let token = token_from_response(&response.body).map_err(AuthorityFailure::Invalid)?;
    let imprint = checkpoint_imprint(&checkpoint.origin, checkpoint.size, &checkpoint.root.0);
    let attestation = verify_token_with_pin_kind(
        &token,
        &imprint,
        core::slice::from_ref(pinned.0),
        pinned.1,
        Some(&nonce),
        &[],
    )
    .map_err(AuthorityFailure::Invalid)?;
    Ok(FetchedToken {
        authority: endpoint.name.clone(),
        token,
        attestation,
    })
}

/// Fetches `checkpoint`'s tokens from every configured authority, concurrently, each request
/// under [`crate::Options::tsa_timeout_ms`].
///
/// Each request is an RFC 3161 `TimeStampReq` over the checkpoint's canonical text
/// ([`rpl_tlog::rpl_tsa::checkpoint_imprint`]) with a fresh random 16-byte nonce and `certReq`
/// set, posted as `application/timestamp-query`. A response counts only if it is `200`, its
/// token verifies under **that authority's own genesis pins** (of the genesis's kind: issuing CAs
/// for format 3, signing certificates for format 2; so a token another authority signed, or whose
/// CA another authority's pin names, never counts for this one) and it carries the nonce sent.
/// At most one token per authority is kept, and every failure is recorded with its reason.
///
/// Then the size budget ([`fit_budget`]).
///
/// # Errors
///
/// [`TokenError::Insufficient`] if fewer than `P_k_tsa` authorities gave a valid token, or
/// [`TokenError::TooLarge`]. Either way nothing is sent to the log.
pub async fn fetch_tokens<H: Http, C: Clock, E: Entropy>(
    config: &PublisherConfig,
    checkpoint: &Checkpoint,
    http: &H,
    clock: &C,
    entropy: &E,
) -> Result<TokenSet, TokenError> {
    let genesis = config.log().genesis();
    let kind = genesis.tsa_pin_kind();
    let timeout = config.options().tsa_timeout_ms;
    let requests = config.authorities().iter().filter_map(|endpoint| {
        let pinned = genesis
            .timestamp_authorities()
            .iter()
            .find(|t| t.name == endpoint.name)?;
        Some(async move {
            (
                endpoint.name.clone(),
                fetch_one(
                    http,
                    clock,
                    entropy,
                    timeout,
                    endpoint,
                    (pinned, kind),
                    checkpoint,
                )
                .await,
            )
        })
    });
    let mut tokens = Vec::new();
    let mut failures = Vec::new();
    for (name, result) in join_all(requests).await {
        match result {
            Ok(t) => tokens.push(t),
            Err(e) => failures.push((name, e)),
        }
    }
    let need = usize::from(genesis.k_tsa());
    if tokens.len() < need {
        return Err(TokenError::Insufficient {
            have: tokens.len(),
            need,
            failures,
        });
    }
    let (tokens, dropped) = fit_budget(
        checkpoint,
        tokens,
        need,
        config.log().longest_key_algorithm(),
        config.options().max_entry_size,
    )?;
    Ok(TokenSet {
        tokens,
        failures,
        dropped,
    })
}

/// Fits the tokens to one log entry: while the seal record (signed by a key of `alg`, exactly
/// [`SealRequest::record_len`]) would exceed `max_entry_size` and more than `k` tokens remain,
/// drops the **largest** token, the **later** in the list on a tie (the list is in the genesis's
/// authority order, so the result depends only on the tokens' lengths and that order). Returns
/// the kept tokens, in their order, and the dropped ones (authority, length), in drop order.
///
/// Dropping the largest first keeps the most authorities that can fit. Tokens are never dropped
/// below `k`: with `k` tokens still too large, nothing is sent.
///
/// # Errors
///
/// [`TokenError::TooLarge`].
pub fn fit_budget(
    checkpoint: &Checkpoint,
    mut tokens: Vec<FetchedToken>,
    k: usize,
    alg: Algorithm,
    max_entry_size: usize,
) -> Result<(Vec<FetchedToken>, DroppedTokens), TokenError> {
    let mut dropped = Vec::new();
    loop {
        let len = SealRequest {
            checkpoint: checkpoint.clone(),
            tokens: tokens.iter().map(|t| t.token.clone()).collect(),
        }
        .record_len(alg);
        if len <= max_entry_size {
            return Ok((tokens, dropped));
        }
        let too_large = TokenError::TooLarge {
            count: tokens.len(),
            len,
            max: max_entry_size,
        };
        if tokens.len() <= k {
            return Err(too_large);
        }
        // The largest, the later on a tie: `max_by_key` returns the last maximum.
        let Some((i, _)) = tokens.iter().enumerate().max_by_key(|(_, t)| t.token.len()) else {
            return Err(too_large);
        };
        let t = tokens.remove(i);
        dropped.push((t.authority, t.token.len()));
    }
}
