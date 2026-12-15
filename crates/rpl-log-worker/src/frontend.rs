// The entrypoint follows the shape of Azul's `ct_worker` frontend (Copyright (c) 2025
// Cloudflare, Inc.; BSD-3-Clause, https://opensource.org/licenses/BSD-3-Clause).

//! The Worker's HTTP API (the crate README documents it): `POST /add-entry`, the writers'
//! `POST /add-record`, the operator's
//! `POST /seal` and `POST /seal/nudge` (timestamp-authority phase) and `POST /init`,
//! `GET /receipt/<index>`, and the public objects `GET /checkpoint`, `GET /tile/...` and
//! `GET /receipt-batch/...`.

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response as AxumResponse},
    routing::{get, post},
};
use generic_log_worker::{
    ENTRY_ENDPOINT, batcher_id_from_lookup_key, deserialize, get_cached_metadata,
    get_durable_object_stub, init_logging, load_cache_kv, load_public_bucket,
    put_cache_entry_metadata, serialize,
};
use rpl_tlog::{
    Checkpoint, LeafIndex, Note,
    api::SEAL_FLOOR_HEADER,
    genesis::BootstrapPhase,
    record::{MAX_RECORD_LEN, Record, RecordError, is_record_entry},
    seal::{MAX_SEAL_RECORD_LEN, is_reserved_entry, is_seal_nudge},
};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConditionallySelectable as _, ConstantTimeEq as _};
use tlog_checkpoint::CheckpointText;
use tlog_entry::{PendingLogEntry, PendingLogEntryBlob, TlogTilesPendingLogEntry};
use tlog_tiles::{PathElem, Tile};
use tower_service::Service as _;
#[allow(clippy::wildcard_imports)]
use worker::*;
use zeroize::Zeroizing;

#[cfg(any(test, feature = "test-only-hooks"))]
use crate::seal::TEST_ONLY_DROP_RECORD_HEADER;
use crate::{
    CONFIG, RplSequenceMetadata,
    batch::{
        BATCH_KEY_PREFIX, BatchObject, ListFrom, ListPage, batch_key, find_batch_start,
        parse_batch_key,
    },
    config::WriterConfig,
    init::INIT_ENDPOINT,
    seal::{SEAL_ENDPOINT, SEAL_NUDGE_ENDPOINT, SealOutcome},
};

/// The Worker secret holding the interim submission token.
pub const SUBMIT_TOKEN_SECRET: &str = "SUBMIT_TOKEN";

/// The Worker secret holding the operator's seal token (`POST /seal`, `POST /seal/nudge` and
/// `POST /init`), separate from [`SUBMIT_TOKEN_SECRET`].
pub const SEAL_TOKEN_SECRET: &str = "SEAL_TOKEN";

/// The response header naming an accepted entry's leaf index (on `200` and `503` from
/// `add-entry`, and on `GET /receipt/<index>`).
pub const LEAF_INDEX_HEADER: &str = "rpl-leaf-index";

/// The content type of a wire receipt.
pub const RECEIPT_CONTENT_TYPE: &str = "application/vnd.rpl-entry-receipt.v1";

#[event(start)]
fn start() {
    init_logging(CONFIG.logging_level.as_deref());
}

/// The Worker entrypoint.
///
/// # Errors
///
/// None in practice: the router answers every request, errors included.
#[event(fetch, respond_with_errors)]
async fn main(req: HttpRequest, env: Env, _ctx: Context) -> Result<axum::http::Response<Body>> {
    if let Err(e) = crate::check_config() {
        log::error!("{e}");
        return Ok(plain(
            StatusCode::INTERNAL_SERVER_ERROR,
            "misconfigured log\n",
        ));
    }
    let response = Router::new()
        .route("/add-entry", post(add_entry))
        .route("/add-record", post(add_record))
        .route("/seal", post(seal))
        .route("/seal/nudge", post(seal_nudge))
        .route("/init", post(init))
        .route("/receipt/{index}", get(get_receipt))
        .route("/checkpoint", get(get_checkpoint))
        .route("/tile/{*path}", get(get_tile))
        .route("/receipt-batch/{key}", get(get_receipt_batch))
        .with_state(env)
        .call(req)
        .await;
    match response {
        Ok(r) => Ok(r),
        Err(never) => match never {},
    }
}

fn plain(status: StatusCode, msg: &'static str) -> AxumResponse {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        msg,
    )
        .into_response()
}

fn unauthorized() -> AxumResponse {
    let mut resp = plain(StatusCode::UNAUTHORIZED, "unauthorized\n");
    resp.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

fn internal(e: impl std::fmt::Display) -> AxumResponse {
    log::error!("{}: internal error: {e}", CONFIG.name);
    plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n")
}

/// Whether `headers` carry exactly one `Authorization: Bearer <token>`, where `<token>` is the
/// route's secret (`SUBMIT_TOKEN` or `SEAL_TOKEN`), compared in constant time
/// (over SHA-256 digests, so the comparison doesn't leak the token's length either). Fails
/// closed: with the secret unset or empty, nothing is authorized.
fn authorized(headers: &HeaderMap, expected: Option<&str>) -> bool {
    let Some(expected) = expected.filter(|t| !t.is_empty()) else {
        return false;
    };
    let Some(given) = bearer_token(headers) else {
        return false;
    };
    let a = Sha256::digest(given.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    bool::from(a.as_slice().ct_eq(b.as_slice()))
}

/// The token of the request's one `Authorization: Bearer <token>` header; `None` without one,
/// with more than one (ambiguous, refused), or with another scheme.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(only), None) = (values.next(), values.next()) else {
        return None;
    };
    only.to_str().ok()?.strip_prefix("Bearer ")
}

/// The head of the line logged for a writer whose secret is unset or empty, and so its alert
/// kind (`crates/rpl-alert-worker`, `IGNORED_KINDS`).
pub(crate) const WRITER_TOKEN_UNSET: &str = "writer token is unset";

/// The configured writer whose token the request carries (`secret(name)`: the Worker's secret
/// `name`, if set), for `POST /add-record`.
///
/// The request must carry exactly one `Authorization: Bearer <token>`. The token's SHA-256
/// digest is compared in constant time with **every** writer's (no early exit: the time doesn't
/// depend on which writer, if any, matches); a writer whose secret is unset or empty matches
/// nothing and is logged, as [`authorized_by_secret`] logs an unset secret. Exactly one writer
/// must match: a token that two writers share is refused (and logged). And a token equal to
/// `SUBMIT_TOKEN`'s or `SEAL_TOKEN`'s value is refused too, so neither credential opens this
/// route even if an operator reused its value for a writer.
fn authenticated_writer<'w>(
    secret: impl Fn(&str) -> Option<Zeroizing<String>>,
    headers: &HeaderMap,
    writers: &'w [WriterConfig],
) -> Option<&'w WriterConfig> {
    let given = Sha256::digest(bearer_token(headers)?.as_bytes());
    let matches = |token: Option<&Zeroizing<String>>| -> Choice {
        let set = token.is_some_and(|t| !t.is_empty());
        let expected = Sha256::digest(token.map_or(&b""[..], |t| t.as_bytes()));
        given.as_slice().ct_eq(expected.as_slice()) & Choice::from(u8::from(set))
    };
    let mut count = 0u32;
    let mut index = 0u32;
    for (i, w) in (0u32..).zip(writers) {
        let token = secret(&w.binding);
        if token.as_deref().is_none_or(String::is_empty) {
            // One stable alert kind for every writer, `writer token is unset` (the alert
            // Worker's kind cuts at the `(`): production's IGNORED_KINDS lists it, so a token
            // deleted on purpose ("stop records", docs/DEPLOY.md R7) doesn't let anyone page the
            // operator with unauthenticated requests. The writer sees `401` and alerts on its side.
            log::error!(
                "{}: {WRITER_TOKEN_UNSET} ({}, writer {}): refusing that writer's records",
                CONFIG.name,
                w.binding,
                w.name
            );
        }
        let hit = matches(token.as_ref());
        count += u32::from(hit.unwrap_u8());
        index = u32::conditional_select(&index, &i, hit);
    }
    let reused = [SUBMIT_TOKEN_SECRET, SEAL_TOKEN_SECRET]
        .into_iter()
        .fold(Choice::from(0), |acc, name| {
            acc | matches(secret(name).as_ref())
        });
    if bool::from(reused) {
        log::error!(
            "{}: add-record refused a token equal to {SUBMIT_TOKEN_SECRET} or \
             {SEAL_TOKEN_SECRET}: neither may open it (give each writer its own token)",
            CONFIG.name
        );
        return None;
    }
    match count {
        1 => writers.get(usize::try_from(index).ok()?),
        0 => None,
        _ => {
            log::error!(
                "{}: add-record refused a token that {count} writers share: give each its own",
                CONFIG.name
            );
            None
        }
    }
}

/// How much of a rejected (oversize) body is read and discarded before answering, so the
/// connection stays usable (`wrangler dev`'s proxy fails the next request on a connection whose
/// last body wasn't read). Beyond it, the response is sent without reading further.
const DRAIN_LIMIT: usize = 1 << 20;

/// The body, if it is 1 to `max` bytes. An oversize body is drained up to [`DRAIN_LIMIT`].
async fn read_entry(body: Body, max: usize) -> Option<Bytes> {
    use futures_util::StreamExt as _;
    let mut stream = body.into_data_stream();
    let mut data = Vec::new();
    let mut seen = 0usize;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.ok()?;
        seen = seen.saturating_add(chunk.len());
        if seen <= max {
            data.extend_from_slice(&chunk);
        } else if seen > max.saturating_add(DRAIN_LIMIT) {
            return None;
        }
    }
    (seen > 0 && seen <= max).then(|| Bytes::from(data))
}

/// A `200` receipt. `public` (for `GET /receipt/<index>`): a sequenced entry's receipt never
/// changes, so it is immutable and readable cross-origin like the tiles; the `add-entry`
/// response is `no-store`.
fn receipt_response(wire: Vec<u8>, index: LeafIndex, public: bool) -> AxumResponse {
    let mut resp = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, RECEIPT_CONTENT_TYPE)],
        wire,
    )
        .into_response();
    let h = resp.headers_mut();
    h.insert(LEAF_INDEX_HEADER, HeaderValue::from(index));
    if public {
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=604800, immutable"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    } else {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

/// `503`: the receipt isn't readable yet; retry `GET /receipt/<index>`.
fn receipt_pending(index: LeafIndex) -> AxumResponse {
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        format!("receipt not yet available; retry GET /receipt/{index}\n"),
    )
        .into_response();
    resp.headers_mut()
        .insert(LEAF_INDEX_HEADER, HeaderValue::from(index));
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Reads and checks a batch object.
async fn read_batch(bucket: &Bucket, first_index: LeafIndex) -> Result<Option<BatchObject>> {
    let Some(obj) = bucket.get(batch_key(first_index)).execute().await? else {
        return Ok(None);
    };
    let bytes = obj
        .body()
        .ok_or("batch object without a body")?
        .bytes()
        .await?;
    BatchObject::from_bytes(&bytes)
        .map(Some)
        .map_err(Error::RustError)
}

/// Whether `headers` carry the secret `name` as a bearer token ([`authorized`]); logs an unset
/// secret, which fails closed.
fn authorized_by(env: &Env, headers: &HeaderMap, name: &str) -> bool {
    authorized_by_secret(|n| env_secret(env, n), headers, name)
}

/// The Worker secret `name`, if set.
fn env_secret(env: &Env, name: &str) -> Option<Zeroizing<String>> {
    env.secret(name).ok().map(|s| Zeroizing::new(s.to_string()))
}

/// [`authorized_by`] over a secret lookup (`secret(name)`: the Worker's secret `name`, if set).
fn authorized_by_secret(
    secret: impl FnOnce(&str) -> Option<Zeroizing<String>>,
    headers: &HeaderMap,
    name: &str,
) -> bool {
    let token = secret(name);
    if token.as_deref().is_none_or(String::is_empty) {
        log::error!(
            "{}: {name} is unset: refusing every request it gates",
            CONFIG.name
        );
    }
    authorized(headers, token.as_ref().map(|t| t.as_str()))
}

/// The `add-entry` refusal for a body that starts with the seal-record prefix: only `/seal`
/// appends seal records, so nobody can resubmit a copy of one (which would read as a duplicate
/// seal, operator misbehaviour; D57).
fn reserved_entry() -> AxumResponse {
    plain(
        StatusCode::BAD_REQUEST,
        "entries starting with rpl-seal-record/ are reserved for seal records\n",
    )
}

/// The `add-entry` refusal for a body that starts with the seal-nudge prefix: only
/// `/seal/nudge` appends a nudge, so a nudge always means the operator moved an idle log past a
/// stuck seal floor.
fn nudge_entry() -> AxumResponse {
    plain(
        StatusCode::BAD_REQUEST,
        "entries starting with rpl-seal-nudge/ are reserved for the operator's seal nudge\n",
    )
}

/// The `add-entry` refusal for a body that starts with the record prefix: only `/add-record`
/// appends records, after validating them and their writer.
fn record_entry() -> AxumResponse {
    plain(
        StatusCode::BAD_REQUEST,
        "entries starting with rpl-record/ are reserved for records\n",
    )
}

/// `add-entry`'s refusal of `data` if it starts with a prefix RPL's own mode (`rpl_mode`)
/// reserves, in every bootstrap phase: the seal record's, the seal nudge's and the record's.
/// An external-genesis log's entries are opaque, so nothing is reserved there.
fn reserved_prefix(rpl_mode: bool, data: &[u8]) -> Option<AxumResponse> {
    if !rpl_mode {
        None
    } else if is_reserved_entry(data) {
        Some(reserved_entry())
    } else if is_seal_nudge(data) {
        Some(nudge_entry())
    } else if is_record_entry(data) {
        Some(record_entry())
    } else {
        None
    }
}

/// `POST /add-record`'s answer in external-genesis mode (`rpl_mode` false): `404`, since
/// records are RPL's and such a log's entries are opaque.
fn records_unavailable(rpl_mode: bool) -> Option<AxumResponse> {
    (!rpl_mode).then(|| {
        plain(
            StatusCode::NOT_FOUND,
            "no records in an external-genesis log\n",
        )
    })
}

/// `POST /add-entry`.
#[worker::send]
async fn add_entry(State(env): State<Env>, headers: HeaderMap, body: Body) -> AxumResponse {
    if !authorized_by(&env, &headers, SUBMIT_TOKEN_SECRET) {
        return unauthorized();
    }
    let max = usize::try_from(CONFIG.max_entry_size).unwrap_or(usize::MAX);
    let Some(data) = read_entry(body, max).await else {
        return plain(
            StatusCode::BAD_REQUEST,
            "the entry must be 1 to max_entry_size bytes\n",
        );
    };
    if let Some(refused) = reserved_prefix(crate::log().genesis.is_some(), &data) {
        return refused;
    }
    match sequence_and_receipt(&env, data.to_vec()).await {
        Ok(resp) => resp,
        Err(e) => internal(e),
    }
}

/// The largest `/add-record` body: [`MAX_RECORD_LEN`], or `max_entry_size` if smaller.
fn max_record_body() -> usize {
    MAX_RECORD_LEN.min(usize::try_from(CONFIG.max_entry_size).unwrap_or(usize::MAX))
}

/// The `400` for a body that isn't a record this build accepts: a short reason naming the
/// defect, never anything from the body.
fn malformed_record(e: &RecordError) -> AxumResponse {
    let reason = match e {
        RecordError::NotARecord | RecordError::UnknownVersion | RecordError::MalformedVersion => {
            "malformed record: not an rpl-record/v1 record\n"
        }
        RecordError::UnknownKind(_) => "malformed record: a record kind this log doesn't accept\n",
        RecordError::TooLong { .. } => "malformed record: too long\n",
        RecordError::CarriageReturn => "malformed record: a carriage return\n",
        RecordError::NotAscii => "malformed record: a byte outside ASCII\n",
        RecordError::MissingFinalNewline => "malformed record: no final newline\n",
        RecordError::MissingField { .. } | RecordError::UnexpectedField { .. } => {
            "malformed record: a field missing, out of order, repeated or unknown\n"
        }
        RecordError::InvalidValue { .. } => "malformed record: a field's value is invalid\n",
        RecordError::WrongTier { .. } => "malformed record: a tier the kind doesn't allow\n",
        RecordError::WrongCommitmentVersion { .. } => {
            "malformed record: a commitment version the kind doesn't allow\n"
        }
        RecordError::TrailingBytes { .. } => "malformed record: bytes after the last field\n",
        _ => "malformed record\n",
    };
    plain(StatusCode::BAD_REQUEST, reason)
}

/// Whether `writer` may append `record`: the record names it as its writer, and its kind and
/// context are among the writer's.
fn in_scope(writer: &WriterConfig, record: &Record) -> bool {
    record.writer() == writer.name
        && writer.kinds.iter().any(|k| k == record.kind())
        && writer.contexts.iter().any(|c| c == record.context())
}

/// `POST /add-record`'s checks after the writer's token ([`authenticated_writer`], `401`): the
/// body's length (`body` is `None` if it isn't 1 to [`max_record_body`] bytes; `400`), the
/// record (`400`), and the writer's scope (`403`). Returns the record, or the refusal.
fn check_record(
    writer: &WriterConfig,
    body: Option<&[u8]>,
) -> std::result::Result<Record, AxumResponse> {
    let body = body.ok_or_else(|| {
        plain(
            StatusCode::BAD_REQUEST,
            "the record must be 1 to 1024 bytes (and at most max_entry_size)\n",
        )
    })?;
    let record = Record::from_bytes(body).map_err(|e| malformed_record(&e))?;
    if !in_scope(writer, &record) {
        return Err(plain(
            StatusCode::FORBIDDEN,
            "the record's writer, kind or context isn't the authenticated writer's\n",
        ));
    }
    Ok(record)
}

/// `POST /add-record`: a writer's record (RPL's own mode only; `404` in external-genesis
/// mode): the writer's token ([`authenticated_writer`], before the body is read), then
/// [`check_record`], then sequenced and answered exactly as `add-entry` (the same receipt,
/// headers, refusals and deduplication).
#[worker::send]
async fn add_record(State(env): State<Env>, headers: HeaderMap, body: Body) -> AxumResponse {
    if let Some(resp) = records_unavailable(crate::log().genesis.is_some()) {
        return resp;
    }
    let Some(writer) = authenticated_writer(|n| env_secret(&env, n), &headers, &CONFIG.writers)
    else {
        return unauthorized();
    };
    let data = read_entry(body, max_record_body()).await;
    let record = match check_record(writer, data.as_deref()) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // The body is the record's canonical encoding (Record::from_bytes is canonical).
    let resp = match sequence_and_receipt(&env, record.to_bytes()).await {
        Ok(resp) => resp,
        Err(e) => return internal(e),
    };
    if let Some(index) = resp.headers().get(LEAF_INDEX_HEADER) {
        log::info!(
            "{}: add-record: writer {}, kind {}, leaf index {}",
            CONFIG.name,
            writer.name,
            record.kind(),
            index.to_str().unwrap_or("?")
        );
    }
    resp
}

/// `POST /seal`: the operator's seal request, handled by the Sequencer Durable Object
/// (`crate::seal`); answers with the seal record's receipt, as `add-entry` does.
#[worker::send]
async fn seal(State(env): State<Env>, headers: HeaderMap, body: Body) -> AxumResponse {
    if crate::log().bootstrap() != BootstrapPhase::TimestampAuthority {
        return plain(
            StatusCode::NOT_FOUND,
            "no seal records outside the timestamp-authority phase\n",
        );
    }
    if !authorized_by(&env, &headers, SEAL_TOKEN_SECRET) {
        return unauthorized();
    }
    let Some(data) = read_entry(body, MAX_SEAL_RECORD_LEN).await else {
        return plain(
            StatusCode::BAD_REQUEST,
            "the seal request must be 1 to 65535 bytes\n",
        );
    };
    let do_headers = Headers::new();
    // TEST-ONLY (compiled only with the `test-only-hooks` feature): forwarded only when the
    // hooks are on (`crate::test_only_hooks`).
    #[cfg(any(test, feature = "test-only-hooks"))]
    if crate::test_only_hooks()
        && headers
            .get(TEST_ONLY_DROP_RECORD_HEADER)
            .is_some_and(|v| v.as_bytes() == b"1")
        && let Err(e) = do_headers.set(TEST_ONLY_DROP_RECORD_HEADER, "1")
    {
        return internal(e);
    }
    match seal_and_receipt(&env, SEAL_ENDPOINT, Some(data.to_vec()), do_headers).await {
        Ok(resp) => resp,
        Err(e) => internal(e),
    }
}

/// `POST /seal/nudge`: the operator's seal nudge, handled by the Sequencer Durable Object
/// (`crate::seal`) under the same gate as `/seal`, with the same credential; answers with the
/// nudge's receipt, as `add-entry` does. The body is ignored (send none).
#[worker::send]
async fn seal_nudge(State(env): State<Env>, headers: HeaderMap) -> AxumResponse {
    if crate::log().bootstrap() != BootstrapPhase::TimestampAuthority {
        return plain(
            StatusCode::NOT_FOUND,
            "no seal nudges outside the timestamp-authority phase\n",
        );
    }
    if !authorized_by(&env, &headers, SEAL_TOKEN_SECRET) {
        return unauthorized();
    }
    match seal_and_receipt(&env, SEAL_NUDGE_ENDPOINT, None, Headers::new()).await {
        Ok(resp) => resp,
        Err(e) => internal(e),
    }
}

/// `POST /init`: the operator's start of the log, for a log that never receives an `add-entry`
/// (`crate::init`): the Sequencer Durable Object makes sure Azul's sequencer is initialized (the
/// log created, the genesis queued while it is empty, the alarm set) and answers `200` with the
/// checkpoint's size. Gated by `SEAL_TOKEN` exactly as `/seal` is (`SUBMIT_TOKEN` doesn't open
/// it), in every bootstrap phase. Idempotent; it appends nothing but the genesis that Azul's
/// initialization queues itself. The body is ignored (send none).
#[worker::send]
async fn init(State(env): State<Env>, headers: HeaderMap) -> AxumResponse {
    init_gated(|n| env_secret(&env, n), &headers, || init_sequencer(&env)).await
}

/// `/init`'s gate, then `forward` (only if the request carries `SEAL_TOKEN`).
async fn init_gated<F: Future<Output = Result<AxumResponse>>>(
    secret: impl FnOnce(&str) -> Option<Zeroizing<String>>,
    headers: &HeaderMap,
    forward: impl FnOnce() -> F,
) -> AxumResponse {
    if !authorized_by_secret(secret, headers, SEAL_TOKEN_SECRET) {
        return unauthorized();
    }
    forward().await.unwrap_or_else(internal)
}

/// Sends `/init` to the Sequencer Durable Object and passes on its answer: `200` with its
/// status line, or its error's status and message (`503` if it couldn't be reached).
async fn init_sequencer(env: &Env) -> Result<AxumResponse> {
    let stub = get_durable_object_stub(
        env,
        &CONFIG.name,
        None,
        generic_log_worker::SEQUENCER_BINDING,
        CONFIG.location_hint.as_deref(),
    )?;
    let req = Request::new_with_init(
        &format!("http://fake_url.com{INIT_ENDPOINT}"),
        &RequestInit {
            method: Method::Post,
            ..Default::default()
        },
    )?;
    let mut resp = match stub.fetch_with_request(req).await {
        Ok(r) => r,
        Err(e) => {
            log::error!("{}: sequencer request failed: {e}", CONFIG.name);
            return Ok(plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "sequencer unavailable; retry\n",
            ));
        }
    };
    let status =
        StatusCode::from_u16(resp.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let text = resp.text().await.unwrap_or_default();
    Ok(text_response(status, text))
}

/// Forwards a seal (`body`) or a nudge to the Sequencer Durable Object's `endpoint`, with
/// `do_headers`, and answers with the appended entry's receipt, or the refusal (its status,
/// message and, on a floor refusal, the `rpl-seal-floor` header).
async fn seal_and_receipt(
    env: &Env,
    endpoint: &str,
    body: Option<Vec<u8>>,
    do_headers: Headers,
) -> Result<AxumResponse> {
    let stub = get_durable_object_stub(
        env,
        &CONFIG.name,
        None,
        generic_log_worker::SEQUENCER_BINDING,
        CONFIG.location_hint.as_deref(),
    )?;
    let req = Request::new_with_init(
        &format!("http://fake_url.com{endpoint}"),
        &RequestInit {
            method: Method::Post,
            headers: do_headers,
            body: body.map(Into::into),
            ..Default::default()
        },
    )?;
    let mut resp = match stub.fetch_with_request(req).await {
        Ok(r) => r,
        Err(e) => {
            log::error!("{}: sequencer request failed: {e}", CONFIG.name);
            return Ok(plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "sequencer unavailable; retry\n",
            ));
        }
    };
    if resp.status_code() != 200 {
        let status =
            StatusCode::from_u16(resp.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let floor = resp.headers().get(SEAL_FLOOR_HEADER).ok().flatten();
        let text = resp.text().await.unwrap_or_default();
        return Ok(refusal_response(status, text, floor.as_deref()));
    }
    let outcome: SealOutcome = deserialize(&resp.bytes().await?)?;
    receipt_after_sequencing(env, &outcome.metadata, &outcome.record).await
}

/// `text` as a `no-store` plain-text response with `status`.
fn text_response(status: StatusCode, text: String) -> AxumResponse {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        text,
    )
        .into_response()
}

/// A refusal from the Sequencer Durable Object, passed on: its status and message, and on the
/// `409` refusing `size(S) ≤ floor` the floor as the `rpl-seal-floor` header (a decimal; anything
/// else from the object is dropped, so a client never reads a malformed floor).
fn refusal_response(status: StatusCode, text: String, floor: Option<&str>) -> AxumResponse {
    let mut resp = text_response(status, text);
    if status == StatusCode::CONFLICT
        && let Some(floor) = floor.and_then(parse_index)
    {
        resp.headers_mut()
            .insert(SEAL_FLOOR_HEADER, HeaderValue::from(floor));
    }
    resp
}

/// Submits the entry to the sequencer (through a batcher if configured) unless the long-term
/// dedup cache already has it, and returns `Ok(Err(response))` for a non-`200` outcome.
async fn sequence(
    env: &Env,
    pending: &TlogTilesPendingLogEntry,
) -> Result<std::result::Result<RplSequenceMetadata, AxumResponse>> {
    let name = &CONFIG.name;
    let lookup_key = pending.lookup_key();
    let kv = load_cache_kv(env, name)?;
    if let Some(m) = get_cached_metadata::<RplSequenceMetadata>(&kv, &lookup_key).await? {
        return Ok(Ok(m));
    }
    let shard_id = batcher_id_from_lookup_key(&lookup_key, CONFIG.num_batchers);
    let stub = get_durable_object_stub(
        env,
        name,
        shard_id,
        if shard_id.is_some() {
            generic_log_worker::BATCHER_BINDING
        } else {
            generic_log_worker::SEQUENCER_BINDING
        },
        CONFIG.location_hint.as_deref(),
    )?;
    let req = Request::new_with_init(
        &format!("http://fake_url.com{ENTRY_ENDPOINT}"),
        &RequestInit {
            method: Method::Post,
            body: Some(
                serialize(&PendingLogEntryBlob {
                    lookup_key,
                    data: serialize(pending)?,
                })?
                .into(),
            ),
            ..Default::default()
        },
    )?;
    let mut resp = match stub.fetch_with_request(req).await {
        Ok(r) => r,
        Err(e) => {
            log::error!("{name}: sequencer request failed: {e}");
            return Ok(Err(plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "sequencer unavailable; retry\n",
            )));
        }
    };
    match resp.status_code() {
        200 => {}
        429 => {
            return Ok(Err(plain(
                StatusCode::TOO_MANY_REQUESTS,
                "pool full; retry later\n",
            )));
        }
        code => {
            log::warn!("{name}: sequencing failed with status {code}");
            return Ok(Err(plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "sequencing failed; retry\n",
            )));
        }
    }
    let m: RplSequenceMetadata = deserialize(&resp.bytes().await?)?;
    if CONFIG.num_batchers == 0
        && let Err(e) = put_cache_entry_metadata(&kv, pending, m).await
    {
        log::warn!("{name}: writing the dedup cache failed: {e}");
    }
    Ok(Ok(m))
}

async fn sequence_and_receipt(env: &Env, data: Vec<u8>) -> Result<AxumResponse> {
    let pending = TlogTilesPendingLogEntry { data };
    let metadata = match sequence(env, &pending).await? {
        Ok(m) => m,
        Err(resp) => return Ok(resp),
    };
    receipt_after_sequencing(env, &metadata, &pending.data).await
}

/// The receipt of `data`, sequenced with `metadata`, from the batch the sequencer wrote before
/// releasing the metadata.
async fn receipt_after_sequencing(
    env: &Env,
    metadata: &RplSequenceMetadata,
    data: &[u8],
) -> Result<AxumResponse> {
    let bucket = load_public_bucket(env, &CONFIG.name)?;
    let Some(batch) = read_batch(&bucket, metadata.old_tree_size).await? else {
        return Ok(receipt_pending(metadata.leaf_index));
    };
    let Some(wire) = batch.receipt(metadata.leaf_index, Some(data)) else {
        // The metadata (from the cache or the sequencer) disagrees with the batch already
        // written: never point the client at another entry's receipt.
        return Ok(internal(format!(
            "batch {} doesn't hold entry {} with this entry's hash",
            metadata.old_tree_size, metadata.leaf_index
        )));
    };
    Ok(receipt_response(
        wire.to_bytes().map_err(|e| e.to_string())?,
        metadata.leaf_index,
        false,
    ))
}

/// A decimal index without leading zeros.
fn parse_index(s: &str) -> Option<LeafIndex> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// One page of the `receipt-batch/` listing.
async fn list_batches(bucket: &Bucket, from: ListFrom) -> std::result::Result<ListPage, String> {
    let mut list = bucket.list().prefix(BATCH_KEY_PREFIX).limit(1000);
    list = match from {
        ListFrom::StartAfter(Some(k)) => list.start_after(k),
        ListFrom::StartAfter(None) => list,
        ListFrom::Cursor(c) => list.cursor(c),
    };
    let page = list.execute().await.map_err(|e| e.to_string())?;
    Ok(ListPage {
        keys: page.objects().iter().map(Object::key).collect(),
        truncated: page.truncated(),
        cursor: page.cursor(),
    })
}

/// The current tree size, from the public checkpoint (0 if there is none yet).
async fn tree_size(bucket: &Bucket) -> Result<u64> {
    let Some(obj) = bucket.get("checkpoint").execute().await? else {
        return Ok(0);
    };
    let bytes = obj
        .body()
        .ok_or("checkpoint without a body")?
        .bytes()
        .await?;
    let note = Note::from_bytes(&bytes).map_err(|e| e.to_string())?;
    let text = CheckpointText::from_bytes(note.text()).map_err(|e| e.to_string())?;
    Ok(Checkpoint::from_text(&text).size)
}

async fn receipt_for(env: &Env, index: LeafIndex) -> Result<AxumResponse> {
    let bucket = load_public_bucket(env, &CONFIG.name)?;
    // Unsequenced indexes stop here, before any listing or batch download.
    if index >= tree_size(&bucket).await? {
        return Ok(plain(StatusCode::NOT_FOUND, "not sequenced\n"));
    }
    let lookup = find_batch_start(index, |from| list_batches(&bucket, from))
        .await
        .map_err(Error::RustError)?;
    if let Some(first) = lookup.candidate
        && let Some(batch) = read_batch(&bucket, first).await?
        && batch.contains(index)
    {
        let wire = batch
            .receipt(index, None)
            .ok_or("a batch that contains the index has no receipt for it")?;
        return Ok(receipt_response(
            wire.to_bytes().map_err(|e| e.to_string())?,
            index,
            true,
        ));
    }
    if lookup.later_exists {
        // A later batch exists, so this index's batch will never be written (a failed callback
        // blocks every later round): an operator problem, not a pending receipt.
        return Ok(internal(format!(
            "entry {index} is sequenced but its receipt batch is missing while a later batch \
             exists ({lookup:?})"
        )));
    }
    // Sequenced, but its batch isn't written yet (the callback is being retried).
    Ok(receipt_pending(index))
}

/// `GET /receipt/<index>`.
#[worker::send]
async fn get_receipt(State(env): State<Env>, Path(index): Path<String>) -> AxumResponse {
    let Some(index) = parse_index(&index) else {
        return plain(StatusCode::BAD_REQUEST, "bad index\n");
    };
    receipt_for(&env, index).await.unwrap_or_else(internal)
}

/// Serves the public object `key` with its stored content type and cache policy (Azul uploads
/// tiles, full or partial, as immutable and the checkpoint as `no-store`; receipt batches are
/// immutable).
async fn serve_object(env: &Env, key: &str) -> Result<AxumResponse> {
    let bucket = load_public_bucket(env, &CONFIG.name)?;
    let Some(obj) = bucket.get(key).execute().await? else {
        return Ok(plain(StatusCode::NOT_FOUND, "not found\n"));
    };
    let meta = obj.http_metadata();
    let bytes = obj.body().ok_or("object without a body")?.bytes().await?;
    let mut resp = (StatusCode::OK, bytes).into_response();
    let content_type = meta
        .content_type
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    let cache = meta.cache_control.unwrap_or_else(|| "no-store".to_owned());
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type).map_err(|e| e.to_string())?,
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_str(&cache).map_err(|e| e.to_string())?,
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    Ok(resp)
}

/// `GET /checkpoint`.
#[worker::send]
async fn get_checkpoint(State(env): State<Env>) -> AxumResponse {
    serve_object(&env, "checkpoint")
        .await
        .unwrap_or_else(internal)
}

/// Whether `key` is a canonical C2SP `tlog-tiles` tile path: a hash tile `tile/<L>/<N>[.p/<W>]`
/// or an entry bundle `tile/entries/<N>[.p/<W>]` (it parses and re-serializes to itself).
fn valid_tile_path(key: &str) -> bool {
    Tile::from_path(key, false, PathElem::Entries).is_ok_and(|t| t.path(false) == key)
}

/// `GET /tile/...`.
#[worker::send]
async fn get_tile(State(env): State<Env>, Path(path): Path<String>) -> AxumResponse {
    let key = format!("tile/{path}");
    if !valid_tile_path(&key) {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    }
    serve_object(&env, &key).await.unwrap_or_else(internal)
}

/// `GET /receipt-batch/<first_index, 20 digits>`.
#[worker::send]
async fn get_receipt_batch(State(env): State<Env>, Path(key): Path<String>) -> AxumResponse {
    let key = format!("{BATCH_KEY_PREFIX}{key}");
    if parse_batch_key(&key).is_none() {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    }
    serve_object(&env, &key).await.unwrap_or_else(internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(auth: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(a) = auth {
            h.insert(header::AUTHORIZATION, HeaderValue::from_str(a).unwrap());
        }
        h
    }

    #[test]
    fn auth_fails_closed_and_needs_the_exact_bearer_token() {
        assert!(authorized(&headers(Some("Bearer s3cret")), Some("s3cret")));
        assert!(!authorized(&headers(Some("Bearer s3cret")), None));
        assert!(!authorized(&headers(Some("Bearer ")), Some("")));
        assert!(!authorized(&headers(None), Some("s3cret")));
        assert!(!authorized(&headers(Some("Bearer s3cre")), Some("s3cret")));
        assert!(!authorized(
            &headers(Some("Bearer s3cret ")),
            Some("s3cret")
        ));
        assert!(!authorized(&headers(Some("bearer s3cret")), Some("s3cret")));
        assert!(!authorized(&headers(Some("Basic s3cret")), Some("s3cret")));
        // Two Authorization headers, even if one is right: refused.
        let mut two = headers(Some("Bearer s3cret"));
        two.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer other"),
        );
        assert!(!authorized(&two, Some("s3cret")));
        let mut both_right = headers(Some("Bearer s3cret"));
        both_right.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer s3cret"),
        );
        assert!(!authorized(&both_right, Some("s3cret")));
        let resp = unauthorized();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(resp.headers()[header::WWW_AUTHENTICATE], "Bearer");
    }

    fn block_on<T>(fut: impl Future<Output = T>) -> T {
        use std::task::{Context, Poll, Waker};
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// `/init`'s gate over a Worker whose `SUBMIT_TOKEN` is `submit-secret` and whose
    /// `SEAL_TOKEN` is `seal` (unset if `None`): the response's status, and whether the request
    /// was forwarded to the sequencer.
    fn init_with(seal: Option<&'static str>, headers: &HeaderMap) -> (StatusCode, bool) {
        let forwarded = std::cell::Cell::new(false);
        let secret = move |name: &str| match name {
            SUBMIT_TOKEN_SECRET => Some(Zeroizing::new("submit-secret".to_owned())),
            SEAL_TOKEN_SECRET => seal.map(|s| Zeroizing::new(s.to_owned())),
            _ => None,
        };
        let resp = block_on(init_gated(secret, headers, || {
            forwarded.set(true);
            std::future::ready(Ok(text_response(
                StatusCode::OK,
                "initialized: checkpoint size 1\n".into(),
            )))
        }));
        if resp.status() == StatusCode::UNAUTHORIZED {
            assert_eq!(resp.headers()[header::WWW_AUTHENTICATE], "Bearer");
        }
        (resp.status(), forwarded.get())
    }

    /// `POST /init` opens only with `SEAL_TOKEN`, exactly as `/seal`: never with `SUBMIT_TOKEN`,
    /// two `Authorization` headers, or with `SEAL_TOKEN` unset or empty (fails closed); a
    /// refused request never reaches the sequencer.
    #[test]
    fn init_is_gated_by_the_seal_token_only() {
        let refused = (StatusCode::UNAUTHORIZED, false);
        assert_eq!(init_with(Some("s3al"), &headers(None)), refused);
        assert_eq!(
            init_with(Some("s3al"), &headers(Some("Bearer wrong"))),
            refused
        );
        assert_eq!(
            init_with(Some("s3al"), &headers(Some("Bearer submit-secret"))),
            refused,
            "SUBMIT_TOKEN doesn't open /init"
        );
        let mut two = headers(Some("Bearer s3al"));
        two.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer s3al"),
        );
        assert_eq!(init_with(Some("s3al"), &two), refused);
        for unset in [None, Some("")] {
            for given in [None, Some("Bearer "), Some("Bearer submit-secret")] {
                assert_eq!(
                    init_with(unset, &headers(given)),
                    refused,
                    "{unset:?} {given:?}"
                );
            }
        }
        assert_eq!(
            init_with(Some("s3al"), &headers(Some("Bearer s3al"))),
            (StatusCode::OK, true)
        );
        // The sequencer's failure is a 500, never a 200.
        let resp = block_on(init_gated(
            |_| Some(Zeroizing::new("s3al".to_owned())),
            &headers(Some("Bearer s3al")),
            || std::future::ready(Err(Error::RustError("unreachable".into()))),
        ));
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// The Sequencer's `/init` answer is passed on as plain text, `no-store`.
    #[test]
    fn init_answers_are_plain_and_not_cached() {
        for status in [StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE] {
            let resp = text_response(status, "x\n".into());
            assert_eq!(resp.status(), status);
            assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(
                resp.headers()[header::CONTENT_TYPE],
                "text/plain; charset=utf-8"
            );
        }
    }

    const PILOT: &str = "stationhouse/incident-assessments/pilot-1";
    const OTHER_CONTEXT: &str = "example.org/other";

    fn writer(name: &str, secret: &str, context: &str) -> WriterConfig {
        WriterConfig {
            name: name.into(),
            binding: secret.into(),
            kinds: vec![rpl_tlog::record::ASSESSMENT_COMMITMENT_KIND.into()],
            contexts: vec![context.into()],
        }
    }

    /// Two writers: `platform` (`WRITER_TOKEN_PLATFORM`, the pilot context) and `other`
    /// (`WRITER_TOKEN_OTHER`, another context).
    fn writers() -> Vec<WriterConfig> {
        vec![
            writer("platform", "WRITER_TOKEN_PLATFORM", PILOT),
            writer("other", "WRITER_TOKEN_OTHER", OTHER_CONTEXT),
        ]
    }

    /// A Worker whose `SUBMIT_TOKEN` is `submit-secret`, `SEAL_TOKEN` `seal-secret`,
    /// `WRITER_TOKEN_OTHER` `other-secret`, and `WRITER_TOKEN_PLATFORM` `platform` (unset if
    /// `None`).
    fn secrets(platform: Option<&str>) -> impl Fn(&str) -> Option<Zeroizing<String>> + '_ {
        move |name: &str| {
            let v = match name {
                SUBMIT_TOKEN_SECRET => Some("submit-secret"),
                SEAL_TOKEN_SECRET => Some("seal-secret"),
                "WRITER_TOKEN_OTHER" => Some("other-secret"),
                "WRITER_TOKEN_PLATFORM" => platform,
                _ => None,
            };
            v.map(|s| Zeroizing::new(s.to_owned()))
        }
    }

    /// The authenticated writer's name, if any.
    fn who(platform: Option<&str>, auth: Option<&str>) -> Option<String> {
        let ws = writers();
        authenticated_writer(secrets(platform), &headers(auth), &ws).map(|w| w.name.clone())
    }

    fn record(writer: &str, context: &str) -> Vec<u8> {
        rpl_tlog::record::AssessmentCommitment::new(writer, context, "hugging-face", [7; 32])
            .unwrap()
            .to_bytes()
    }

    /// `POST /add-record`'s gate: exactly one bearer token, equal to exactly one configured
    /// writer's set, non-empty secret; `SUBMIT_TOKEN` and `SEAL_TOKEN` never open it.
    #[test]
    fn add_record_authenticates_each_writer_by_its_own_token() {
        let p = Some("platform-secret");
        assert_eq!(
            who(p, Some("Bearer platform-secret")).as_deref(),
            Some("platform")
        );
        assert_eq!(
            who(p, Some("Bearer other-secret")).as_deref(),
            Some("other")
        );
        for refused in [
            None,
            Some("Bearer wrong"),
            Some("Bearer "),
            Some("Bearer platform-secret "),
            Some("bearer platform-secret"),
            Some("Basic platform-secret"),
            Some("platform-secret"),
            Some("Bearer submit-secret"),
            Some("Bearer seal-secret"),
        ] {
            assert_eq!(who(p, refused), None, "{refused:?}");
        }
        // Two Authorization headers, even both right: refused.
        let mut two = headers(Some("Bearer platform-secret"));
        two.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer platform-secret"),
        );
        assert!(authenticated_writer(secrets(p), &two, &writers()).is_none());
        // The writer's secret unset or empty: it matches nothing (fail closed), not even an
        // empty token; the other writer still works.
        for unset in [None, Some("")] {
            for given in [None, Some("Bearer "), Some("Bearer platform-secret")] {
                assert_eq!(who(unset, given), None, "{unset:?} {given:?}");
            }
            assert_eq!(
                who(unset, Some("Bearer other-secret")).as_deref(),
                Some("other")
            );
        }
        // A token two writers share is refused (ambiguous).
        assert_eq!(who(Some("other-secret"), Some("Bearer other-secret")), None);
        // A writer token equal to SUBMIT_TOKEN's or SEAL_TOKEN's value opens nothing.
        assert_eq!(
            who(Some("submit-secret"), Some("Bearer submit-secret")),
            None
        );
        assert_eq!(who(Some("seal-secret"), Some("Bearer seal-secret")), None);
        // No writers configured: nothing opens it.
        assert!(
            authenticated_writer(secrets(p), &headers(Some("Bearer platform-secret")), &[])
                .is_none()
        );
    }

    /// After authentication: the body's length (`400`), the record (`400`, a reason that
    /// never echoes the body), and the writer's scope (`403`); each writer opens only its own
    /// records.
    #[test]
    fn add_record_refusals() {
        let ws = writers();
        let (platform, other) = (&ws[0], &ws[1]);
        let ok = record("platform", PILOT);
        assert_eq!(check_record(platform, Some(&ok)).unwrap().to_bytes(), ok);
        let theirs = record("other", OTHER_CONTEXT);
        assert_eq!(
            check_record(other, Some(&theirs)).unwrap().to_bytes(),
            theirs
        );

        let status = |w: &WriterConfig, body: Option<&[u8]>| {
            let resp = check_record(w, body).unwrap_err();
            assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
            resp.status()
        };
        // Empty or oversize (read_entry gives None).
        assert_eq!(status(platform, None), StatusCode::BAD_REQUEST);
        // Not a record, or not one this build accepts.
        for bad in [
            &b"an ordinary entry"[..],
            b"rpl-record/v2\n",
            b"rpl-record/v1\nkind future-kind/1\n",
            &ok[..ok.len() - 1],
            &[&ok[..], b"x\n"].concat(),
            &ok.iter().map(u8::to_ascii_uppercase).collect::<Vec<_>>(),
        ] {
            assert_eq!(
                status(platform, Some(bad)),
                StatusCode::BAD_REQUEST,
                "{bad:?}"
            );
        }
        // Another writer's record, the writer's record in another context, each writer's
        // token against the other's record: 403.
        assert_eq!(
            status(platform, Some(&record("other", PILOT))),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(platform, Some(&record("platform", OTHER_CONTEXT))),
            StatusCode::FORBIDDEN
        );
        assert_eq!(status(platform, Some(&theirs)), StatusCode::FORBIDDEN);
        assert_eq!(status(other, Some(&ok)), StatusCode::FORBIDDEN);
        // A kind the writer isn't allowed: 403 (no second kind exists yet, so a writer with
        // none of this one's).
        let mut no_kind = writer("platform", "WRITER_TOKEN_PLATFORM", PILOT);
        no_kind.kinds = vec!["some-other-kind/1".into()];
        assert_eq!(status(&no_kind, Some(&ok)), StatusCode::FORBIDDEN);
        // The body limit.
        assert_eq!(
            max_record_body(),
            rpl_tlog::record::MAX_RECORD_LEN.min(usize::try_from(CONFIG.max_entry_size).unwrap())
        );
    }

    /// A malformed record's `400` names the defect, never a value from the body.
    #[test]
    fn malformed_record_reasons_never_echo_the_body() {
        let body = String::from_utf8(record("platform", PILOT))
            .unwrap()
            .replace("hugging-face", "Secret-Slug");
        let e = Record::from_bytes(body.as_bytes()).unwrap_err();
        let resp = malformed_record(&e);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let text = block_on(axum::body::to_bytes(resp.into_body(), usize::MAX)).unwrap();
        let text = std::str::from_utf8(&text).unwrap();
        assert_eq!(text, "malformed record: a field's value is invalid\n");
        let e = Record::from_bytes(b"rpl-record/v1\nkind secret-kind/1\n").unwrap_err();
        let text = block_on(axum::body::to_bytes(
            malformed_record(&e).into_body(),
            usize::MAX,
        ))
        .unwrap();
        assert!(!std::str::from_utf8(&text).unwrap().contains("secret"));
    }

    /// RPL's mode reserves the three prefixes on `add-entry`; external-genesis mode reserves
    /// none, and has no `/add-record` (`404`).
    #[test]
    fn reserved_prefixes_by_mode() {
        let record_entry = record("platform", PILOT);
        let refusals = [
            (&b"rpl-seal-record/v1\n1\n"[..], "rpl-seal-record/"),
            (&rpl_tlog::seal::seal_nudge_entry(7)[..], "rpl-seal-nudge/"),
            (&record_entry[..], "rpl-record/"),
            (b"rpl-record/v9\nanything", "rpl-record/"),
        ];
        for (data, prefix) in refusals {
            let resp = reserved_prefix(true, data).expect("refused in RPL's mode");
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let text = block_on(axum::body::to_bytes(resp.into_body(), usize::MAX)).unwrap();
            assert!(
                std::str::from_utf8(&text).unwrap().contains(prefix),
                "{prefix}"
            );
            assert!(
                reserved_prefix(false, data).is_none(),
                "opaque in external mode"
            );
        }
        assert!(reserved_prefix(true, b"an ordinary entry").is_none());
        assert!(reserved_prefix(true, b"rpl-record").is_none());
        assert!(records_unavailable(true).is_none());
        assert_eq!(
            records_unavailable(false).unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }

    /// The secrets a writer may not use are exactly the Worker's others.
    #[test]
    fn the_other_secrets_are_the_workers() {
        assert_eq!(
            crate::config::OTHER_SECRETS,
            [
                crate::signer::SIGNING_KEY_SECRET,
                SUBMIT_TOKEN_SECRET,
                SEAL_TOKEN_SECRET
            ]
        );
    }

    #[test]
    fn seal_records_are_refused_by_add_entry() {
        let resp = reserved_entry();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        assert!(is_reserved_entry(b"rpl-seal-record/v1\n1\n"));
        assert!(!is_reserved_entry(b"an ordinary entry"));
        assert_ne!(SEAL_TOKEN_SECRET, SUBMIT_TOKEN_SECRET);
        // Seal nudges too: only /seal/nudge appends one.
        let resp = nudge_entry();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        assert!(is_seal_nudge(&rpl_tlog::seal::seal_nudge_entry(7)));
        assert!(!is_reserved_entry(&rpl_tlog::seal::seal_nudge_entry(7)));
        assert!(!is_seal_nudge(b"an ordinary entry"));
    }

    /// Only the floor refusal carries `rpl-seal-floor`, and only a canonical decimal passes.
    #[test]
    fn the_floor_header_marks_only_floor_refusals() {
        let floor = refusal_response(StatusCode::CONFLICT, "below\n".into(), Some("42"));
        assert_eq!(floor.status(), StatusCode::CONFLICT);
        assert_eq!(floor.headers()[SEAL_FLOOR_HEADER], "42");
        assert_eq!(floor.headers()[header::CACHE_CONTROL], "no-store");
        let gate = refusal_response(StatusCode::CONFLICT, "busy\n".into(), None);
        assert!(gate.headers().get(SEAL_FLOOR_HEADER).is_none());
        for bad in ["", "042", "-1", "x", "18446744073709551616"] {
            let r = refusal_response(StatusCode::CONFLICT, String::new(), Some(bad));
            assert!(r.headers().get(SEAL_FLOOR_HEADER).is_none(), "{bad:?}");
        }
        let other = refusal_response(StatusCode::UNPROCESSABLE_ENTITY, String::new(), Some("4"));
        assert!(other.headers().get(SEAL_FLOOR_HEADER).is_none());
    }

    #[test]
    fn receipt_responses_cache_only_when_public() {
        let get = receipt_response(b"x".to_vec(), 7, true);
        assert_eq!(
            get.headers()[header::CACHE_CONTROL],
            "public, max-age=604800, immutable"
        );
        assert_eq!(get.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert_eq!(get.headers()[LEAF_INDEX_HEADER], "7");
        let post = receipt_response(b"x".to_vec(), 7, false);
        assert_eq!(post.headers()[header::CACHE_CONTROL], "no-store");
        assert!(
            post.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
        assert_eq!(
            receipt_pending(7).headers()[header::CACHE_CONTROL],
            "no-store"
        );
        assert_eq!(
            plain(StatusCode::NOT_FOUND, "x").headers()[header::CACHE_CONTROL],
            "no-store"
        );
    }

    #[test]
    fn tile_paths_are_validated() {
        for ok in [
            "tile/0/000",
            "tile/0/x001/234",
            "tile/0/000.p/7",
            "tile/2/000.p/1",
            "tile/entries/000",
            "tile/entries/x001/234.p/255",
        ] {
            assert!(valid_tile_path(ok), "{ok}");
        }
        for bad in [
            "tile/0/0",
            "tile/0/000.p/0",
            "tile/0/000.p/256",
            "tile/64/000",
            "tile/0/../checkpoint",
            "tile/entries",
            "tile/0/000/",
            "tile/data/000",
            "checkpoint",
        ] {
            assert!(!valid_tile_path(bad), "{bad}");
        }
        let long = format!("tile/0/{}", "x000/".repeat(40));
        assert!(!valid_tile_path(&long));
    }

    #[test]
    fn indexes_parse_strictly() {
        assert_eq!(parse_index("0"), Some(0));
        assert_eq!(parse_index("18446744073709551615"), Some(u64::MAX));
        for bad in ["", "01", "-1", "+1", "1a", "18446744073709551616", " 1"] {
            assert_eq!(parse_index(bad), None, "{bad:?}");
        }
    }
}
