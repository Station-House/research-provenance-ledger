// The entrypoint follows the shape of Azul's `ct_worker` frontend (Copyright (c) 2025
// Cloudflare, Inc.; BSD-3-Clause, https://opensource.org/licenses/BSD-3-Clause).

//! The Worker's HTTP API (the crate README documents it): `POST /add-entry`,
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
use rpl_tlog::{Checkpoint, LeafIndex, Note};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use tlog_checkpoint::CheckpointText;
use tlog_entry::{PendingLogEntry, PendingLogEntryBlob, TlogTilesPendingLogEntry};
use tower_service::Service as _;
#[allow(clippy::wildcard_imports)]
use worker::*;

use crate::{
    CONFIG, RplSequenceMetadata,
    batch::{BATCH_KEY_PREFIX, BatchObject, batch_key, lookup_window_start, parse_batch_key},
};

/// The Worker secret holding the interim submission token.
pub const SUBMIT_TOKEN_SECRET: &str = "SUBMIT_TOKEN";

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
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        msg,
    )
        .into_response()
}

fn internal(e: impl std::fmt::Display) -> AxumResponse {
    log::error!("{}: internal error: {e}", CONFIG.name);
    plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n")
}

/// Whether `headers` carry `Authorization: Bearer <SUBMIT_TOKEN>`, compared in constant time
/// (over SHA-256 digests, so the comparison doesn't leak the token's length either). Fails
/// closed: with the secret unset or empty, nothing is authorized.
fn authorized(headers: &HeaderMap, expected: Option<&str>) -> bool {
    let Some(expected) = expected.filter(|t| !t.is_empty()) else {
        return false;
    };
    let Some(given) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    let a = Sha256::digest(given.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    bool::from(a.as_slice().ct_eq(b.as_slice()))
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

fn receipt_response(wire: Vec<u8>, index: LeafIndex) -> AxumResponse {
    let mut resp = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, RECEIPT_CONTENT_TYPE)],
        wire,
    )
        .into_response();
    resp.headers_mut()
        .insert(LEAF_INDEX_HEADER, HeaderValue::from(index));
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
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

/// `POST /add-entry`.
#[worker::send]
async fn add_entry(State(env): State<Env>, headers: HeaderMap, body: Body) -> AxumResponse {
    let token = env.secret(SUBMIT_TOKEN_SECRET).ok().map(|s| s.to_string());
    if token.as_deref().is_none_or(str::is_empty) {
        log::error!(
            "{}: {SUBMIT_TOKEN_SECRET} is unset: refusing every submission",
            CONFIG.name
        );
    }
    if !authorized(&headers, token.as_deref()) {
        return plain(StatusCode::UNAUTHORIZED, "unauthorized\n");
    }
    let max = usize::try_from(CONFIG.max_entry_size).unwrap_or(usize::MAX);
    let Some(data) = read_entry(body, max).await else {
        return plain(
            StatusCode::BAD_REQUEST,
            "the entry must be 1 to max_entry_size bytes\n",
        );
    };
    match sequence_and_receipt(&env, data.to_vec()).await {
        Ok(resp) => resp,
        Err(e) => internal(e),
    }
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
    // The receipt, from the batch the sequencer wrote before releasing the metadata.
    let bucket = load_public_bucket(env, &CONFIG.name)?;
    let Some(batch) = read_batch(&bucket, metadata.old_tree_size).await? else {
        return Ok(receipt_pending(metadata.leaf_index));
    };
    let Some(wire) = batch.receipt(metadata.leaf_index, Some(&pending.data)) else {
        log::error!(
            "{}: batch {} doesn't hold entry {} with this entry's hash",
            CONFIG.name,
            metadata.old_tree_size,
            metadata.leaf_index
        );
        return Ok(receipt_pending(metadata.leaf_index));
    };
    Ok(receipt_response(
        wire.to_bytes().map_err(|e| e.to_string())?,
        metadata.leaf_index,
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

/// The `first_index` of the last batch at or before `index`: an R2 list over the keys of the
/// batches that could hold it (at most `MAX_BATCH_LEN`, so at most three pages).
async fn find_batch_start(bucket: &Bucket, index: LeafIndex) -> Result<Option<LeafIndex>> {
    let start = lookup_window_start(index);
    let mut cursor: Option<String> = None;
    let mut found = None;
    loop {
        let mut list = bucket.list().prefix(BATCH_KEY_PREFIX).limit(1000);
        if let Some(c) = &cursor {
            list = list.cursor(c.clone());
        } else if start > 0 {
            list = list.start_after(batch_key(start - 1));
        }
        let page = list.execute().await?;
        for obj in page.objects() {
            match parse_batch_key(&obj.key()) {
                Some(first) if first <= index => found = Some(first),
                Some(_) => return Ok(found),
                None => {}
            }
        }
        cursor = page.cursor().filter(|_| page.truncated());
        if cursor.is_none() {
            return Ok(found);
        }
    }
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
    if let Some(first) = find_batch_start(&bucket, index).await?
        && let Some(batch) = read_batch(&bucket, first).await?
        && let Some(wire) = batch.receipt(index, None)
    {
        return Ok(receipt_response(
            wire.to_bytes().map_err(|e| e.to_string())?,
            index,
        ));
    }
    if index < tree_size(&bucket).await? {
        // Sequenced, but its batch isn't written yet (the callback is being retried).
        Ok(receipt_pending(index))
    } else {
        Ok(plain(StatusCode::NOT_FOUND, "not sequenced\n"))
    }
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

/// `GET /tile/...`.
#[worker::send]
async fn get_tile(State(env): State<Env>, Path(path): Path<String>) -> AxumResponse {
    serve_object(&env, &format!("tile/{path}"))
        .await
        .unwrap_or_else(internal)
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
