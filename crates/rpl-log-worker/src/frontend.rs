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
use tlog_tiles::{PathElem, Tile};
use tower_service::Service as _;
#[allow(clippy::wildcard_imports)]
use worker::*;
use zeroize::Zeroizing;

use crate::{
    CONFIG, RplSequenceMetadata,
    batch::{
        BATCH_KEY_PREFIX, BatchObject, ListFrom, ListPage, batch_key, find_batch_start,
        parse_batch_key,
    },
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

/// Whether `headers` carry exactly one `Authorization: Bearer <SUBMIT_TOKEN>`, compared in constant time
/// (over SHA-256 digests, so the comparison doesn't leak the token's length either). Fails
/// closed: with the secret unset or empty, nothing is authorized.
fn authorized(headers: &HeaderMap, expected: Option<&str>) -> bool {
    let Some(expected) = expected.filter(|t| !t.is_empty()) else {
        return false;
    };
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(only), None) = (values.next(), values.next()) else {
        // None, or more than one: ambiguous, refused.
        return false;
    };
    let Some(given) = Some(only)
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

/// `POST /add-entry`.
#[worker::send]
async fn add_entry(State(env): State<Env>, headers: HeaderMap, body: Body) -> AxumResponse {
    let token = env
        .secret(SUBMIT_TOKEN_SECRET)
        .ok()
        .map(|s| Zeroizing::new(s.to_string()));
    if token.as_deref().is_none_or(String::is_empty) {
        log::error!(
            "{}: {SUBMIT_TOKEN_SECRET} is unset: refusing every submission",
            CONFIG.name
        );
    }
    if !authorized(&headers, token.as_ref().map(|t| t.as_str())) {
        return unauthorized();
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
