//! End-to-end test of the sequencer under `wrangler dev`, ignored by default.
//!
//! `scripts/e2e.sh` runs it: it sets up a dev key and genesis, starts `wrangler dev` with fresh
//! local state, and runs
//!
//! ```sh
//! BASE_URL=http://localhost:8787 SUBMIT_TOKEN=... SEAL_TOKEN=... WRITER_TOKEN=... \
//!   RPL_GENESIS_FILE=.dev/genesis.bin \
//!   cargo test -p rpl-log-worker --test e2e -- --ignored --nocapture
//! ```
//!
//! The seal checks (`check_seals`) need a dev genesis that pins the TEST-ONLY fixture
//! authorities (`rpl-ops dev-setup --test-only-tsa-dir ../rpl-tlog/tests/fixtures/tsa`, as
//! `scripts/e2e.sh` runs it): the test mints its own TEST-ONLY tokens with their committed
//! keys.
//!
//! The record checks (`check_records`) need `WRITER_TOKEN`, the token of `config.dev.json`'s
//! first writer (its secret, `WRITER_TOKEN_PLATFORM`, in `.dev.vars`; `scripts/e2e.sh` adds it).
//!
//! The lost-seal checks need the **TEST-ONLY** hooks: a Worker built with the `test-only-hooks`
//! feature (the `dev` environment's build) from a config that asks for them (`scripts/e2e.sh`
//! builds it with `RPL_CONFIG_FILE=.dev/config.json`, a copy of `config.dev.json` with
//! `test_only_hooks` on).
//!
//! `RPL_GENESIS_FILE` is relative to this crate (as in `build.rs`); `P_mmd` and the size limit
//! come from `config.dev.json` (the same in `.dev/config.json`). The log must be fresh only in that the test's own entries are
//! new (it submits random-salted entries), so reruns against the same state also pass.

#![cfg(not(target_arch = "wasm32"))]

/// TEST-ONLY RFC 3161 tokens by `rpl-tlog`'s fixture authorities.
#[path = "../../rpl-tlog/tests/common/tsa.rs"]
mod tsa;

use std::{collections::BTreeMap, path::PathBuf, time::Duration};

use base64::{Engine, prelude::BASE64_STANDARD};
use reqwest::{Client, StatusCode};
use rpl_tlog::{
    BatchTree, Checkpoint, CosignedCheckpoint, Genesis, Hash, Note, Receipt, ReceiptBatch,
    SealRecord, SealRequest, SealScanner, TileError, WitnessPolicy, checkpoint_time, latest_time,
    record::{AssessmentCommitment, EntryClass, MAX_RECORD_LEN, classify},
    record_hash,
    seal::ScanError,
    tiles::{TileSet, consistency_tiles, entry_tiles, inclusion_tiles, root_tiles},
};
use tlog_core::verify_inclusion_proof;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct Ctx {
    base: String,
    token: String,
    seal_token: String,
    /// The token of `config.dev.json`'s first writer.
    writer_token: String,
    /// That writer's name and first context.
    writer: String,
    context: String,
    client: Client,
    genesis: Genesis,
    policy: WitnessPolicy,
    p_mmd: u64,
    max_entry: usize,
}

impl Ctx {
    fn new() -> Self {
        let base = std::env::var("BASE_URL").unwrap_or_else(|_| "http://localhost:8787".into());
        let token = std::env::var("SUBMIT_TOKEN").expect("SUBMIT_TOKEN must be set");
        let seal_token = std::env::var("SEAL_TOKEN").expect("SEAL_TOKEN must be set");
        let writer_token = std::env::var("WRITER_TOKEN").expect("WRITER_TOKEN must be set");
        let genesis_file =
            std::env::var("RPL_GENESIS_FILE").unwrap_or_else(|_| ".dev/genesis.bin".into());
        let genesis = Genesis::from_bytes(&std::fs::read(crate_dir().join(genesis_file)).unwrap())
            .expect("a valid genesis");
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(crate_dir().join("config.dev.json")).unwrap())
                .unwrap();
        let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
        Self {
            base: base.trim_end_matches('/').to_owned(),
            token,
            seal_token,
            writer_token,
            writer: config["writers"][0]["name"].as_str().unwrap().to_owned(),
            context: config["writers"][0]["contexts"][0]
                .as_str()
                .unwrap()
                .to_owned(),
            client: Client::builder()
                .timeout(Duration::from_secs(120))
                .build()
                .unwrap(),
            genesis,
            policy,
            p_mmd: config["p_mmd_millis"].as_u64().unwrap(),
            max_entry: usize::try_from(config["max_entry_size"].as_u64().unwrap()).unwrap(),
        }
    }

    async fn get(&self, path: &str) -> reqwest::Response {
        self.client
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .unwrap()
    }

    async fn post(&self, body: Vec<u8>, token: Option<&str>) -> reqwest::Response {
        self.post_to("add-entry", body, token).await
    }

    async fn post_to(&self, path: &str, body: Vec<u8>, token: Option<&str>) -> reqwest::Response {
        let mut req = self
            .client
            .post(format!("{}/{path}", self.base))
            .header("content-type", "application/octet-stream")
            .body(body);
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        req.send().await.unwrap()
    }

    /// The receipt by index, retrying while it is `503`.
    async fn receipt_by_index(&self, index: u64) -> Vec<u8> {
        for _ in 0..60 {
            let resp = self.get(&format!("/receipt/{index}")).await;
            match resp.status() {
                StatusCode::OK => {
                    assert_eq!(
                        resp.headers()["cache-control"],
                        "public, max-age=604800, immutable"
                    );
                    assert_eq!(resp.headers()["access-control-allow-origin"], "*");
                    return resp.bytes().await.unwrap().to_vec();
                }
                StatusCode::SERVICE_UNAVAILABLE => {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                s => panic!("GET /receipt/{index}: {s}"),
            }
        }
        panic!("GET /receipt/{index}: still unavailable");
    }

    /// Submits `entry` and returns its wire receipt (from the response, or by index after a
    /// `503`).
    async fn submit(&self, entry: Vec<u8>) -> Vec<u8> {
        self.submit_to("add-entry", &self.token, entry).await
    }

    /// Submits `entry` to `path` with `token` and returns its wire receipt (from the
    /// response, or by index after a `503`).
    async fn submit_to(&self, path: &str, token: &str, entry: Vec<u8>) -> Vec<u8> {
        let resp = self.post_to(path, entry, Some(token)).await;
        match resp.status() {
            StatusCode::OK => resp.bytes().await.unwrap().to_vec(),
            StatusCode::SERVICE_UNAVAILABLE => {
                let index: u64 = resp
                    .headers()
                    .get("rpl-leaf-index")
                    .expect("a 503 names the leaf index")
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                self.receipt_by_index(index).await
            }
            s => panic!("{path}: {s}: {}", resp.text().await.unwrap_or_default()),
        }
    }
}

fn now_millis() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// The log's composite signature line in a checkpoint note: the line under `origin` that isn't
/// Azul's short grease line.
fn log_signature_line(note: &[u8], origin: &str) -> String {
    let prefix = format!("\u{2014} {origin} ");
    std::str::from_utf8(note)
        .unwrap()
        .lines()
        .filter(|l| l.starts_with(&prefix) && l.len() > 1000)
        .collect::<Vec<_>>()
        .concat()
}

/// A batch object (`rpl-receipt-batch-object/v1`, the crate README), parsed independently of
/// the Worker's code: the leaf hashes and the note.
fn parse_batch_object(bytes: &[u8]) -> (Vec<Hash>, Vec<u8>) {
    let text = std::str::from_utf8(bytes).unwrap();
    let (header, note) = text.split_once("\n\n").unwrap();
    let mut lines = header.lines();
    assert_eq!(lines.next(), Some("rpl-receipt-batch-object/v1"));
    let count: usize = lines.next().unwrap().parse().unwrap();
    let hashes: Vec<Hash> = lines
        .map(|l| Hash(BASE64_STANDARD.decode(l).unwrap().try_into().unwrap()))
        .collect();
    assert_eq!(hashes.len(), count);
    (hashes, note.as_bytes().to_vec())
}

/// Entry → (leaf index, wire receipt).
type Receipts = BTreeMap<Vec<u8>, (u64, Vec<u8>)>;

#[tokio::test]
#[ignore = "needs a running `wrangler dev` (scripts/e2e.sh)"]
async fn sequencer_end_to_end() {
    let ctx = std::sync::Arc::new(Ctx::new());
    let salt = now_millis();
    check_auth_and_limits(&ctx, salt).await;
    let mut receipts = submit_and_open(&ctx, salt).await;
    receipts.extend(later_batches(&ctx, salt, &receipts).await);
    let cp = check_checkpoint_and_tiles(&ctx, &receipts).await;
    check_batch_object_and_errors(&ctx, &receipts, &cp).await;
    let mut records = check_records(&ctx, salt).await;
    check_seals(&ctx, salt, &mut records).await;
    check_nudge(&ctx).await;
    check_init(&ctx).await;
}

/// Three more entries, one at a time: each lands in a later batch than the first wave's, and
/// `GET /receipt/<index>` finds each one's batch.
async fn later_batches(ctx: &Ctx, salt: u64, first_wave: &Receipts) -> Receipts {
    let last_first = first_wave
        .values()
        .map(|(_, w)| {
            Receipt::from_wire(w, &ctx.policy)
                .unwrap()
                .batch()
                .first_index
        })
        .max()
        .unwrap();
    let mut out = Receipts::new();
    let mut prev = last_first;
    for i in 0..3 {
        let entry = format!("e2e {salt} later entry {i}").into_bytes();
        let wire = ctx.submit(entry.clone()).await;
        let receipt = Receipt::from_wire(&wire, &ctx.policy).unwrap();
        assert_eq!(receipt.entry_hash(), record_hash(&entry));
        let first = receipt.batch().first_index;
        assert!(first > prev, "a later round, a later batch");
        prev = first;
        assert_eq!(ctx.receipt_by_index(receipt.leaf_index()).await, wire);
        out.insert(entry, (receipt.leaf_index(), wire));
    }
    println!("3 later entries: 3 later batches, each found by GET /receipt/<index>");
    out
}

/// Authentication and size limits.
async fn check_auth_and_limits(ctx: &Ctx, salt: u64) {
    let small = format!("e2e {salt} auth probe").into_bytes();
    assert_eq!(
        ctx.post(small.clone(), Some("wrong-token")).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ctx.post(small.clone(), None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ctx.post(vec![7; ctx.max_entry + 1], Some(&ctx.token))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ctx.post(Vec::new(), Some(&ctx.token)).await.status(),
        StatusCode::BAD_REQUEST
    );
    println!("auth: wrong or missing token -> 401; oversize and empty entries -> 400");
}

/// N entries, concurrently: distinct ones, one of the maximum size, and one submitted twice.
/// Every receipt opens under the genesis, for its entry, with `merge_deadline = sequenced_at +
/// P_mmd`; the duplicate gets the same receipt; `GET /receipt/<index>` returns the same bytes.
async fn submit_and_open(ctx: &std::sync::Arc<Ctx>, salt: u64) -> Receipts {
    // N entries, concurrently: distinct ones, one of the maximum size, and one submitted twice.
    let mut entries: Vec<Vec<u8>> = (0..24)
        .map(|i| format!("e2e {salt} entry {i}").into_bytes())
        .collect();
    let mut max = format!("e2e {salt} max-size ").into_bytes();
    max.resize(ctx.max_entry, b'm');
    entries.push(max);
    let dup = entries[3].clone();
    let mut submissions = entries.clone();
    submissions.push(dup.clone());

    let mut tasks = tokio::task::JoinSet::new();
    for (i, e) in submissions.into_iter().enumerate() {
        let ctx = std::sync::Arc::clone(ctx);
        tasks.spawn(async move { (i, e.clone(), ctx.submit(e).await) });
    }
    let mut results = Vec::new();
    while let Some(r) = tasks.join_next().await {
        results.push(r.unwrap());
    }
    results.sort_by_key(|(i, _, _)| *i);
    println!(
        "submitted {} entries concurrently ({} distinct, one of {} bytes, one twice)",
        results.len(),
        entries.len(),
        ctx.max_entry
    );

    // Every receipt opens under the genesis, for its entry, with merge_deadline = sequenced_at
    // + P_mmd.
    let mut receipts = Receipts::new();
    let now = now_millis();
    for (_, entry, wire) in &results {
        let receipt = Receipt::from_wire(wire, &ctx.policy).expect("receipt opens");
        assert_eq!(receipt.entry_hash(), record_hash(entry));
        assert_eq!(receipt.genesis_pin(), &ctx.genesis.pin());
        assert_eq!(
            receipt.merge_deadline() - receipt.sequenced_at(),
            ctx.p_mmd,
            "merge_deadline - sequenced_at = P_mmd"
        );
        assert!(receipt.check_terms(ctx.p_mmd, now, 120_000));
        assert!(receipt.leaf_index() > 0, "leaf 0 is the genesis");
        if let Some((idx, w)) = receipts.get(entry) {
            // The duplicate dedups to the same index and the same receipt.
            assert_eq!(*idx, receipt.leaf_index());
            assert_eq!(w, wire, "a resubmitted entry gets the same receipt");
        }
        receipts.insert(entry.clone(), (receipt.leaf_index(), wire.clone()));
    }
    assert_eq!(receipts.len(), entries.len());
    let mut indexes: Vec<u64> = receipts.values().map(|(i, _)| *i).collect();
    indexes.sort_unstable();
    indexes.dedup();
    assert_eq!(
        indexes.len(),
        entries.len(),
        "distinct entries, distinct indexes"
    );
    println!(
        "{} receipts open under the genesis; P_mmd = {} ms; the duplicate got the same receipt",
        results.len(),
        ctx.p_mmd
    );

    // A third submission of the duplicate, after sequencing: still the same receipt.
    assert_eq!(ctx.submit(dup.clone()).await, receipts[&dup].1);

    // GET /receipt/<index> gives back the same receipt.
    for (index, wire) in receipts.values() {
        assert_eq!(&ctx.receipt_by_index(*index).await, wire);
    }
    println!("GET /receipt/<index> returns the same bytes for every entry");
    receipts
}

/// The checkpoint opens under the genesis (no cosignatures yet); every entry is in it, leaf 0
/// is the genesis, and the entries read back from the data tiles match.
async fn check_checkpoint_and_tiles(ctx: &Ctx, receipts: &Receipts) -> Checkpoint {
    // The checkpoint: the log signature verifies under the genesis (no cosignatures yet).
    let resp = ctx.get("/checkpoint").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let cp_note = resp.bytes().await.unwrap();
    let cosigned = ctx.policy.open(&cp_note).expect("checkpoint opens");
    let cp = cosigned.checkpoint().clone();
    assert_eq!(cp.origin, ctx.genesis.origin());
    assert_eq!(cosigned.binding().genesis_pin(), ctx.genesis.pin());
    assert!(receipts.values().all(|(i, _)| *i < cp.size));
    // Azul's grease lines: one under the origin, ignored; none invalid.
    assert!(
        cosigned.invalid_signers().is_empty(),
        "{:?}",
        cosigned.invalid_signers()
    );
    assert!(
        cosigned
            .ignored_signers()
            .iter()
            .any(|s| s == ctx.genesis.origin()),
        "{:?}",
        cosigned.ignored_signers()
    );
    println!(
        "checkpoint size {} opens under the genesis; invalid_signers empty, ignored_signers {:?} \
         (Azul's grease)",
        cp.size,
        cosigned.ignored_signers()
    );

    // Idle rounds re-use the cached checkpoint signature: two checkpoints of the same tree, a
    // few rounds apart, carry the same log signature line.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let later = ctx.get("/checkpoint").await.bytes().await.unwrap();
    let later_cp = ctx.policy.open(&later).unwrap();
    assert_eq!(later_cp.checkpoint(), &cp, "no submissions in between");
    assert_eq!(
        log_signature_line(&cp_note, ctx.genesis.origin()),
        log_signature_line(&later, ctx.genesis.origin()),
        "idle checkpoints share the log's signature line"
    );
    assert_ne!(cp_note, later, "but Azul's grease lines differ");
    println!("idle rounds: the same log signature line, fresh grease lines");

    // Tiles: every entry is in the checkpoint, leaf 0 is the genesis, and the entries read back
    // from the data tiles match.
    let mut set = TileSet::default();
    let fetch = async |set: &mut TileSet, paths: Vec<String>| {
        for p in paths {
            if set.contains(&p) {
                continue;
            }
            let resp = ctx.get(&format!("/{p}")).await;
            assert_eq!(resp.status(), StatusCode::OK, "{p}");
            assert!(
                resp.headers()["cache-control"]
                    .to_str()
                    .unwrap()
                    .contains("immutable"),
                "{p}"
            );
            set.insert(p, resp.bytes().await.unwrap().to_vec());
        }
    };
    for (entry, (index, _)) in receipts {
        fetch(&mut set, inclusion_tiles(*index, cp.size).unwrap()).await;
        let proof = set.inclusion_proof(&cp, *index).unwrap();
        verify_inclusion_proof(&proof, cp.size, cp.root, *index, record_hash(entry))
            .expect("entry included in the checkpoint");
    }
    fetch(&mut set, inclusion_tiles(0, cp.size).unwrap()).await;
    let proof0 = set.inclusion_proof(&cp, 0).unwrap();
    assert!(ctx.genesis.is_entry_zero_of(&cp, &proof0));
    fetch(&mut set, entry_tiles(0..cp.size, cp.size).unwrap()).await;
    let all = set.entries(&cp, 0..cp.size).unwrap();
    assert_eq!(all[0], ctx.genesis.as_bytes());
    for (entry, (index, _)) in receipts {
        assert_eq!(&all[usize::try_from(*index).unwrap()], entry);
    }
    println!(
        "all {} entries are included in the checkpoint; leaf 0 is the genesis",
        receipts.len()
    );
    cp
}

/// The public batch object for one receipt, and the error statuses of `GET /receipt`.
async fn check_batch_object_and_errors(ctx: &Ctx, receipts: &Receipts, cp: &Checkpoint) {
    let (_, any_wire) = receipts.values().next().unwrap();
    let receipt = Receipt::from_wire(any_wire, &ctx.policy).unwrap();
    let first = receipt.batch().first_index;
    let resp = ctx.get(&format!("/receipt-batch/{first:020}")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let (hashes, note) = parse_batch_object(&resp.bytes().await.unwrap());
    assert_eq!(note, receipt.batch_note());
    let batch = ReceiptBatch::open(&note, &ctx.policy).unwrap();
    assert_eq!(u64::try_from(hashes.len()).unwrap(), batch.count);
    assert_eq!(
        hashes[usize::try_from(receipt.leaf_index() - first).unwrap()],
        receipt.entry_hash()
    );
    assert!(Note::from_bytes(&note).is_ok());
    assert_eq!(BatchTree::new(&hashes).unwrap().root(), batch.batch_root);
    println!(
        "receipt batch {first}: {} entries, root matches",
        batch.count
    );

    // Not-yet-sequenced and malformed indexes.
    assert_eq!(
        ctx.get(&format!("/receipt/{}", cp.size + 1_000_000))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        ctx.get("/receipt/01").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ctx.get("/receipt-batch/123").await.status(),
        StatusCode::NOT_FOUND
    );
    println!("unsequenced index -> 404; malformed index -> 400");
}

// =========================================================================
// Seal records (D57)
// =========================================================================

impl Ctx {
    /// The current checkpoint, opened under the genesis.
    async fn checkpoint(&self) -> CosignedCheckpoint {
        let note = self.get("/checkpoint").await.bytes().await.unwrap();
        self.policy.open(&note).expect("checkpoint opens")
    }

    /// A checkpoint covering `index` (`size > index`), submitting an entry to close a round.
    async fn covering(&self, index: u64, salt: u64) -> CosignedCheckpoint {
        self.submit(format!("e2e {salt} cover {index}").into_bytes())
            .await;
        for _ in 0..60 {
            let cp = self.checkpoint().await;
            if cp.checkpoint().size > index {
                return cp;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("no checkpoint covers {index}");
    }

    async fn fetch_tiles(&self, set: &mut TileSet, paths: Vec<String>) {
        for p in paths {
            if !set.contains(&p) {
                let resp = self.get(&format!("/{p}")).await;
                assert_eq!(resp.status(), StatusCode::OK, "{p}");
                set.insert(p, resp.bytes().await.unwrap().to_vec());
            }
        }
    }

    /// A seal request over `cp` with TEST-ONLY tokens by `certs`, `genTime` now.
    fn seal_request(cp: &Checkpoint, certs: &[&str]) -> SealRequest {
        let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
        let now = now_millis() / 1000;
        SealRequest {
            checkpoint: cp.clone(),
            tokens: certs.iter().map(|c| tsa::token(c, &imprint, now)).collect(),
        }
    }

    async fn seal(&self, body: Vec<u8>, token: Option<&str>) -> reqwest::Response {
        self.post_to("seal", body, token).await
    }

    async fn nudge(&self, token: Option<&str>) -> reqwest::Response {
        self.post_to("seal/nudge", Vec::new(), token).await
    }

    /// **TEST-ONLY** (the `test-only-hooks` feature, `.dev/config.json`'s `test_only_hooks` and
    /// the TEST-ONLY dev genesis): a seal whose record the Sequencer drops after the floor write.
    async fn lose_seal(&self, body: Vec<u8>) -> reqwest::Response {
        self.client
            .post(format!("{}/seal", self.base))
            .header("content-type", "application/octet-stream")
            .header("authorization", format!("Bearer {}", self.seal_token))
            .header("rpl-test-only-drop-seal-record", "1")
            .body(body)
            .send()
            .await
            .unwrap()
    }
}

/// The floor header on a `409`, if any.
fn floor_header(resp: &reqwest::Response) -> Option<u64> {
    resp.headers()
        .get("rpl-seal-floor")
        .map(|v| v.to_str().unwrap().parse().unwrap())
}

/// `POST /seal` end to end: auth, refusals, one record per size under concurrency, the floor,
/// the `add-entry` refusal of seal records, and the records verifying and counting through
/// `rpl-tlog` once a later checkpoint covers them.
async fn check_seals(ctx: &Ctx, salt: u64, records: &mut Vec<(u64, Vec<u8>)>) {
    let sealed = ctx.checkpoint().await.checkpoint().clone();
    let body = Ctx::seal_request(&sealed, &["a", "b", "c"])
        .to_bytes()
        .unwrap();
    seal_refusals(ctx, &sealed, &body).await;
    let (index, receipt) = seal_once_under_concurrency(ctx, &sealed, &body).await;
    let mut set = TileSet::default();
    let entry = verify_seal(ctx, &mut set, &sealed, index, &receipt, salt).await;
    // add-entry refuses the record's bytes, and anything with the seal-record prefix.
    assert_eq!(
        ctx.post(entry, Some(&ctx.token)).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ctx.post(b"rpl-seal-record/v2\nanything".to_vec(), Some(&ctx.token))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ctx.post(
            rpl_tlog::seal::seal_nudge_entry(sealed.size),
            Some(&ctx.token)
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    println!(
        "add-entry refuses the seal record's bytes, the rpl-seal-record/ prefix and the \
         rpl-seal-nudge/ prefix (400)"
    );
    // A record between this seal and the next.
    let between = ctx.record(salt, "between-seals");
    let wire = ctx
        .submit_to("add-record", &ctx.writer_token, between.to_bytes())
        .await;
    let receipt = Receipt::from_wire(&wire, &ctx.policy).unwrap();
    assert_eq!(receipt.entry_hash(), between.leaf_hash());
    assert!(receipt.leaf_index() > index);
    records.push((receipt.leaf_index(), between.to_bytes()));
    let head = later_seal_and_scan(ctx, &mut set, &sealed, index, salt).await;
    // The scan above read the records as ordinary entries: they are in the tiles, each
    // classifies as its record.
    for (i, bytes) in records.iter() {
        let entry = set.entries(&head, *i..*i + 1).unwrap().remove(0);
        assert_eq!(&entry, bytes);
        match classify(&entry) {
            EntryClass::Record(r) => assert_eq!(r.writer(), ctx.writer),
            other => panic!("leaf {i}: {other:?}"),
        }
    }
    println!(
        "the scan covered {} records (before and between the seals), none counted, no alarm; \
         each classifies as its record",
        records.len()
    );
}

// =========================================================================
// Records (POST /add-record)
// =========================================================================

impl Ctx {
    /// An assessment commitment by the dev writer, in its context, for an incident named after
    /// this run, its commitment derived from `salt` and `tag`.
    fn record(&self, salt: u64, tag: &str) -> AssessmentCommitment {
        assessment(&self.writer, &self.context, salt, tag)
    }
}

/// An assessment commitment by `writer` in `context`, for an incident named after this run, its
/// commitment derived from `salt` and `tag`.
fn assessment(writer: &str, context: &str, salt: u64, tag: &str) -> AssessmentCommitment {
    use sha2::{Digest, Sha256};
    let commitment: [u8; 32] = Sha256::digest(format!("e2e {salt} {tag}")).into();
    AssessmentCommitment::new(writer, context, &format!("e2e-{salt}"), commitment).unwrap()
}

/// `POST /add-record` end to end: only the dev writer's token opens it (`401` otherwise, and
/// `SUBMIT_TOKEN` and `SEAL_TOKEN` never do); a malformed, empty or oversize body is `400`; a
/// record naming another writer or context is `403`; a valid record gets a receipt that opens
/// under the genesis for the record's leaf hash, the same bytes again get the same leaf index
/// and receipt; `/add-entry` refuses the record's bytes and the `rpl-record/` prefix. Returns
/// the record's leaf index and bytes.
async fn check_records(ctx: &Ctx, salt: u64) -> Vec<(u64, Vec<u8>)> {
    let record = ctx.record(salt, "first");
    let bytes = record.to_bytes();
    for token in [
        None,
        Some("wrong-token"),
        Some(ctx.token.as_str()),
        Some(ctx.seal_token.as_str()),
    ] {
        let resp = ctx.post_to("add-record", bytes.clone(), token).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(resp.headers()["www-authenticate"], "Bearer");
    }
    println!("add-record: no token, a wrong one, SUBMIT_TOKEN and SEAL_TOKEN -> 401 (Bearer)");
    let writer = Some(ctx.writer_token.as_str());
    for bad in [
        Vec::new(),
        vec![b'x'; MAX_RECORD_LEN + 1],
        b"rpl-record/v1\nkind assessment-commitment/1\n".to_vec(),
        b"an ordinary entry".to_vec(),
        bytes[..bytes.len() - 1].to_vec(),
    ] {
        let resp = ctx.post_to("add-record", bad, writer).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
    for (w, c) in [
        ("someone-else", ctx.context.as_str()),
        (ctx.writer.as_str(), "example.org/another-context"),
    ] {
        let other = assessment(w, c, salt, "scope").to_bytes();
        let resp = ctx.post_to("add-record", other, writer).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{w} {c}");
    }
    println!("add-record: empty, oversize and malformed -> 400; another writer or context -> 403");

    let wire = ctx
        .submit_to("add-record", &ctx.writer_token, bytes.clone())
        .await;
    let receipt = Receipt::from_wire(&wire, &ctx.policy).expect("the record's receipt opens");
    assert_eq!(receipt.entry_hash(), record.leaf_hash());
    assert_eq!(receipt.entry_hash(), record_hash(&bytes));
    assert_eq!(receipt.genesis_pin(), &ctx.genesis.pin());
    assert!(receipt.leaf_index() > 0);
    let index = receipt.leaf_index();
    // The same bytes again: deduplicated, the same receipt.
    let again = ctx
        .submit_to("add-record", &ctx.writer_token, bytes.clone())
        .await;
    assert_eq!(
        Receipt::from_wire(&again, &ctx.policy)
            .unwrap()
            .leaf_index(),
        index,
        "a resubmitted record dedups to the same leaf"
    );
    assert_eq!(again, wire, "and gets the same receipt");
    assert_eq!(ctx.receipt_by_index(index).await, wire);
    println!(
        "add-record: a receipt at leaf {index} opens under the genesis for the record's leaf \
         hash; the same bytes again -> the same leaf and receipt"
    );

    // add-entry refuses the record's bytes and the prefix.
    for body in [bytes.clone(), b"rpl-record/v2\nanything".to_vec()] {
        let resp = ctx.post(body, Some(&ctx.token)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(resp.text().await.unwrap().contains("reserved for records"));
    }
    println!("add-entry refuses the record's bytes and the rpl-record/ prefix (400)");
    vec![(index, bytes)]
}

/// Auth fails closed and needs `SEAL_TOKEN`; malformed, weak and inconsistent requests are
/// refused (nothing appended, the floor unmoved).
async fn seal_refusals(ctx: &Ctx, sealed: &Checkpoint, body: &[u8]) {
    assert_eq!(
        ctx.seal(body.to_vec(), None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ctx.seal(body.to_vec(), Some(&ctx.token)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ctx.seal(b"rpl-seal-request/v1\n".to_vec(), Some(&ctx.seal_token))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let weak = Ctx::seal_request(sealed, &["a", "b"]).to_bytes().unwrap();
    assert_eq!(
        ctx.seal(weak, Some(&ctx.seal_token)).await.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let forged = Checkpoint {
        root: Hash([1; 32]),
        ..sealed.clone()
    };
    let bad_root = Ctx::seal_request(&forged, &["a", "b", "c"])
        .to_bytes()
        .unwrap();
    assert_eq!(
        ctx.seal(bad_root, Some(&ctx.seal_token)).await.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    println!(
        "seal: auth fails closed (401, SUBMIT_TOKEN doesn't open it), malformed 400, too few \
         authorities and a bad root 422"
    );
}

/// Two simultaneous requests for one size: exactly one record; a repeat is refused.
async fn seal_once_under_concurrency(
    ctx: &Ctx,
    sealed: &Checkpoint,
    body: &[u8],
) -> (u64, Receipt) {
    let (first, second) = tokio::join!(
        ctx.seal(body.to_vec(), Some(&ctx.seal_token)),
        ctx.seal(body.to_vec(), Some(&ctx.seal_token))
    );
    let mut statuses = [first.status(), second.status()];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    let ok = if first.status() == StatusCode::OK {
        first
    } else {
        second
    };
    let receipt = Receipt::from_wire(&ok.bytes().await.unwrap(), &ctx.policy)
        .expect("the seal's receipt opens");
    let index = receipt.leaf_index();
    assert!(index >= sealed.size);
    let repeat = ctx.seal(body.to_vec(), Some(&ctx.seal_token)).await;
    assert_eq!(repeat.status(), StatusCode::CONFLICT);
    assert_eq!(
        floor_header(&repeat),
        Some(sealed.size),
        "the floor refusal names it"
    );
    println!(
        "seal: two concurrent requests for size {} gave one record, at {index}; a repeat is 409 \
         with rpl-seal-floor: {}",
        sealed.size, sealed.size
    );
    (index, receipt)
}

/// Once a later checkpoint covers it, the record verifies (O27 proofs, no full tree) with
/// three authorities and `T_ckpt` now; returns the record's bytes.
async fn verify_seal(
    ctx: &Ctx,
    set: &mut TileSet,
    sealed: &Checkpoint,
    index: u64,
    receipt: &Receipt,
    salt: u64,
) -> Vec<u8> {
    let mirrored = ctx.covering(index, salt).await;
    let head = mirrored.checkpoint();
    ctx.fetch_tiles(set, entry_tiles(index..index + 1, head.size).unwrap())
        .await;
    ctx.fetch_tiles(set, inclusion_tiles(index, head.size).unwrap())
        .await;
    ctx.fetch_tiles(set, consistency_tiles(sealed.size, head.size).unwrap())
        .await;
    let entry = set.entries(head, index..index + 1).unwrap().remove(0);
    assert_eq!(record_hash(&entry), receipt.entry_hash());
    let record = SealRecord::from_bytes(&entry).unwrap();
    assert_eq!(record.checkpoint(), sealed);
    let inclusion = set.inclusion_proof(head, index).unwrap();
    let consistency = set.consistency_proof(sealed, head).unwrap();
    let seal = record
        .verify(index, &ctx.policy, &mirrored, &inclusion, &consistency)
        .expect("the seal record verifies");
    // Valid and final, with three authorities; its times count only once the scan counts it
    // (later_seal_and_scan).
    assert_eq!(seal.authorities().len(), 3);
    println!(
        "seal record {index} is valid and final against a checkpoint of size {}: 3 authorities",
        head.size
    );
    entry
}

/// A smaller size than the floor is refused; a later, larger seal is accepted; scanning the
/// whole log, both records count, in order, and nothing alarms. Returns the checkpoint scanned
/// (`set` holds every entry under it).
async fn later_seal_and_scan(
    ctx: &Ctx,
    set: &mut TileSet,
    sealed: &Checkpoint,
    index: u64,
    salt: u64,
) -> Checkpoint {
    let mirrored = ctx.checkpoint().await;
    let head = mirrored.checkpoint();
    ctx.fetch_tiles(set, root_tiles(sealed.size - 1, head.size).unwrap())
        .await;
    let below = Checkpoint {
        origin: sealed.origin.clone(),
        size: sealed.size - 1,
        root: set.root_at(head, sealed.size - 1).unwrap(),
    };
    assert_eq!(
        ctx.seal(
            Ctx::seal_request(&below, &["a", "b", "c"])
                .to_bytes()
                .unwrap(),
            Some(&ctx.seal_token)
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    let later = head.clone();
    assert!(later.size > sealed.size);
    let resp = ctx
        .seal(
            Ctx::seal_request(&later, &["b", "c", "d2"])
                .to_bytes()
                .unwrap(),
            Some(&ctx.seal_token),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let later_index = Receipt::from_wire(&resp.bytes().await.unwrap(), &ctx.policy)
        .unwrap()
        .leaf_index();
    println!("seal: a smaller size than the floor is 409; a later seal at {later_index}");

    let mirrored = ctx.covering(later_index, salt).await;
    let size = mirrored.checkpoint().size;
    ctx.fetch_tiles(set, entry_tiles(0..size, size).unwrap())
        .await;
    let scan = loop {
        match SealScanner::scan_tiles(&ctx.policy, &mirrored, set) {
            Ok(scan) => break scan,
            Err(ScanError::Tile(TileError::MissingTile(p))) => {
                ctx.fetch_tiles(set, vec![p]).await;
            }
            Err(e) => panic!("scan: {e}"),
        }
    };
    let counted: Vec<(u64, u64)> = scan
        .counted()
        .iter()
        .map(|c| (c.checkpoint().size, c.leaf_index()))
        .collect();
    assert_eq!(counted, [(sealed.size, index), (later.size, later_index)]);
    assert_eq!(scan.alarms(), []);
    // Times come from the counted seals only.
    let first = &scan.counted()[0];
    let t_ckpt = checkpoint_time(first).unwrap();
    assert_eq!(
        latest_time(first),
        Some(t_ckpt),
        "three tokens minted in one second"
    );
    assert!(t_ckpt.abs_diff(now_millis()) < 120_000);
    println!(
        "the log's scan: seals (size, index) {counted:?} count, no alarms; the first's T_ckpt is \
         {t_ckpt} ms"
    );
    mirrored.checkpoint().clone()
}

/// `POST /seal/nudge`: auth fails closed; refused (`409`, nothing appended) on a log that isn't
/// stuck; and, after a seal lost on an idle log (the TEST-ONLY hook: the floor moves, the record
/// is dropped), every seal of that size is refused at the floor, one nudge appends exactly the
/// canonical entry, a second is refused, and a seal of the larger tree succeeds.
async fn check_nudge(ctx: &Ctx) {
    assert_eq!(ctx.nudge(None).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        ctx.nudge(Some(&ctx.token)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    // The log is past the floor (the last seal's record follows it): nothing to unstick.
    let stuck = ctx.checkpoint().await.checkpoint().clone();
    let resp = ctx.nudge(Some(&ctx.seal_token)).await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert_eq!(floor_header(&resp), None);
    assert_eq!(ctx.checkpoint().await.checkpoint().size, stuck.size);
    println!("nudge: auth fails closed (401); refused on a log that isn't stuck (409)");

    // Lose a seal of the whole (idle) log: the floor moves to its size, nothing is appended.
    let body = Ctx::seal_request(&stuck, &["a", "b", "c"])
        .to_bytes()
        .unwrap();
    let lost = ctx.lose_seal(body.clone()).await;
    assert_eq!(
        lost.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "TEST-ONLY hook"
    );
    let again = ctx.seal(body, Some(&ctx.seal_token)).await;
    assert_eq!(again.status(), StatusCode::CONFLICT);
    assert_eq!(floor_header(&again), Some(stuck.size));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        ctx.checkpoint().await.checkpoint().size,
        stuck.size,
        "the record was dropped: the log is idle at the floor"
    );

    // The nudge.
    let resp = ctx.nudge(Some(&ctx.seal_token)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let receipt = Receipt::from_wire(&resp.bytes().await.unwrap(), &ctx.policy).unwrap();
    assert_eq!(receipt.leaf_index(), stuck.size);
    assert_eq!(
        receipt.entry_hash(),
        record_hash(&rpl_tlog::seal::seal_nudge_entry(stuck.size))
    );
    let resp = ctx.nudge(Some(&ctx.seal_token)).await;
    assert_eq!(resp.status(), StatusCode::CONFLICT, "one nudge only");

    // A seal of the larger tree passes the floor.
    let past = ctx.checkpoint().await.checkpoint().clone();
    assert_eq!(past.size, stuck.size + 1);
    let resp = ctx
        .seal(
            Ctx::seal_request(&past, &["a", "b", "c"])
                .to_bytes()
                .unwrap(),
            Some(&ctx.seal_token),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    println!(
        "nudge: a seal of size {} lost on the idle log is refused at the floor (409, \
         rpl-seal-floor); one nudge appends rpl-seal-nudge/v1 at {}; a seal of size {} follows",
        stuck.size, stuck.size, past.size
    );
}

impl Ctx {
    async fn init(&self, token: Option<&str>) -> reqwest::Response {
        self.post_to("init", Vec::new(), token).await
    }

    /// `GET /checkpoint`'s size, opened under the genesis, or `None` while there is none (`404`).
    async fn checkpoint_size(&self) -> Option<u64> {
        let resp = self.get("/checkpoint").await;
        match resp.status() {
            StatusCode::NOT_FOUND => None,
            StatusCode::OK => Some(
                self.policy
                    .open(&resp.bytes().await.unwrap())
                    .expect("checkpoint opens")
                    .checkpoint()
                    .size,
            ),
            s => panic!("GET /checkpoint: {s}"),
        }
    }

    /// `POST /init`'s gate: no token, a wrong one, `SUBMIT_TOKEN`, and two `Authorization`
    /// headers (both `SEAL_TOKEN`) are all `401`.
    async fn init_refusals(&self) {
        for token in [None, Some("wrong-token"), Some(self.token.as_str())] {
            let resp = self.init(token).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{token:?}");
            assert_eq!(resp.headers()["www-authenticate"], "Bearer");
        }
        let resp = self
            .client
            .post(format!("{}/init", self.base))
            .header("authorization", format!("Bearer {}", self.seal_token))
            .header("authorization", format!("Bearer {}", self.seal_token))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "two headers");
    }

    /// `POST /init` with `SEAL_TOKEN`: `200`, `no-store`, and its status line.
    async fn init_ok(&self) -> String {
        let resp = self.init(Some(&self.seal_token)).await;
        let status = resp.status();
        let cache = resp.headers().get("cache-control").cloned();
        let body = resp.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(cache.unwrap(), "no-store");
        body
    }
}

/// `POST /init` on a running log: the gate (`SUBMIT_TOKEN` doesn't open it), and repeat calls
/// report the checkpoint's size and append nothing.
async fn check_init(ctx: &Ctx) {
    ctx.init_refusals().await;
    let before = ctx.checkpoint().await.checkpoint().clone();
    for _ in 0..3 {
        assert_eq!(
            ctx.init_ok().await,
            format!("initialized: checkpoint size {}\n", before.size)
        );
    }
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(
        ctx.checkpoint().await.checkpoint(),
        &before,
        "/init appended nothing"
    );
    println!(
        "init: no token, a wrong one, SUBMIT_TOKEN or two headers -> 401; three calls on the \
         running log report size {} and append nothing",
        before.size
    );
}

/// **The first start** (`scripts/e2e.sh`'s first phase: fresh state, `SUBMIT_TOKEN` unset in
/// the Worker, as in a first production deployment; the test still knows the dev token, to show
/// it is refused). Nothing starts the log by itself; `POST /init` does, idempotently, and the
/// first round sequences exactly the genesis as entry 0. The seal publisher Worker's
/// `publisher_worker_first_start` then seals it.
#[tokio::test]
#[ignore = "needs a fresh `wrangler dev` with SUBMIT_TOKEN unset (scripts/e2e.sh's first phase)"]
async fn first_start_with_init() {
    let ctx = Ctx::new();
    // No log yet, and nothing the operator or a submitter can do (but /init) creates one.
    assert_eq!(ctx.checkpoint_size().await, None, "a fresh log");
    let resp = ctx
        .post(b"first start probe".to_vec(), Some(&ctx.token))
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "SUBMIT_TOKEN unset"
    );
    let resp = ctx.nudge(Some(&ctx.seal_token)).await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert!(resp.text().await.unwrap().contains("no checkpoint yet"));
    let guess = Checkpoint {
        origin: ctx.genesis.origin().to_owned(),
        size: 1,
        root: ctx.genesis.pin(),
    };
    let body = Ctx::seal_request(&guess, &["a", "b", "c"])
        .to_bytes()
        .unwrap();
    let resp = ctx.seal(body, Some(&ctx.seal_token)).await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    assert!(resp.text().await.unwrap().contains("no checkpoint yet"));
    ctx.init_refusals().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        ctx.checkpoint_size().await,
        None,
        "nothing above started the log"
    );
    println!(
        "first start: no checkpoint; add-entry 401 (SUBMIT_TOKEN unset); /seal and /seal/nudge \
         409 (no checkpoint yet); /init refused without SEAL_TOKEN; still no checkpoint after 3 s"
    );

    // POST /init, twice at once: the log is created and the genesis queued, once.
    let starts = [
        "initializing: checkpoint size 0\n",
        "initialized: checkpoint size 1\n",
    ];
    let (a, b) = tokio::join!(ctx.init_ok(), ctx.init_ok());
    assert!(starts.contains(&a.as_str()), "{a:?}");
    assert!(starts.contains(&b.as_str()), "{b:?}");
    let mut size = None;
    for _ in 0..60 {
        size = ctx.checkpoint_size().await;
        if size.is_some_and(|s| s > 0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(size, Some(1), "the first round sequences the genesis only");
    // Repeat calls change nothing, over several rounds.
    for _ in 0..3 {
        assert_eq!(ctx.init_ok().await, "initialized: checkpoint size 1\n");
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        ctx.checkpoint_size().await,
        Some(1),
        "/init appended nothing"
    );
    println!("first start: /init -> {a:?}, {b:?}; checkpoint size 1; three more calls, still 1");

    // Leaf 0 is the genesis, with the expected pin; its receipt opens under the genesis.
    let cp = ctx.checkpoint().await.checkpoint().clone();
    assert_eq!(
        cp.root,
        ctx.genesis.pin(),
        "a one-leaf tree's root is its leaf"
    );
    let mut set = TileSet::default();
    let mut paths = inclusion_tiles(0, cp.size).unwrap();
    paths.extend(entry_tiles(0..cp.size, cp.size).unwrap());
    for p in paths {
        if set.contains(&p) {
            continue;
        }
        let resp = ctx.get(&format!("/{p}")).await;
        assert_eq!(resp.status(), StatusCode::OK, "{p}");
        set.insert(p, resp.bytes().await.unwrap().to_vec());
    }
    let proof0 = set.inclusion_proof(&cp, 0).unwrap();
    assert!(ctx.genesis.is_entry_zero_of(&cp, &proof0));
    assert_eq!(set.entries(&cp, 0..1).unwrap()[0], ctx.genesis.as_bytes());
    let receipt = Receipt::from_wire(&ctx.receipt_by_index(0).await, &ctx.policy).unwrap();
    assert_eq!(receipt.leaf_index(), 0);
    assert_eq!(receipt.entry_hash(), record_hash(ctx.genesis.as_bytes()));
    assert_eq!(receipt.genesis_pin(), &ctx.genesis.pin());
    assert_eq!(
        ctx.post(b"first start probe".to_vec(), Some(&ctx.token))
            .await
            .status(),
        StatusCode::UNAUTHORIZED,
        "add-entry stays closed"
    );
    println!(
        "first start: leaf 0 is the genesis (pin {:?}); its receipt opens",
        cp.root
    );
}
