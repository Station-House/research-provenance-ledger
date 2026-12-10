//! End-to-end test of the sequencer under `wrangler dev`, ignored by default.
//!
//! `scripts/e2e.sh` runs it: it sets up a dev key and genesis, starts `wrangler dev` with fresh
//! local state, and runs
//!
//! ```sh
//! BASE_URL=http://localhost:8787 SUBMIT_TOKEN=... RPL_GENESIS_FILE=.dev/genesis.bin \
//!   cargo test -p rpl-log-worker --test e2e -- --ignored --nocapture
//! ```
//!
//! `RPL_GENESIS_FILE` is relative to this crate (as in `build.rs`); `P_mmd` and the size limit
//! come from `config.dev.json`. The log must be fresh only in that the test's own entries are
//! new (it submits random-salted entries), so reruns against the same state also pass.

#![cfg(not(target_arch = "wasm32"))]

use std::{collections::BTreeMap, path::PathBuf, time::Duration};

use base64::{Engine, prelude::BASE64_STANDARD};
use reqwest::{Client, StatusCode};
use rpl_tlog::{
    BatchTree, Checkpoint, Genesis, Hash, Note, Receipt, ReceiptBatch, WitnessPolicy, record_hash,
    tiles::{TileSet, entry_tiles, inclusion_tiles},
};
use tlog_core::verify_inclusion_proof;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct Ctx {
    base: String,
    token: String,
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
        let mut req = self
            .client
            .post(format!("{}/add-entry", self.base))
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
        let resp = self.post(entry, Some(&self.token)).await;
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
            s => panic!("add-entry: {s}: {}", resp.text().await.unwrap_or_default()),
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
