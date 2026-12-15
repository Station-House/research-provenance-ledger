//! End-to-end test of the sequencer in **external-genesis mode**, under `wrangler dev`, ignored
//! by default. `scripts/e2e-external.sh` runs it: it writes a throwaway opaque leaf 0, two
//! throwaway code-1 keys (A and B) and an external-genesis config into a temporary directory
//! (`EXT_DIR`), builds the Worker from them (`RPL_CONFIG_FILE`, `RPL_GENESIS_FILE`), and runs the
//! phases in order:
//!
//! 1. `external_1_under_key_a`: `/init`, the operator routes RPL's seal phase would use
//!    and the writers' `/add-record` (`404`), the submission gate and size limit, opaque entries (RPL's reserved prefixes
//!    included) with dedup, receipts, the checkpoint and the tiles, all verified the way a
//!    reader does: with a binding built independently from the configuration's values
//!    (`LogBinding::new(prefix, domain, origin, pin)`) and `WitnessPolicy::from_parts`;
//! 2. `external_2_under_key_b`, after a restart with key B as `LOG_SIGNING_KEY`: the log carries
//!    on, the new checkpoint is B's and extends A's;
//! 3. `external_3_key_outside_the_config`, after a restart with a third key that the
//!    configuration doesn't list: the sequencer refuses to start, so nothing is sequenced.
//!
//! Nothing here reads the Worker's own code: the reader's checks use `rpl-tlog` only.

#![cfg(not(target_arch = "wasm32"))]

use std::{path::PathBuf, time::Duration};

use base64::{Engine, prelude::BASE64_STANDARD};
use reqwest::{Client, StatusCode};
use rpl_tlog::{
    BootstrapPhase, Checkpoint, LogBinding, Receipt, WitnessPolicy, record_hash,
    rpl_sig::{Algorithm, PublicKey},
    tiles::{TileSet, consistency_tiles, entry_tiles, inclusion_tiles},
};
use tlog_core::verify_inclusion_proof;

struct Ctx {
    base: String,
    token: String,
    seal_token: String,
    dir: PathBuf,
    client: Client,
    leaf0: Vec<u8>,
    origin: String,
    binding: LogBinding,
    keys: Vec<PublicKey>,
    max_entry: usize,
}

/// The reader's policy for `keys` under `binding`: Unattested, no witnesses, no authorities.
fn reader_policy(binding: &LogBinding, keys: &[PublicKey]) -> WitnessPolicy {
    WitnessPolicy::from_parts(
        binding.clone(),
        keys,
        &[],
        0,
        &[],
        0,
        BootstrapPhase::Unattested,
    )
    .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write as _;
        write!(s, "{b:02x}").unwrap();
        s
    })
}

impl Ctx {
    fn new() -> Self {
        let var = |n: &str| std::env::var(n).unwrap_or_else(|_| panic!("{n} must be set"));
        let dir = PathBuf::from(var("EXT_DIR"));
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("config.json")).unwrap()).unwrap();
        let leaf0 = std::fs::read(dir.join("leaf0.bin")).unwrap();
        let ext = &config["external_genesis"];
        let origin = config["origin"].as_str().unwrap().to_owned();
        // The pin, recomputed: leaf 0's tlog-tiles leaf hash, SHA-256(0x00 ‖ leaf 0).
        let pin = record_hash(&leaf0);
        assert_eq!(ext["pin"].as_str().unwrap(), hex(&pin.0));
        let binding = LogBinding::new(
            ext["context_prefix"].as_str().unwrap().as_bytes(),
            ext["key_id_domain"].as_str().unwrap().as_bytes(),
            &origin,
            pin,
        )
        .unwrap();
        let keys: Vec<PublicKey> = ext["log_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                assert_eq!(k["alg"], 1);
                let bytes = BASE64_STANDARD
                    .decode(k["public_key"].as_str().unwrap())
                    .unwrap();
                PublicKey::from_bytes(Algorithm::MlDsa87SlhDsaSha2_128s, &bytes).unwrap()
            })
            .collect();
        assert_eq!(keys.len(), 2, "keys A and B");
        Self {
            base: std::env::var("BASE_URL")
                .unwrap_or_else(|_| "http://localhost:8787".into())
                .trim_end_matches('/')
                .to_owned(),
            token: var("SUBMIT_TOKEN"),
            seal_token: var("SEAL_TOKEN"),
            dir,
            client: Client::builder()
                .timeout(Duration::from_secs(120))
                .build()
                .unwrap(),
            leaf0,
            origin,
            binding,
            keys,
            max_entry: usize::try_from(config["max_entry_size"].as_u64().unwrap()).unwrap(),
        }
    }

    /// Both keys' policy.
    fn policy(&self) -> WitnessPolicy {
        reader_policy(&self.binding, &self.keys)
    }

    /// Key `i`'s policy alone: a checkpoint opens under it only if key `i` signed it.
    fn key_policy(&self, i: usize) -> WitnessPolicy {
        reader_policy(&self.binding, &self.keys[i..=i])
    }

    async fn get(&self, path: &str) -> reqwest::Response {
        self.client
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .unwrap()
    }

    async fn post(&self, path: &str, body: Vec<u8>, token: Option<&str>) -> reqwest::Response {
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

    async fn receipt_by_index(&self, index: u64) -> Vec<u8> {
        for _ in 0..60 {
            let resp = self.get(&format!("/receipt/{index}")).await;
            match resp.status() {
                StatusCode::OK => return resp.bytes().await.unwrap().to_vec(),
                StatusCode::SERVICE_UNAVAILABLE => {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                s => panic!("GET /receipt/{index}: {s}"),
            }
        }
        panic!("GET /receipt/{index}: still unavailable");
    }

    /// Submits `entry`; its receipt, opened under the reader's policy for this entry.
    async fn submit(&self, entry: &[u8]) -> Receipt {
        let resp = self
            .post("add-entry", entry.to_vec(), Some(&self.token))
            .await;
        let wire = match resp.status() {
            StatusCode::OK => resp.bytes().await.unwrap().to_vec(),
            StatusCode::SERVICE_UNAVAILABLE => {
                let index: u64 = resp.headers()["rpl-leaf-index"]
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                self.receipt_by_index(index).await
            }
            s => panic!("add-entry: {s}: {}", resp.text().await.unwrap_or_default()),
        };
        let receipt = Receipt::from_wire(&wire, &self.policy()).expect("the receipt opens");
        assert_eq!(receipt.entry_hash(), record_hash(entry));
        assert_eq!(receipt.genesis_pin(), &self.binding.genesis_pin());
        assert!(receipt.leaf_index() > 0, "leaf 0 is the opaque genesis");
        receipt
    }

    /// The current checkpoint, opened under the reader's policy.
    async fn checkpoint(&self) -> (Vec<u8>, Checkpoint) {
        let resp = self.get("/checkpoint").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let note = resp.bytes().await.unwrap().to_vec();
        let cosigned = self.policy().open(&note).expect("the checkpoint opens");
        assert_eq!(cosigned.binding(), &self.binding);
        assert!(
            cosigned.invalid_signers().is_empty(),
            "{:?}",
            cosigned.invalid_signers()
        );
        let cp = cosigned.checkpoint().clone();
        assert_eq!(cp.origin, self.origin);
        (note, cp)
    }

    async fn fetch(&self, set: &mut TileSet, paths: Vec<String>) {
        for p in paths {
            if set.contains(&p) {
                continue;
            }
            let resp = self.get(&format!("/{p}")).await;
            assert_eq!(resp.status(), StatusCode::OK, "{p}");
            set.insert(p, resp.bytes().await.unwrap().to_vec());
        }
    }

    /// The checkpoint once it covers `index`.
    async fn checkpoint_covering(&self, index: u64) -> (Vec<u8>, Checkpoint) {
        for _ in 0..60 {
            let (note, cp) = self.checkpoint().await;
            if cp.size > index {
                return (note, cp);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("no checkpoint covers index {index}");
    }

    /// Every `(entry, index)` is included in `cp` and reads back from the data tiles; leaf 0 is
    /// the configured opaque leaf 0, proven against the pin.
    async fn check_tiles(&self, cp: &Checkpoint, entries: &[(Vec<u8>, u64)]) {
        let mut set = TileSet::default();
        for (entry, index) in entries {
            self.fetch(&mut set, inclusion_tiles(*index, cp.size).unwrap())
                .await;
            let proof = set.inclusion_proof(cp, *index).unwrap();
            verify_inclusion_proof(&proof, cp.size, cp.root, *index, record_hash(entry))
                .expect("the entry is included");
        }
        self.fetch(&mut set, inclusion_tiles(0, cp.size).unwrap())
            .await;
        let proof0 = set.inclusion_proof(cp, 0).unwrap();
        assert!(self.binding.is_entry_zero_of(cp, &proof0));
        self.fetch(&mut set, entry_tiles(0..cp.size, cp.size).unwrap())
            .await;
        let all = set.entries(cp, 0..cp.size).unwrap();
        assert_eq!(all[0], self.leaf0, "leaf 0 is the configured bytes");
        for (entry, index) in entries {
            assert_eq!(&all[usize::try_from(*index).unwrap()], entry);
        }
    }
}

fn salt() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

#[tokio::test]
#[ignore = "needs `wrangler dev` in external-genesis mode (scripts/e2e-external.sh)"]
async fn external_1_under_key_a() {
    let ctx = Ctx::new();

    // /init (SEAL_TOKEN) starts the log; it stays idempotent. SUBMIT_TOKEN doesn't open it.
    assert_eq!(
        ctx.post("init", vec![], Some(&ctx.token)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    for _ in 0..2 {
        let resp = ctx.post("init", vec![], Some(&ctx.seal_token)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let (_, first) = ctx.checkpoint_covering(0).await;
    assert_eq!(first.size, 1, "the first round sequences leaf 0 alone");
    assert_eq!(
        first.root,
        ctx.binding.genesis_pin(),
        "a size-1 root is the pin"
    );
    println!("/init: leaf 0 sequenced alone (size 1, root = the pin)");

    // No seal records outside the timestamp-authority phase: /seal and /seal/nudge are 404,
    // even with the operator's token.
    for path in ["seal", "seal/nudge"] {
        let resp = ctx.post(path, b"x".to_vec(), Some(&ctx.seal_token)).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "/{path}");
    }
    // No records either: /add-record is 404 whatever the token.
    for token in [
        None,
        Some(ctx.token.as_str()),
        Some(ctx.seal_token.as_str()),
    ] {
        let resp = ctx
            .post("add-record", b"rpl-record/v1\n".to_vec(), token)
            .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{token:?}");
    }
    println!("/seal, /seal/nudge and /add-record: 404");

    // The submission gate and the size limit.
    assert_eq!(
        ctx.post("add-entry", b"x".to_vec(), None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ctx.post("add-entry", b"x".to_vec(), Some(&ctx.seal_token))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ctx.post("add-entry", vec![0; ctx.max_entry + 1], Some(&ctx.token))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ctx.post("add-entry", vec![], Some(&ctx.token))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    println!("add-entry: 401 without SUBMIT_TOKEN, 400 empty or over max_entry_size");

    // Opaque entries: RPL's reserved prefixes mean nothing here; one of the maximum size; one
    // submitted twice gets the same index.
    let s = salt();
    let mut entries: Vec<Vec<u8>> = (0..6)
        .map(|i| format!("external e2e {s} entry {i}").into_bytes())
        .collect();
    entries.push(format!("rpl-seal-record/v1\n{s}\n").into_bytes());
    entries.push(format!("rpl-seal-nudge/v1\n{s}\n").into_bytes());
    entries.push(format!("rpl-record/v1\nkind assessment-commitment/1\n{s}\n").into_bytes());
    let mut max = format!("external e2e {s} max ").into_bytes();
    max.resize(ctx.max_entry, b'm');
    entries.push(max);
    let mut done = Vec::new();
    for e in &entries {
        let r = ctx.submit(e).await;
        done.push((e.clone(), r.leaf_index()));
    }
    let again = ctx.submit(&entries[2]).await;
    assert_eq!(again.leaf_index(), done[2].1, "a duplicate dedups");
    println!(
        "{} opaque entries sequenced (reserved RPL prefixes accepted), receipts open under the \
         reader's binding",
        entries.len()
    );

    let last = done.iter().map(|(_, i)| *i).max().unwrap();
    let (note, cp) = ctx.checkpoint_covering(last).await;
    assert!(ctx.key_policy(0).open(&note).is_ok(), "signed by key A");
    assert!(ctx.key_policy(1).open(&note).is_err(), "not by key B");
    // Not under RPL's binding with the same origin, pin and keys.
    let rpl = reader_policy(
        &LogBinding::rpl(&ctx.origin, ctx.binding.genesis_pin()).unwrap(),
        &ctx.keys,
    );
    assert!(rpl.open(&note).is_err(), "never readable as RPL's");
    ctx.check_tiles(&cp, &done).await;
    println!(
        "checkpoint size {} by key A: entries included, leaf 0 = the configured bytes",
        cp.size
    );
    std::fs::write(ctx.dir.join("checkpoint-a"), &note).unwrap();
}

#[tokio::test]
#[ignore = "needs `wrangler dev` in external-genesis mode, restarted under key B (scripts/e2e-external.sh)"]
async fn external_2_under_key_b() {
    let ctx = Ctx::new();
    let old_note = std::fs::read(ctx.dir.join("checkpoint-a")).unwrap();
    let old = ctx.policy().open(&old_note).unwrap().checkpoint().clone();
    let s = salt();
    let mut done = Vec::new();
    for i in 0..3 {
        let e = format!("external e2e {s} under B {i}").into_bytes();
        let r = ctx.submit(&e).await;
        assert!(r.leaf_index() >= old.size);
        done.push((e, r.leaf_index()));
    }
    let last = done.iter().map(|(_, i)| *i).max().unwrap();
    let (note, cp) = ctx.checkpoint_covering(last).await;
    assert!(ctx.key_policy(1).open(&note).is_ok(), "signed by key B");
    assert!(ctx.key_policy(0).open(&note).is_err(), "not by key A");
    let mut set = TileSet::default();
    ctx.fetch(&mut set, consistency_tiles(old.size, cp.size).unwrap())
        .await;
    let proof = set.consistency_proof(&old, &cp).unwrap();
    assert!(rpl_tlog::verify_extends(&old, &cp, &proof));
    ctx.check_tiles(&cp, &done).await;
    println!(
        "under key B: checkpoint size {} extends A's size {}; entries included",
        cp.size, old.size
    );
}

#[tokio::test]
#[ignore = "needs `wrangler dev` in external-genesis mode, restarted under a key outside the config (scripts/e2e-external.sh)"]
async fn external_3_key_outside_the_config() {
    let ctx = Ctx::new();
    let resp = ctx
        .post("add-entry", b"never sequenced".to_vec(), Some(&ctx.token))
        .await;
    assert!(
        !resp.status().is_success(),
        "a sequencer with a key outside the configuration must not sequence: {}",
        resp.status()
    );
    let resp = ctx.post("init", vec![], Some(&ctx.seal_token)).await;
    assert!(!resp.status().is_success(), "/init: {}", resp.status());
    // The published checkpoint is still B's (nothing was signed with the outside key).
    let (note, _) = ctx.checkpoint().await;
    assert!(ctx.key_policy(1).open(&note).is_ok());
    println!("a key outside external_genesis.log_keys: the sequencer refuses; nothing signed");
}
