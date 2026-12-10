//! Offline test fixtures: an in-memory sequencer behind a mock [`Http`] (`rpl-tlog`'s
//! `MemLog`, signing with a composite key from fixed seeds), TEST-ONLY timestamp authorities
//! (`rpl-tlog`'s fixture keys and token builder), a virtual clock and an in-memory mirror.
//!
//! Nothing here contacts the network: every URL is answered in memory.

#![allow(dead_code)]

/// TEST-ONLY RFC 3161 tokens by `rpl-tlog`'s fixture authorities (`tsa-a` to `tsa-d`).
#[path = "../../../rpl-tlog/tests/common/tsa.rs"]
pub mod tsa;

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
};

use rand::{SeedableRng, rngs::StdRng};
use rpl_publisher::{
    AuthorityEndpoint, Clock, Entropy, HeadUpdate, Http, HttpError, HttpResponse, LogConfig,
    Mirror, MirrorRefusal, Options, PublisherConfig, ScanStateEvent, ScanStateStore, SecretToken,
    mirror::check_update, mirror::note_checkpoint,
};
use rpl_tlog::{
    BatchTree, BootstrapPhase, Checkpoint, ConsistencyProofs, Genesis, GenesisParams, Hash,
    LogBinding, LogSigner, ReceiptWire, SealRequest, WitnessPolicy,
    memlog::MemLog,
    record_hash,
    rpl_sig::{Algorithm, SigningKey},
    seal::seal_nudge_entry,
};

pub const ORIGIN: &str = "example.org/rpl-publisher-test";
pub const LOG_URL: &str = "https://log.test";
pub const SEAL_TOKEN: &str = "test-seal-token";
/// The virtual clock's start: 2026-12-10T00:00:00Z, inside the fixture certificates' validity.
pub const START_MS: u64 = 1_796_860_800_000;
pub const P_MMD_MS: u64 = 60_000;

/// A composite key from fixed seeds (code 3: fast signing).
pub fn key(seed: u8) -> SigningKey {
    let alg = Algorithm::MlDsa87SlhDsaSha2_128f;
    let n = alg.slh_dsa_n();
    SigningKey::from_seeds(
        alg,
        &[seed; 32],
        &vec![seed ^ 0x11; n],
        &vec![seed ^ 0x22; n],
        &vec![seed ^ 0x33; n],
    )
    .unwrap()
}

/// The test genesis: timestamp-authority phase, the four TEST-ONLY authorities, `k_tsa = 3`.
pub fn genesis() -> Genesis {
    Genesis::new(GenesisParams {
        origin: ORIGIN.into(),
        log_keys: vec![key(7).public_key().clone()],
        witnesses: Vec::new(),
        k: 0,
        timestamp_authorities: tsa::authorities(),
        k_tsa: 3,
        bootstrap: BootstrapPhase::TimestampAuthority,
    })
    .unwrap()
}

/// How a mock authority answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TsaMode {
    /// A valid token, with the request's nonce, signed with `cert` (`a`…`d2`), `serial_len`
    /// bytes of serial number (0: the default).
    Ok {
        cert: &'static str,
        serial_len: usize,
    },
    /// Never answers.
    Hang,
    /// `200` with bytes that aren't a `TimeStampResp`.
    Garbage,
    /// A valid token with another nonce.
    WrongNonce,
    /// A valid token over another imprint.
    WrongImprint,
    /// A valid token signed with another authority's certificate (`d2`, pinned for `tsa-d`).
    Unpinned,
    /// An HTTP error status.
    Status(u16),
}

/// The in-memory sequencer's state, with knobs for each failure a test injects.
#[allow(clippy::struct_excessive_bools)] // Independent test knobs, not a state machine.
pub struct LogState {
    pub log: MemLog,
    /// What `GET /checkpoint` serves: the size of the published tree.
    pub published: u64,
    /// Every tile the log has published, at every size (like R2 without the cleaner).
    pub tiles: BTreeMap<String, Vec<u8>>,
    notes: BTreeMap<u64, Vec<u8>>,
    pub floor: u64,
    /// After a seal, answer this many polls of `GET /checkpoint` with the tree before it.
    pub hold_polls: u32,
    /// The tree served while a hold lasts, and the polls left.
    pub held: Option<(u64, u32)>,
    /// Answer `POST /seal` with this status instead of appending.
    pub seal_status: Option<u16>,
    /// Sign seal records with this (foreign) key instead of the log's.
    pub foreign_seal_signer: bool,
    /// After the next seal, replace the history with a fork (entry 1 rewritten).
    pub fork_after_seal: bool,
    /// Serve a checkpoint note with a corrupted signature.
    pub corrupt_checkpoint: bool,
    /// Drop the next seal's record after moving the floor (a crash before its round): answer
    /// `503` without an index, append nothing.
    pub lose_next_seal: bool,
    /// On a floor refusal, also append an ordinary entry (a concurrent submitter).
    pub grow_on_floor_refusal: bool,
    /// On a floor refusal, replace the history with a fork (entry 1 rewritten) one entry longer.
    pub fork_on_floor_refusal: bool,
    /// On a floor refusal, serve a checkpoint one entry smaller (a rollback below the floor).
    pub rollback_on_floor_refusal: bool,
    /// On a floor refusal, replace the history with a fork of the same size (entry 1
    /// rewritten): still at the floor.
    pub fork_in_place_on_floor_refusal: bool,
    /// Override the `rpl-leaf-index` header on a `200` from `POST /seal/nudge`.
    pub nudge_index_header: Option<String>,
    /// On a floor refusal, raise the floor to this (a second lost seal in between).
    pub raise_floor_on_refusal: Option<u64>,
    /// Omit the `rpl-seal-floor` header on a floor refusal, or send this instead.
    pub floor_header: FloorHeader,
    /// Answer `POST /seal/nudge` with this status instead.
    pub nudge_status: Option<u16>,
    /// After a nudge, answer this many polls of `GET /checkpoint` with the tree before it.
    pub nudge_hold_polls: u32,
    /// Answer `POST /seal` with `503` and `rpl-leaf-index` (the receipt from `GET /receipt`).
    pub seal_503: bool,
    /// Override the `rpl-leaf-index` header on `POST /seal`.
    pub seal_index_header: Option<String>,
    /// `GET /receipt/<i>` answers `503` this many times first.
    pub receipt_503s: u32,
    /// Receipts by index (`GET /receipt/<i>`).
    pub receipts: BTreeMap<u64, Vec<u8>>,
    /// Instead of the record, append this entry (and give its receipt).
    pub append_instead: Option<Vec<u8>>,
    /// Give the receipt of another entry's hash.
    pub receipt_for_other_entry: bool,
    /// Give a (validly signed) receipt for index 0.
    pub receipt_at_zero: bool,
    /// Corrupt the receipt's signature.
    pub corrupt_receipt: bool,
    /// Sign a record over the request's checkpoint but with only its first `k` tokens.
    pub record_with_fewer_tokens: Option<usize>,
    /// Append this many ordinary entries before the record (they land between `size(S)` and
    /// the record's index).
    pub entries_before_record: usize,
    /// Append this entry (once) just before the next seal record, after any racing entries.
    pub entry_before_record: Option<Vec<u8>>,
    /// After the next seal is appended, corrupt (flip the first byte of) every tile it wrote
    /// that wasn't there before: a party on the path serving bad tiles for `M`. `publish`
    /// restores them.
    pub corrupt_tiles_after_seal: bool,
}

impl LogState {
    /// The entries that land between `size(S)` and the seal record
    /// ([`LogState::entries_before_record`], [`LogState::entry_before_record`]).
    fn append_racing(&mut self) {
        for _ in 0..self.entries_before_record {
            let i = self.log.size();
            self.log.append(format!("racing entry {i}").as_bytes());
        }
        if let Some(e) = self.entry_before_record.take() {
            self.log.append(&e);
        }
    }
}

/// What the floor refusal's `rpl-seal-floor` header says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum FloorHeader {
    /// The floor.
    #[default]
    Floor,
    /// No header.
    Absent,
    /// This value.
    Value(&'static str),
}

pub struct World {
    pub genesis: Genesis,
    pub signer: LogSigner<StdRng>,
    pub foreign: LogSigner<StdRng>,
    pub state: RefCell<LogState>,
    pub tsa: RefCell<BTreeMap<String, TsaMode>>,
    pub seal_posts: Cell<u32>,
    pub nudge_posts: Cell<u32>,
    pub receipt_gets: Cell<u32>,
    /// Ignore the response size cap (an `Http` breaking its contract).
    pub ignore_caps: Cell<bool>,
    /// Answer `POST /seal` with a body this large.
    pub oversize_seal_body: Cell<bool>,
    pub tsa_posts: Cell<u32>,
    pub checkpoint_gets: Cell<u32>,
    /// Every tile path fetched, in order.
    pub tile_gets: RefCell<Vec<String>>,
    pub now: Cell<u64>,
    nonce_counter: Cell<u64>,
}

impl World {
    pub fn new() -> Self {
        let genesis = genesis();
        let signer = LogSigner::new(&genesis, key(7), StdRng::seed_from_u64(1)).unwrap();
        let binding = LogBinding::rpl(genesis.origin(), genesis.pin()).unwrap();
        let foreign = LogSigner::with_binding(binding, key(9), StdRng::seed_from_u64(2));
        let mut log = MemLog::new(ORIGIN);
        log.append(genesis.as_bytes());
        let tsa = ["a", "b", "c", "d"]
            .into_iter()
            .map(|c| {
                (
                    format!("tsa-{c}"),
                    TsaMode::Ok {
                        cert: c,
                        serial_len: 0,
                    },
                )
            })
            .collect();
        let world = Self {
            genesis,
            signer,
            foreign,
            state: RefCell::new(LogState {
                log,
                published: 0,
                tiles: BTreeMap::new(),
                notes: BTreeMap::new(),
                floor: 0,
                hold_polls: 0,
                held: None,
                seal_status: None,
                foreign_seal_signer: false,
                fork_after_seal: false,
                corrupt_checkpoint: false,
                lose_next_seal: false,
                grow_on_floor_refusal: false,
                fork_on_floor_refusal: false,
                rollback_on_floor_refusal: false,
                fork_in_place_on_floor_refusal: false,
                nudge_index_header: None,
                raise_floor_on_refusal: None,
                floor_header: FloorHeader::Floor,
                nudge_status: None,
                nudge_hold_polls: 0,
                seal_503: false,
                seal_index_header: None,
                receipt_503s: 0,
                receipts: BTreeMap::new(),
                append_instead: None,
                receipt_for_other_entry: false,
                receipt_at_zero: false,
                corrupt_receipt: false,
                record_with_fewer_tokens: None,
                entries_before_record: 0,
                entry_before_record: None,
                corrupt_tiles_after_seal: false,
            }),
            tsa: RefCell::new(tsa),
            seal_posts: Cell::new(0),
            nudge_posts: Cell::new(0),
            receipt_gets: Cell::new(0),
            ignore_caps: Cell::new(false),
            oversize_seal_body: Cell::new(false),
            tsa_posts: Cell::new(0),
            checkpoint_gets: Cell::new(0),
            tile_gets: RefCell::new(Vec::new()),
            now: Cell::new(START_MS),
            nonce_counter: Cell::new(0),
        };
        world.publish();
        world
    }

    pub fn policy(&self) -> WitnessPolicy {
        WitnessPolicy::from_genesis(&self.genesis).unwrap()
    }

    /// Publishes the whole history: its checkpoint and tiles.
    pub fn publish(&self) {
        let mut st = self.state.borrow_mut();
        let size = st.log.size();
        let tiles = st.log.tiles_for(size);
        st.tiles.extend(tiles);
        st.published = size;
    }

    /// Appends `entry` and writes its tiles, but leaves `GET /checkpoint` on the tree before
    /// (a stale checkpoint read).
    pub fn append_unpublished(&self, entry: &[u8]) -> u64 {
        let mut st = self.state.borrow_mut();
        let index = st.log.append(entry);
        let size = st.log.size();
        let tiles = st.log.tiles_for(size);
        st.tiles.extend(tiles);
        index
    }

    /// A seal record over the tree of size `size`, signed by the log key, with TEST-ONLY tokens
    /// by `a`, `b` and `c`.
    pub fn record_over(&self, size: u64) -> Vec<u8> {
        let cp = self.state.borrow().log.checkpoint_at(size);
        let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
        let secs = self.now.get() / 1000;
        SealRequest {
            checkpoint: cp,
            tokens: ["a", "b", "c"]
                .iter()
                .map(|c| tsa::token(c, &imprint, secs))
                .collect(),
        }
        .sign(&self.signer)
        .unwrap()
        .as_bytes()
        .to_vec()
    }

    /// A wire receipt for the entry with hash `leaf` at `index`, signed by the log key.
    fn receipt(&self, index: u64, leaf: Hash) -> Vec<u8> {
        let now = self.now.get();
        let tree = BatchTree::new(&[leaf]).unwrap();
        let batch = tree.batch(ORIGIN, index, now, now + P_MMD_MS);
        let note = batch.sign(&self.signer).unwrap();
        ReceiptWire {
            leaf_index: index,
            entry_hash: leaf,
            proof: tree.proof(0).unwrap(),
            batch_note: note,
        }
        .to_bytes()
        .unwrap()
    }

    /// Appends ordinary entries and publishes.
    pub fn add_entries(&self, n: usize) {
        {
            let mut st = self.state.borrow_mut();
            for _ in 0..n {
                let i = st.log.size();
                st.log.append(format!("entry {i}").as_bytes());
            }
        }
        self.publish();
    }

    pub fn checkpoint(&self) -> Checkpoint {
        let st = self.state.borrow();
        st.log.checkpoint_at(st.published)
    }

    /// The signed note for the published tree (cached per size, as the log caches idle
    /// checkpoints).
    pub fn note_at(&self, size: u64) -> Vec<u8> {
        let mut st = self.state.borrow_mut();
        let cp = st.log.checkpoint_at(size);
        let signer = &self.signer;
        st.notes
            .entry(size)
            .or_insert_with(|| signer.sign_checkpoint(&cp).unwrap())
            .clone()
    }

    /// A note for `cp` signed by the log key (any tree: to build forks).
    pub fn sign(&self, cp: &Checkpoint) -> Vec<u8> {
        self.signer.sign_checkpoint(cp).unwrap()
    }

    pub fn set_tsa(&self, name: &str, mode: TsaMode) {
        self.tsa.borrow_mut().insert(name.into(), mode);
    }

    fn get_checkpoint(&self) -> HttpResponse {
        self.checkpoint_gets.set(self.checkpoint_gets.get() + 1);
        let size = {
            let mut st = self.state.borrow_mut();
            match st.held {
                Some((before, n)) if n > 0 => {
                    st.held = Some((before, n - 1));
                    before
                }
                _ => st.published,
            }
        };
        let mut note = self.note_at(size);
        if self.state.borrow().corrupt_checkpoint {
            // Flip a byte inside the log's (long) signature line.
            let n = note.len();
            note[n - 100] ^= 0x01;
        }
        ok(note)
    }

    fn get_tile(&self, path: &str) -> HttpResponse {
        self.tile_gets.borrow_mut().push(path.to_owned());
        match self.state.borrow().tiles.get(path) {
            Some(t) => ok(t.clone()),
            None => status(404),
        }
    }

    fn authorized(headers: &[(&str, &str)]) -> bool {
        let auth = format!("Bearer {SEAL_TOKEN}");
        headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && *v == auth)
    }

    fn post_seal(&self, headers: &[(&str, &str)], body: &[u8]) -> HttpResponse {
        self.seal_posts.set(self.seal_posts.get() + 1);
        if !Self::authorized(headers) {
            return status(401);
        }
        if self.oversize_seal_body.get() {
            return HttpResponse {
                status: 409,
                headers: Vec::new(),
                body: vec![b'x'; rpl_tlog::receipt::MAX_RECEIPT_WIRE_LEN + 1],
            };
        }
        if let Some(s) = self.state.borrow().seal_status {
            return HttpResponse {
                status: s,
                headers: Vec::new(),
                body: format!("refused with {s}\n").into_bytes(),
            };
        }
        let Ok(request) = SealRequest::from_bytes(body) else {
            return status(400);
        };
        let policy = self.policy();
        let mut st = self.state.borrow_mut();
        if request.checkpoint.size <= st.floor {
            return Self::floor_refusal(&mut st);
        }
        let head = st.log.checkpoint_at(st.published);
        let proof = if request.checkpoint.size >= head.size {
            Vec::new()
        } else {
            st.log
                .consistency_proof(&request.checkpoint, &head)
                .unwrap()
                .unwrap_or_default()
        };
        if request.check_for_append(&policy, &head, &proof).is_err() {
            return status(422);
        }
        let signer = if st.foreign_seal_signer {
            &self.foreign
        } else {
            &self.signer
        };
        let sealed_record = match st.record_with_fewer_tokens {
            Some(k) => SealRequest {
                checkpoint: request.checkpoint.clone(),
                tokens: request.tokens[..k].to_vec(),
            }
            .sign(signer),
            None => request.sign(signer),
        }
        .unwrap();
        st.floor = request.checkpoint.size;
        if st.lose_next_seal {
            st.lose_next_seal = false;
            return HttpResponse {
                status: 503,
                headers: Vec::new(),
                body: b"the seal floor moved but the append failed\n".to_vec(),
            };
        }
        st.held = Some((st.published, st.hold_polls));
        st.append_racing();
        let entry = st
            .append_instead
            .clone()
            .unwrap_or_else(|| sealed_record.as_bytes().to_vec());
        let index = st.log.append(&entry);
        if st.fork_after_seal {
            // A fork: the same entries but entry 1 rewritten.
            let mut fork = MemLog::new(ORIGIN);
            for (i, entry) in all_entries(&st.log).iter().enumerate() {
                if i == 1 {
                    fork.append(b"rewritten entry 1");
                } else {
                    fork.append(entry);
                }
            }
            st.log = fork;
            st.notes.clear();
        }
        let size = st.log.size();
        let tiles = st.log.tiles_for(size);
        let fresh: Vec<String> = tiles
            .iter()
            .map(|(p, _)| p.clone())
            .filter(|p| !st.tiles.contains_key(p))
            .collect();
        st.tiles.extend(tiles);
        if st.corrupt_tiles_after_seal {
            st.corrupt_tiles_after_seal = false;
            assert_ne!(fresh.len(), 0);
            for path in &fresh {
                st.tiles.get_mut(path).unwrap()[0] ^= 0x01;
            }
        }
        st.published = size;
        self.answer_seal(&mut st, index, &entry)
    }

    /// The `POST /seal` answer for the record appended at `index`, with the receipt knobs.
    fn answer_seal(&self, st: &mut LogState, index: u64, entry: &[u8]) -> HttpResponse {
        let leaf = if st.receipt_for_other_entry {
            record_hash(b"another entry")
        } else {
            record_hash(entry)
        };
        let at = if st.receipt_at_zero { 0 } else { index };
        let mut wire = self.receipt(at, leaf);
        if st.corrupt_receipt {
            let n = wire.len();
            wire[n - 100] ^= 0x01;
        }
        st.receipts.insert(index, wire.clone());
        let header = st
            .seal_index_header
            .clone()
            .unwrap_or_else(|| index.to_string());
        if st.seal_503 {
            return HttpResponse {
                status: 503,
                headers: vec![("rpl-leaf-index".into(), header)],
                body: b"receipt not yet available\n".to_vec(),
            };
        }
        HttpResponse {
            status: 200,
            headers: vec![("rpl-leaf-index".into(), header)],
            body: wire,
        }
    }

    /// The sequencer's `409` for `size(S) ≤ floor`, with the knobs that act on it.
    fn floor_refusal(st: &mut LogState) -> HttpResponse {
        let floor = st.floor;
        if st.grow_on_floor_refusal {
            let i = st.log.size();
            st.log.append(format!("concurrent entry {i}").as_bytes());
            let size = st.log.size();
            let tiles = st.log.tiles_for(size);
            st.tiles.extend(tiles);
            st.published = size;
        }
        if st.fork_on_floor_refusal {
            let mut fork = MemLog::new(ORIGIN);
            for (i, entry) in all_entries(&st.log).iter().enumerate() {
                fork.append(if i == 1 { b"rewritten entry 1" } else { entry });
            }
            fork.append(b"after the fork");
            st.log = fork;
            st.notes.clear();
            let size = st.log.size();
            let tiles = st.log.tiles_for(size);
            st.tiles.extend(tiles);
            st.published = size;
        }
        if st.rollback_on_floor_refusal {
            st.published -= 1;
        }
        if st.fork_in_place_on_floor_refusal {
            let mut fork = MemLog::new(ORIGIN);
            for (i, entry) in all_entries(&st.log).iter().enumerate() {
                fork.append(if i == 1 { b"rewritten entry 1" } else { entry });
            }
            st.log = fork;
            st.notes.clear();
            let size = st.log.size();
            let tiles = st.log.tiles_for(size);
            st.tiles.extend(tiles);
            st.published = size;
        }
        if let Some(f) = st.raise_floor_on_refusal.take() {
            st.floor = f;
        }
        let headers = match &st.floor_header {
            FloorHeader::Floor => vec![("rpl-seal-floor".into(), floor.to_string())],
            FloorHeader::Absent => Vec::new(),
            FloorHeader::Value(v) => vec![("rpl-seal-floor".into(), (*v).to_owned())],
        };
        HttpResponse {
            status: 409,
            headers,
            body: b"seal sizes must strictly increase\n".to_vec(),
        }
    }

    fn post_nudge(&self, headers: &[(&str, &str)], body: &[u8]) -> HttpResponse {
        self.nudge_posts.set(self.nudge_posts.get() + 1);
        assert!(body.is_empty(), "a nudge has no body");
        if !Self::authorized(headers) {
            return status(401);
        }
        if let Some(s) = self.state.borrow().nudge_status {
            return HttpResponse {
                status: s,
                headers: Vec::new(),
                body: format!("nudge refused with {s}\n").into_bytes(),
            };
        }
        let mut st = self.state.borrow_mut();
        if st.published > st.floor {
            return HttpResponse {
                status: 409,
                headers: Vec::new(),
                body: b"no nudge needed\n".to_vec(),
            };
        }
        let entry = seal_nudge_entry(st.floor);
        let before = st.published;
        let index = st.log.append(&entry);
        let size = st.log.size();
        let tiles = st.log.tiles_for(size);
        st.tiles.extend(tiles);
        st.published = size;
        st.held = Some((before, st.nudge_hold_polls));
        let header = st
            .nudge_index_header
            .clone()
            .unwrap_or_else(|| index.to_string());
        drop(st);
        let wire = self.receipt(index, record_hash(&entry));
        HttpResponse {
            status: 200,
            headers: vec![("rpl-leaf-index".into(), header)],
            body: wire,
        }
    }

    fn get_receipt(&self, index: &str) -> HttpResponse {
        self.receipt_gets.set(self.receipt_gets.get() + 1);
        let mut st = self.state.borrow_mut();
        if st.receipt_503s > 0 {
            st.receipt_503s -= 1;
            return status(503);
        }
        match index.parse::<u64>().ok().and_then(|i| st.receipts.get(&i)) {
            Some(w) => ok(w.clone()),
            None => status(404),
        }
    }

    fn post_tsa(&self, name: &str, body: &[u8]) -> Option<HttpResponse> {
        self.tsa_posts.set(self.tsa_posts.get() + 1);
        let mode = self
            .tsa
            .borrow()
            .get(name)
            .cloned()
            .expect("a known authority");
        let (imprint, nonce) = parse_request(body);
        let secs = self.now.get() / 1000;
        let token =
            |cert: &str, imprint: &[u8; 32], nonce: Option<&[u8]>, serial: Option<&[u8]>| {
                tsa::token_with(cert, imprint, secs, &tsa::TokenOptions { nonce, serial })
            };
        let own_cert = name.strip_prefix("tsa-").unwrap();
        let tok = match mode {
            TsaMode::Hang => return None,
            TsaMode::Garbage => return Some(ok(b"not a TimeStampResp".to_vec())),
            TsaMode::Status(s) => return Some(status(s)),
            TsaMode::Ok { cert, serial_len } => {
                let serial = vec![0x5a; serial_len];
                token(
                    cert,
                    &imprint,
                    nonce.as_deref(),
                    (serial_len > 0).then_some(serial.as_slice()),
                )
            }
            TsaMode::WrongNonce => token(own_cert, &imprint, Some(&[0x42; 16]), None),
            TsaMode::WrongImprint => token(own_cert, &[0xaa; 32], nonce.as_deref(), None),
            TsaMode::Unpinned => token("d2", &imprint, nonce.as_deref(), None),
        };
        Some(ok(time_stamp_resp(&tok)))
    }
}

/// Every entry of `log`, read back from its tiles.
pub fn all_entries(log: &MemLog) -> Vec<Vec<u8>> {
    let size = log.size();
    let mut set = rpl_tlog::tiles::TileSet::default();
    for (p, b) in log.tiles_for(size) {
        set.insert(p, b);
    }
    set.entries(&log.checkpoint(), 0..size).unwrap()
}

pub fn ok(body: Vec<u8>) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: Vec::new(),
        body,
    }
}

pub fn status(s: u16) -> HttpResponse {
    HttpResponse {
        status: s,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![u8::try_from(n).unwrap()]
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        let mut out = vec![0x80 | u8::try_from(bytes.len()).unwrap()];
        out.extend(bytes);
        out
    }
}

/// A granted `TimeStampResp` carrying `token`.
pub fn time_stamp_resp(token: &[u8]) -> Vec<u8> {
    let mut content = vec![0x30, 0x03, 0x02, 0x01, 0x00];
    content.extend_from_slice(token);
    let mut out = vec![0x30];
    out.extend(der_len(content.len()));
    out.extend(content);
    out
}

/// The imprint and nonce of a `TimeStampReq` as `rpl-tsa` builds it.
pub fn parse_request(der: &[u8]) -> ([u8; 32], Option<Vec<u8>>) {
    assert_eq!(der[0], 0x30);
    assert_eq!(usize::from(der[1]), der.len() - 2);
    let body = &der[2..];
    assert_eq!(&body[..3], &[0x02, 0x01, 0x01]);
    // MessageImprint: 30 31, AlgorithmIdentifier (15 bytes), 04 20, 32 bytes.
    let mi = &body[3..];
    assert_eq!(&mi[..2], &[0x30, 0x31]);
    assert_eq!(&mi[17..19], &[0x04, 0x20]);
    let imprint: [u8; 32] = mi[19..51].try_into().unwrap();
    let rest = &mi[51..];
    let (nonce, rest) = if rest[0] == 0x02 {
        let len = usize::from(rest[1]);
        (Some(rest[2..2 + len].to_vec()), &rest[2 + len..])
    } else {
        (None, rest)
    };
    assert_eq!(rest, &[0x01, 0x01, 0xff], "certReq");
    (imprint, nonce)
}

/// The mock network: the log at [`LOG_URL`] and the authorities at `https://<name>.test/`.
pub struct MockHttp<'w>(pub &'w World);

impl Http for MockHttp<'_> {
    fn get(
        &self,
        url: &str,
        max_len: usize,
    ) -> impl Future<Output = Result<HttpResponse, HttpError>> {
        let path = url
            .strip_prefix(LOG_URL)
            .and_then(|p| p.strip_prefix('/'))
            .expect("a log URL");
        let resp = if path == "checkpoint" {
            self.0.get_checkpoint()
        } else if path.starts_with("tile/") {
            self.0.get_tile(path)
        } else if let Some(i) = path.strip_prefix("receipt/") {
            self.0.get_receipt(i)
        } else {
            status(404)
        };
        core::future::ready(if resp.body.len() > max_len && !self.0.ignore_caps.get() {
            Err(HttpError::TooLarge { max: max_len })
        } else {
            Ok(resp)
        })
    }

    async fn post(
        &self,
        url: &str,
        content_type: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        max_len: usize,
    ) -> Result<HttpResponse, HttpError> {
        let resp = if url == format!("{LOG_URL}/seal") {
            assert_eq!(content_type, "application/octet-stream");
            self.0.post_seal(headers, body)
        } else if url == format!("{LOG_URL}/seal/nudge") {
            assert_eq!(content_type, "application/octet-stream");
            self.0.post_nudge(headers, body)
        } else {
            assert_eq!(content_type, "application/timestamp-query");
            let name = url
                .strip_prefix("https://")
                .and_then(|u| u.strip_suffix(".test/").or_else(|| u.strip_suffix(".test")))
                .expect("an authority URL");
            let Some(r) = self.0.post_tsa(name, body) else {
                // A hanging authority: never answers.
                return std::future::pending().await;
            };
            r
        };
        if resp.body.len() > max_len && !self.0.ignore_caps.get() {
            return Err(HttpError::TooLarge { max: max_len });
        }
        Ok(resp)
    }
}

/// A virtual clock: sleeping advances it and returns at once.
pub struct MockClock<'w>(pub &'w World);

impl Clock for MockClock<'_> {
    fn now_ms(&self) -> u64 {
        self.0.now.get()
    }

    async fn sleep_ms(&self, ms: u64) {
        self.0.now.set(self.0.now.get() + ms);
    }
}

/// Deterministic nonces.
pub struct CountingEntropy<'w>(pub &'w World);

impl Entropy for CountingEntropy<'_> {
    fn fill(&self, buf: &mut [u8]) -> Result<(), String> {
        let n = self.0.nonce_counter.get() + 1;
        self.0.nonce_counter.set(n);
        buf.fill(0x11);
        let b = n.to_be_bytes();
        let k = b.len().min(buf.len());
        let len = buf.len();
        buf[len - k..].copy_from_slice(&b[b.len() - k..]);
        Ok(())
    }
}

/// A readers' copy of the head that differs from the head.
#[derive(Clone, Debug)]
pub enum PublishedCopy {
    /// No copy.
    Missing,
    /// These bytes.
    Bytes(Vec<u8>),
}

/// An in-memory mirror implementing the contract with [`check_update`].
#[derive(Default)]
pub struct MemMirror {
    pub notes: RefCell<Vec<Vec<u8>>>,
    pub publishes: Cell<u32>,
    /// Fail the next publishes (a storage error), this many times.
    pub fail_next: Cell<u32>,
    /// Serve this as the readers' copy of the head instead of the head.
    pub published: RefCell<Option<PublishedCopy>>,
    /// Serve this as the head instead of the last note.
    pub head_override: RefCell<Option<Vec<u8>>>,
}

impl Mirror for MemMirror {
    type Error = String;

    fn head(&self) -> impl Future<Output = Result<Option<Vec<u8>>, String>> {
        let over = self.head_override.borrow().clone();
        core::future::ready(Ok(over.or_else(|| self.notes.borrow().last().cloned())))
    }

    fn published_head(&self) -> impl Future<Output = Result<Option<Vec<u8>>, String>> {
        core::future::ready(Ok(match self.published.borrow().clone() {
            Some(PublishedCopy::Missing) => None,
            Some(PublishedCopy::Bytes(b)) => Some(b),
            None => self.notes.borrow().last().cloned(),
        }))
    }

    fn history(&self) -> impl Future<Output = Result<Vec<Vec<u8>>, String>> {
        core::future::ready(Ok(self.notes.borrow().clone()))
    }

    fn publish(&self, update: &HeadUpdate<'_>) -> impl Future<Output = Result<(), String>> {
        core::future::ready(self.publish_now(update))
    }
}

impl MemMirror {
    fn publish_now(&self, update: &HeadUpdate<'_>) -> Result<(), String> {
        if self.fail_next.get() > 0 {
            self.fail_next.set(self.fail_next.get() - 1);
            return Err("injected storage failure".into());
        }
        let current = self.notes.borrow().last().and_then(|n| note_checkpoint(n));
        check_update(current.as_ref(), update).map_err(|e: MirrorRefusal| e.to_string())?;
        if current.as_ref().map(|c| c.size) != Some(update.checkpoint.size) {
            self.notes.borrow_mut().push(update.note.to_vec());
        }
        self.publishes.set(self.publishes.get() + 1);
        Ok(())
    }
}

impl MemMirror {
    pub fn head_checkpoint(&self) -> Option<Checkpoint> {
        self.notes.borrow().last().and_then(|n| note_checkpoint(n))
    }
}

/// The authorities, all four, at their mock URLs.
pub fn endpoints(names: &[&str]) -> Vec<AuthorityEndpoint> {
    names
        .iter()
        .map(|n| AuthorityEndpoint {
            name: format!("tsa-{n}"),
            url: format!("https://tsa-{n}.test/"),
        })
        .collect()
}

pub fn log_config(world: &World) -> LogConfig {
    LogConfig::new(LOG_URL, ORIGIN, world.genesis.as_bytes()).unwrap()
}

pub fn config_with(world: &World, names: &[&str], options: Options) -> PublisherConfig {
    PublisherConfig::new(
        log_config(world),
        &endpoints(names),
        SecretToken::new(SEAL_TOKEN.into()).unwrap(),
        options,
    )
    .unwrap()
}

pub fn options() -> Options {
    Options {
        poll_attempts: 5,
        ..Options::default()
    }
}

pub fn config(world: &World) -> PublisherConfig {
    config_with(world, &["a", "b", "c", "d"], options())
}

/// Runs `seal_once` against the world.
pub async fn run<M: Mirror>(
    world: &World,
    config: &PublisherConfig,
    mirror: &M,
) -> Result<rpl_publisher::SealOutcome, rpl_publisher::PublishError> {
    rpl_publisher::seal_once(
        config,
        &MockHttp(world),
        mirror,
        &MockClock(world),
        &CountingEntropy(world),
    )
    .await
}

/// An in-memory scan-state store, with failure knobs and every event kept.
#[derive(Default)]
pub struct MemStore {
    pub bytes: RefCell<Option<Vec<u8>>>,
    pub saves: Cell<u32>,
    pub fail_load: Cell<bool>,
    pub fail_save: Cell<bool>,
    pub events: RefCell<Vec<ScanStateEvent>>,
}

impl ScanStateStore for MemStore {
    type Error = String;

    fn load(&self) -> impl Future<Output = Result<Option<Vec<u8>>, String>> {
        core::future::ready(if self.fail_load.get() {
            Err("injected load failure".into())
        } else {
            Ok(self.bytes.borrow().clone())
        })
    }

    fn save(&self, state: &[u8]) -> impl Future<Output = Result<(), String>> {
        core::future::ready(if self.fail_save.get() {
            Err("injected save failure".into())
        } else {
            *self.bytes.borrow_mut() = Some(state.to_vec());
            self.saves.set(self.saves.get() + 1);
            Ok(())
        })
    }

    fn event(&self, event: &ScanStateEvent) {
        self.events.borrow_mut().push(event.clone());
    }
}

impl MemStore {
    /// The events since the last call.
    pub fn take_events(&self) -> Vec<ScanStateEvent> {
        std::mem::take(&mut self.events.borrow_mut())
    }
}

/// Runs `seal_once_with_state` against the world with `store`.
pub async fn run_with_state<M: Mirror, S: ScanStateStore>(
    world: &World,
    config: &PublisherConfig,
    mirror: &M,
    store: &S,
) -> Result<rpl_publisher::SealOutcome, rpl_publisher::PublishError> {
    rpl_publisher::seal_once_with_state(
        config,
        &MockHttp(world),
        mirror,
        store,
        &MockClock(world),
        &CountingEntropy(world),
    )
    .await
}
