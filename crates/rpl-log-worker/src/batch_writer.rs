//! Writing one round's receipt batch, independent of R2 so it can be tested natively: the
//! checkpoint callback runs [`write_receipt_batch`] over an R2-backed [`BatchStore`].
//!
//! The write is **create-only** and **verified**:
//!
//! - If `receipt-batch/<first_index>` already exists (a redelivered callback), it must be exactly
//!   this round's batch: a valid kind-2 signature under the genesis binding, the same origin,
//!   `first_index`, `count`, root, leaf hashes, `sequenced_at` and `merge_deadline`
//!   ([`check_existing`]). Then nothing is signed or written.
//! - Otherwise the batch is signed and written with a conditional put that only succeeds if no
//!   object has the key (R2 `onlyIf: { etagDoesNotMatch: "*" }`). If the put loses a race to
//!   another write, the object now there is fetched and checked the same way.
//! - Any object that fails the check is an error, and the callback keeps failing, so the log
//!   stalls rather than publish two different signed batches for one range (safety over
//!   liveness).

use std::future::Future;

use rpl_tlog::{
    BatchTree, Checkpoint, Hash, LogSigner, Note, ReceiptBatch, WitnessPolicy,
    rpl_sig::rand_core::CryptoRng, tiles,
};
use tlog_checkpoint::{CheckpointText, UnixTimestampMillis};

use crate::batch::{BatchObject, MAX_BATCH_LEN, batch_key};

/// The object storage a batch is written to.
pub(crate) trait BatchStore {
    /// Reads an object, or `None` if there is none.
    fn get(&self, key: &str) -> impl Future<Output = Result<Option<Vec<u8>>, String>>;

    /// Writes an object only if no object has the key: `Ok(true)` if written, `Ok(false)` if
    /// another object already had the key (nothing was written).
    fn put_if_absent(
        &self,
        key: &str,
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<bool, String>>;
}

/// What [`write_receipt_batch`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// An empty round: no batch.
    Empty,
    /// The batch was signed and written.
    Written,
    /// The batch was already there (a redelivered callback), and checked.
    AlreadyPresent,
    /// The conditional put lost a race; the object written by the other attempt was checked.
    LostRaceVerified,
}

/// The round's parameters.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Round<'a> {
    /// The log's origin.
    pub origin: &'a str,
    /// `P_mmd` in milliseconds.
    pub p_mmd_millis: u64,
    /// The round's timestamp (`sequenced_at`).
    pub sequenced_at: UnixTimestampMillis,
    /// The tree size before the round (`first_index`).
    pub old_size: u64,
    /// The tree size after the round.
    pub new_size: u64,
}

/// The checkpoint the sequencer just signed, as `rpl_tlog` reads it.
fn parse_checkpoint(note: &[u8]) -> Result<Checkpoint, String> {
    let note = Note::from_bytes(note).map_err(|e| format!("checkpoint note: {e}"))?;
    let text = CheckpointText::from_bytes(note.text()).map_err(|e| format!("checkpoint: {e}"))?;
    Ok(Checkpoint::from_text(&text))
}

/// Checks that the object `bytes` states exactly `expected` with `leaf_hashes`, under a valid
/// kind-2 log signature (`policy`, the genesis binding).
///
/// # Errors
///
/// A message naming the first mismatch.
pub(crate) fn check_existing(
    bytes: &[u8],
    expected: &ReceiptBatch,
    leaf_hashes: &[Hash],
    policy: &WitnessPolicy,
) -> Result<(), String> {
    let existing = BatchObject::from_bytes(bytes)?;
    let signed = ReceiptBatch::open(&existing.note, policy)
        .map_err(|e| format!("its signature doesn't verify under the genesis: {e}"))?;
    let mismatch = |field: &str| format!("it states another {field}");
    if signed != existing.batch {
        return Err("its note doesn't match its text".into());
    }
    if signed.origin != expected.origin {
        return Err(mismatch("origin"));
    }
    if signed.first_index != expected.first_index {
        return Err(mismatch("first_index"));
    }
    if signed.count != expected.count {
        return Err(mismatch("count"));
    }
    if signed.batch_root != expected.batch_root {
        return Err(mismatch("batch_root"));
    }
    if existing.leaf_hashes != leaf_hashes {
        return Err(mismatch("set of leaf hashes"));
    }
    if signed.sequenced_at != expected.sequenced_at {
        return Err(mismatch("sequenced_at"));
    }
    if signed.merge_deadline != expected.merge_deadline {
        return Err(mismatch("merge_deadline"));
    }
    Ok(())
}

/// Writes the receipt batch of `round` (see the [module documentation](self)): its leaf hashes
/// are read back from the hash tiles in `store` and checked against `checkpoint`, the note the
/// sequencer just signed.
///
/// # Errors
///
/// A message if the round is malformed, a tile is missing or inconsistent, signing or storage
/// fails, or an existing object isn't exactly this round's batch.
pub(crate) async fn write_receipt_batch<S: BatchStore, R: CryptoRng>(
    store: &S,
    signer: &LogSigner<R>,
    policy: &WitnessPolicy,
    round: Round<'_>,
    checkpoint: &[u8],
) -> Result<Outcome, String> {
    let Round {
        origin,
        p_mmd_millis,
        sequenced_at,
        old_size,
        new_size,
    } = round;
    if new_size <= old_size {
        return Ok(Outcome::Empty);
    }
    let count = new_size - old_size;
    if count > MAX_BATCH_LEN {
        return Err(format!(
            "{count} entries exceed MAX_BATCH_LEN = {MAX_BATCH_LEN}; the receipt lookup assumes it"
        ));
    }
    let cp = parse_checkpoint(checkpoint)?;
    if cp.size != new_size || cp.origin != origin {
        return Err("the checkpoint doesn't match the round".into());
    }
    let merge_deadline = sequenced_at
        .checked_add(p_mmd_millis)
        .ok_or("sequenced_at + P_mmd overflows")?;

    // The leaf hashes of the round's entries, read back from the hash tiles just written and
    // checked against the new checkpoint's root.
    let range = old_size..new_size;
    let mut set = tiles::TileSet::default();
    for path in tiles::leaf_hash_tiles(range.clone(), new_size).map_err(|e| e.to_string())? {
        let bytes = store
            .get(&path)
            .await
            .map_err(|e| format!("reading {path}: {e}"))?
            .ok_or_else(|| format!("missing tile {path}"))?;
        set.insert(path, bytes);
    }
    let leaf_hashes = set
        .leaf_hashes(&cp, range)
        .map_err(|e| format!("leaf hashes: {e}"))?;
    let tree = BatchTree::new(&leaf_hashes).map_err(|e| e.to_string())?;
    let batch = tree.batch(origin, old_size, sequenced_at, merge_deadline);
    let key = batch_key(old_size);

    if let Some(existing) = store
        .get(&key)
        .await
        .map_err(|e| format!("reading {key}: {e}"))?
    {
        check_existing(&existing, &batch, &leaf_hashes, policy)
            .map_err(|e| format!("{key} exists but {e}; refusing to overwrite it"))?;
        return Ok(Outcome::AlreadyPresent);
    }

    let note = batch.sign(signer).map_err(|e| format!("signing: {e}"))?;
    let object = BatchObject::new(note, leaf_hashes.clone())?;
    if store
        .put_if_absent(&key, object.to_bytes())
        .await
        .map_err(|e| format!("writing {key}: {e}"))?
    {
        return Ok(Outcome::Written);
    }
    // Another attempt wrote the key between our read and our put: check what it wrote.
    let existing = store
        .get(&key)
        .await
        .map_err(|e| format!("re-reading {key}: {e}"))?
        .ok_or_else(|| format!("{key}: the conditional put failed but no object is there"))?;
    check_existing(&existing, &batch, &leaf_hashes, policy)
        .map_err(|e| format!("{key} was written concurrently but {e}"))?;
    Ok(Outcome::LostRaceVerified)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use futures_util::FutureExt as _;
    use rpl_tlog::{
        Genesis, LogBinding,
        memlog::MemLog,
        rpl_sig::{Algorithm, SigningKey},
    };
    use std::{cell::RefCell, collections::BTreeMap};

    type TestRng = getrandom::rand_core::UnwrapErr<getrandom::SysRng>;

    fn rng() -> TestRng {
        getrandom::rand_core::UnwrapErr(getrandom::SysRng)
    }

    /// A fast (code 3) key.
    pub(crate) fn fast_key(seed: u8) -> SigningKey {
        SigningKey::from_seeds(
            Algorithm::MlDsa87SlhDsaSha2_128f,
            &[seed; 32],
            &[seed ^ 1; 16],
            &[seed ^ 2; 16],
            &[seed ^ 3; 16],
        )
        .unwrap()
    }

    /// The embedded genesis with `key` as its only log key.
    pub(crate) fn genesis_with(key: &SigningKey) -> Genesis {
        genesis_with_keys(&[key])
    }

    /// The embedded genesis with `keys` as its log keys, in order.
    pub(crate) fn genesis_with_keys(keys: &[&SigningKey]) -> Genesis {
        let mut params = crate::GENESIS.params().clone();
        params.log_keys = keys.iter().map(|k| k.public_key().clone()).collect();
        Genesis::new(params).unwrap()
    }

    /// An in-memory store; `race` is an object another attempt writes just before our put.
    #[derive(Default)]
    struct MemStore {
        objects: RefCell<BTreeMap<String, Vec<u8>>>,
        race: RefCell<Option<Vec<u8>>>,
        puts: RefCell<u32>,
    }

    impl BatchStore for MemStore {
        fn get(&self, key: &str) -> impl Future<Output = Result<Option<Vec<u8>>, String>> {
            std::future::ready(Ok(self.objects.borrow().get(key).cloned()))
        }

        fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> impl Future<Output = Result<bool, String>> {
            *self.puts.borrow_mut() += 1;
            if let Some(other) = self.race.borrow_mut().take() {
                self.objects.borrow_mut().insert(key.to_owned(), other);
            }
            let mut objects = self.objects.borrow_mut();
            let written = !objects.contains_key(key);
            if written {
                objects.insert(key.to_owned(), bytes);
            }
            std::future::ready(Ok(written))
        }
    }

    struct Fixture {
        genesis: Genesis,
        signer: LogSigner<TestRng>,
        policy: WitnessPolicy,
        store: MemStore,
        checkpoint: Vec<u8>,
        hashes: Vec<Hash>,
    }

    const OLD: u64 = 3;
    const NEW: u64 = 9;
    const AT: u64 = 1_000_000;
    const MMD: u64 = 60_000;

    fn fixture() -> Fixture {
        let key = fast_key(7);
        let genesis = genesis_with(&key);
        let signer = LogSigner::new(&genesis, key, rng()).unwrap();
        fixture_under(genesis, signer, None)
    }

    /// A fixture under `genesis` writing with `signer`; the round's checkpoint is signed by
    /// `checkpoint_signer` if given (else by `signer`).
    fn fixture_under(
        genesis: Genesis,
        signer: LogSigner<TestRng>,
        checkpoint_signer: Option<&LogSigner<TestRng>>,
    ) -> Fixture {
        let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
        let mut log = MemLog::new(genesis.origin());
        log.append(genesis.as_bytes());
        for i in 1..NEW {
            log.append(format!("entry {i}").as_bytes());
        }
        let store = MemStore::default();
        for (path, bytes) in log.tiles_for(NEW) {
            store.objects.borrow_mut().insert(path, bytes);
        }
        let checkpoint = checkpoint_signer
            .unwrap_or(&signer)
            .sign_checkpoint(&log.checkpoint_at(NEW))
            .unwrap();
        let hashes = (OLD..NEW).map(|i| log.leaf_hash(i)).collect();
        Fixture {
            genesis,
            signer,
            policy,
            store,
            checkpoint,
            hashes,
        }
    }

    fn round(f: &Fixture) -> Round<'_> {
        Round {
            origin: f.genesis.origin(),
            p_mmd_millis: MMD,
            sequenced_at: AT,
            old_size: OLD,
            new_size: NEW,
        }
    }

    fn run(f: &Fixture, r: Round<'_>) -> Result<Outcome, String> {
        write_receipt_batch(&f.store, &f.signer, &f.policy, r, &f.checkpoint)
            .now_or_never()
            .expect("the in-memory store never waits")
    }

    /// A signed object for `batch` and `hashes` (signed by `signer`).
    fn object(signer: &LogSigner<TestRng>, batch: &ReceiptBatch, hashes: &[Hash]) -> Vec<u8> {
        BatchObject::new(batch.sign(signer).unwrap(), hashes.to_vec())
            .unwrap()
            .to_bytes()
    }

    fn expected(f: &Fixture) -> ReceiptBatch {
        BatchTree::new(&f.hashes)
            .unwrap()
            .batch(f.genesis.origin(), OLD, AT, AT + MMD)
    }

    #[test]
    fn writes_once_then_keeps_a_matching_object() {
        let f = fixture();
        assert_eq!(run(&f, round(&f)), Ok(Outcome::Written));
        let written = f.store.objects.borrow()[&batch_key(OLD)].clone();
        let obj = BatchObject::from_bytes(&written).unwrap();
        assert_eq!(obj.batch, expected(&f));
        assert_eq!(
            ReceiptBatch::open(&obj.note, &f.policy).unwrap(),
            expected(&f)
        );
        // A redelivered callback signs nothing and leaves the object byte-identical.
        assert_eq!(run(&f, round(&f)), Ok(Outcome::AlreadyPresent));
        assert_eq!(f.store.objects.borrow()[&batch_key(OLD)], written);
        assert_eq!(*f.store.puts.borrow(), 1);
        // An empty round writes nothing.
        let mut empty = round(&f);
        empty.old_size = NEW;
        assert_eq!(run(&f, empty), Ok(Outcome::Empty));
    }

    #[test]
    fn an_existing_object_that_differs_in_any_field_stalls_the_log() {
        let f = fixture();
        let good = expected(&f);
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut b = good.clone();
        b.sequenced_at += 1;
        cases.push(("sequenced_at", object(&f.signer, &b, &f.hashes)));
        let mut b = good.clone();
        b.merge_deadline += 1;
        cases.push(("merge_deadline", object(&f.signer, &b, &f.hashes)));
        let mut b = good.clone();
        b.first_index += 1;
        cases.push(("first_index", object(&f.signer, &b, &f.hashes)));
        let fewer = &f.hashes[..f.hashes.len() - 1];
        let b = BatchTree::new(fewer)
            .unwrap()
            .batch(f.genesis.origin(), OLD, AT, AT + MMD);
        cases.push(("count", object(&f.signer, &b, fewer)));
        let mut other = f.hashes.clone();
        other.swap(0, 1);
        let b = BatchTree::new(&other)
            .unwrap()
            .batch(f.genesis.origin(), OLD, AT, AT + MMD);
        cases.push(("batch_root", object(&f.signer, &b, &other)));
        // A bad signature: another key under the same binding.
        let binding = LogBinding::rpl(f.genesis.origin(), f.genesis.pin()).unwrap();
        let rogue = LogSigner::with_binding(binding, fast_key(99), rng());
        cases.push(("signature", object(&rogue, &good, &f.hashes)));
        // Garbage.
        cases.push(("malformed", b"not a batch object".to_vec()));

        for (what, bytes) in cases {
            let f = fixture();
            f.store
                .objects
                .borrow_mut()
                .insert(batch_key(OLD), bytes.clone());
            let err = run(&f, round(&f)).expect_err(what);
            assert!(err.contains("refusing to overwrite"), "{what}: {err}");
            // Never overwritten, never re-signed.
            assert_eq!(f.store.objects.borrow()[&batch_key(OLD)], bytes, "{what}");
            assert_eq!(*f.store.puts.borrow(), 0, "{what}");
            // And the decision logic names it.
            assert!(check_existing(&bytes, &good, &f.hashes, &f.policy).is_err());
        }
        // The matching object passes the same check.
        let f = fixture();
        let ok = object(&f.signer, &good, &f.hashes);
        assert_eq!(check_existing(&ok, &good, &f.hashes, &f.policy), Ok(()));
    }

    /// After a failover from genesis key A to genesis key B: a callback redelivered for a round
    /// sequenced under A finds A's batch and keeps it (no re-check against B only); one whose
    /// batch A never wrote (A's checkpoint, still pending) is signed by B, and opens under the
    /// genesis. A key outside the genesis is still refused.
    #[test]
    fn receipt_batches_follow_a_failover() {
        let (ka, kb) = (fast_key(31), fast_key(32));
        let genesis = genesis_with_keys(&[&ka, &kb]);
        let a = LogSigner::new(&genesis, ka, rng()).unwrap();
        let b = LogSigner::new(&genesis, kb, rng()).unwrap();
        let f = fixture_under(genesis.clone(), b, Some(&a));
        let by_a = object(&a, &expected(&f), &f.hashes);
        f.store
            .objects
            .borrow_mut()
            .insert(batch_key(OLD), by_a.clone());
        assert_eq!(run(&f, round(&f)), Ok(Outcome::AlreadyPresent));
        assert_eq!(f.store.objects.borrow()[&batch_key(OLD)], by_a);
        assert_eq!(*f.store.puts.borrow(), 0);

        let b = LogSigner::new(&genesis, fast_key(32), rng()).unwrap();
        let f = fixture_under(genesis, b, Some(&a));
        assert_eq!(run(&f, round(&f)), Ok(Outcome::Written));
        let obj = BatchObject::from_bytes(&f.store.objects.borrow()[&batch_key(OLD)]).unwrap();
        assert_eq!(
            ReceiptBatch::open(&obj.note, &f.policy).unwrap(),
            expected(&f)
        );
        let note = Note::from_bytes(&obj.note).unwrap();
        let ids: Vec<u32> = note
            .signatures()
            .iter()
            .map(rpl_tlog::NoteSignature::id)
            .collect();
        assert_eq!(ids, [f.signer.key_id()], "signed by the active key B");
        let rogue = LogSigner::with_binding(
            LogBinding::rpl(f.genesis.origin(), f.genesis.pin()).unwrap(),
            fast_key(33),
            rng(),
        );
        let bad = object(&rogue, &expected(&f), &f.hashes);
        assert!(check_existing(&bad, &expected(&f), &f.hashes, &f.policy).is_err());
    }

    /// External-genesis mode: receipt batches are signed under the configured binding with the
    /// configured keys, open under the tenant's policy (`config::external_policy`), follow a
    /// failover between the configured keys, and never open under RPL's binding with the same
    /// origin, pin and keys; an object signed under RPL's binding is refused, not kept.
    #[test]
    fn receipt_batches_under_an_external_binding() {
        let origin = "log.example/external";
        let leaf0 = b"an opaque leaf 0, never parsed".to_vec();
        let pin = rpl_tlog::record_hash(&leaf0);
        let binding =
            LogBinding::new(b"example/tenant-tlog/1/", b"example/key/1", origin, pin).unwrap();
        let (ka, kb) = (fast_key(51), fast_key(52));
        let keys = [ka.public_key().clone(), kb.public_key().clone()];
        let policy = crate::config::external_policy(&binding, &keys).unwrap();
        let rpl_policy =
            crate::config::external_policy(&LogBinding::rpl(origin, pin).unwrap(), &keys).unwrap();
        let a = LogSigner::with_binding(binding.clone(), ka, rng());
        let b = LogSigner::with_binding(binding.clone(), kb, rng());
        let mut log = MemLog::new(origin);
        log.append(&leaf0);
        for i in 1..NEW {
            log.append(format!("entry {i}").as_bytes());
        }
        let hashes: Vec<Hash> = (OLD..NEW).map(|i| log.leaf_hash(i)).collect();
        let expected = BatchTree::new(&hashes)
            .unwrap()
            .batch(origin, OLD, AT, AT + MMD);
        let round = Round {
            origin,
            p_mmd_millis: MMD,
            sequenced_at: AT,
            old_size: OLD,
            new_size: NEW,
        };
        // A store holding the round's tiles; the round's checkpoint is signed by `cp_signer`.
        let store_and_checkpoint = |cp_signer: &LogSigner<TestRng>| {
            let store = MemStore::default();
            for (path, bytes) in log.tiles_for(NEW) {
                store.objects.borrow_mut().insert(path, bytes);
            }
            let cp = cp_signer.sign_checkpoint(&log.checkpoint_at(NEW)).unwrap();
            (store, cp)
        };
        let write = |store: &MemStore, signer: &LogSigner<TestRng>, cp: &[u8]| {
            write_receipt_batch(store, signer, &policy, round, cp)
                .now_or_never()
                .unwrap()
        };

        // Key A writes; the batch opens under the tenant's policy, not under RPL's binding.
        let (store, cp) = store_and_checkpoint(&a);
        assert_eq!(write(&store, &a, &cp), Ok(Outcome::Written));
        let obj = BatchObject::from_bytes(&store.objects.borrow()[&batch_key(OLD)]).unwrap();
        assert_eq!(ReceiptBatch::open(&obj.note, &policy).unwrap(), expected);
        assert!(ReceiptBatch::open(&obj.note, &rpl_policy).is_err());

        // Failover: A's checkpoint pending, B signs the batch; it opens under the policy.
        let (store, cp) = store_and_checkpoint(&a);
        assert_eq!(write(&store, &b, &cp), Ok(Outcome::Written));
        let obj = BatchObject::from_bytes(&store.objects.borrow()[&batch_key(OLD)]).unwrap();
        assert_eq!(ReceiptBatch::open(&obj.note, &policy).unwrap(), expected);
        let ids: Vec<u32> = Note::from_bytes(&obj.note)
            .unwrap()
            .signatures()
            .iter()
            .map(rpl_tlog::NoteSignature::id)
            .collect();
        assert_eq!(ids, [b.key_id()], "signed by the active key B");

        // An existing object signed with key A under RPL's binding: refused, never kept.
        let rpl_a =
            LogSigner::with_binding(LogBinding::rpl(origin, pin).unwrap(), fast_key(51), rng());
        let foreign = object(&rpl_a, &expected, &hashes);
        assert!(check_existing(&foreign, &expected, &hashes, &policy).is_err());
        let (store, cp) = store_and_checkpoint(&a);
        store
            .objects
            .borrow_mut()
            .insert(batch_key(OLD), foreign.clone());
        let err = write(&store, &a, &cp).unwrap_err();
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert_eq!(store.objects.borrow()[&batch_key(OLD)], foreign);
    }

    #[test]
    fn a_lost_put_race_is_checked_not_overwritten() {
        // The other attempt wrote the same batch (another hedged signature): accepted.
        let f = fixture();
        let theirs = object(&f.signer, &expected(&f), &f.hashes);
        *f.store.race.borrow_mut() = Some(theirs.clone());
        assert_eq!(run(&f, round(&f)), Ok(Outcome::LostRaceVerified));
        assert_eq!(f.store.objects.borrow()[&batch_key(OLD)], theirs);

        // The other attempt wrote a different deadline: an error, and theirs stays.
        let f = fixture();
        let mut b = expected(&f);
        b.merge_deadline += 5;
        let theirs = object(&f.signer, &b, &f.hashes);
        *f.store.race.borrow_mut() = Some(theirs.clone());
        let err = run(&f, round(&f)).unwrap_err();
        assert!(err.contains("written concurrently"), "{err}");
        assert_eq!(f.store.objects.borrow()[&batch_key(OLD)], theirs);
    }

    #[test]
    fn inconsistent_tiles_or_checkpoints_are_errors() {
        let f = fixture();
        let mut r = round(&f);
        r.new_size = NEW + 1;
        assert!(run(&f, r).is_err());
        let mut r = round(&f);
        r.origin = "other.example/log";
        assert!(run(&f, r).is_err());
        let mut r = round(&f);
        r.sequenced_at = u64::MAX;
        assert!(run(&f, r).unwrap_err().contains("overflows"));
        let mut r = round(&f);
        r.old_size = 0;
        r.new_size = MAX_BATCH_LEN + 1;
        assert!(run(&f, r).unwrap_err().contains("MAX_BATCH_LEN"));
        // A corrupted hash tile is caught against the checkpoint root.
        let f = fixture();
        f.store
            .objects
            .borrow_mut()
            .get_mut("tile/0/000.p/9")
            .unwrap()[usize::try_from(OLD).unwrap() * 32] ^= 1;
        assert!(run(&f, round(&f)).unwrap_err().contains("leaf hashes"));
        assert!(f.store.objects.borrow().get(&batch_key(OLD)).is_none());
    }
}
