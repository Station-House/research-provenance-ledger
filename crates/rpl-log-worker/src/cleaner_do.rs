// The Durable Object classes follow the shape of Azul's `ct_worker` (Copyright (c) 2025
// Cloudflare, Inc.; BSD-3-Clause, https://opensource.org/licenses/BSD-3-Clause).

//! The Cleaner Durable Object: Azul's `GenericCleaner`, deleting partial tiles that full tiles
//! have superseded. It opens the checkpoint it reads with the verifier of whichever genesis log
//! key signed it ([`GenesisCheckpointKeys`]), so it runs under a genesis with any number of log
//! keys and across a failover, and it never reads the signing secret.

use std::{rc::Rc, time::Duration};

use generic_log_worker::{
    CheckpointVerifierSource, CleanerConfig, GenericCleaner, load_public_bucket,
};
use signed_note::{KeyName, VerifierList};
use tlog_entry::{PendingLogEntry, TlogTilesPendingLogEntry};
#[allow(clippy::wildcard_imports)]
use worker::*;

use crate::{
    CONFIG, Log,
    signer::{CheckpointCopies, GenesisCheckpointKeys},
    storage::{BucketCheckpoint, R2Store},
};

/// The Cleaner's checkpoint verifiers: for each checkpoint Azul's Cleaner opens (the public
/// bucket's), the kind-1 verifier of the genesis log key that signed it, read from the bucket
/// beside Azul's own read (at most one extra read per cleaning run: Azul reads the bucket's
/// checkpoint first and then asks for the verifiers, and only on runs that need the log's
/// current size). If the sequencer replaces the checkpoint with
/// one signed by another genesis key between the two reads (the first round after a failover),
/// that run fails to open it and the next run succeeds.
struct Verifiers<C> {
    keys: GenesisCheckpointKeys,
    copies: C,
}

impl<C: CheckpointCopies> CheckpointVerifierSource for Verifiers<C> {
    async fn verifiers(&self) -> Result<Rc<VerifierList>> {
        let copies = self.copies.read().await.map_err(Error::RustError)?;
        let (list, _) = self.keys.verifiers_for(&copies).map_err(Error::RustError)?;
        Ok(Rc::new(list))
    }
}

/// The Cleaner's key name and verifier source for `log` (its genesis's keys and binding, or the
/// configured ones in external-genesis mode), over the checkpoint `copies`: no secret is read.
/// Any number of log keys (at least one) is accepted.
fn verifiers<C: CheckpointCopies>(
    log: &Log,
    copies: C,
) -> std::result::Result<(KeyName, Verifiers<C>), String> {
    let name = KeyName::new(log.origin().to_owned()).map_err(|e| e.to_string())?;
    let keys = GenesisCheckpointKeys::of_log(log)?;
    Ok((name, Verifiers { keys, copies }))
}

#[durable_object(alarm)]
struct Cleaner(std::result::Result<GenericCleaner<Verifiers<BucketCheckpoint<R2Store>>>, String>);

impl DurableObject for Cleaner {
    fn new(state: State, env: Env) -> Self {
        let setup = crate::check_config().and_then(|()| {
            let bucket = load_public_bucket(&env, &CONFIG.name)
                .map_err(|e| format!("public bucket: {e}"))?;
            verifiers(crate::log(), BucketCheckpoint(R2Store(bucket)))
        });
        let (origin, verifiers) = match setup {
            Ok(v) => v,
            Err(e) => {
                log::error!("{}: cleaner refusing to start: {e}", CONFIG.name);
                return Cleaner(Err(e));
            }
        };
        let config = CleanerConfig {
            name: CONFIG.name.clone(),
            origin,
            data_path: TlogTilesPendingLogEntry::DATA_TILE_PATH,
            aux_path: TlogTilesPendingLogEntry::AUX_TILE_PATH,
            verifiers,
            clean_interval: Duration::from_secs(CONFIG.clean_interval_secs),
        };
        Cleaner(Ok(GenericCleaner::new(state, &env, config)))
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        match &self.0 {
            Ok(c) => c.fetch(req).await,
            Err(e) => Err(Error::RustError(format!("cleaner refused to start: {e}"))),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        match &self.0 {
            Ok(c) => c.alarm().await,
            Err(e) => Err(Error::RustError(format!("cleaner refused to start: {e}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use futures_util::FutureExt as _;

    use super::*;
    use crate::{
        batch_writer::{
            BatchStore,
            tests::{fast_key, genesis_with_keys},
        },
        signer::tests::{azul_note, signer},
    };

    /// A bucket holding only Azul's `checkpoint` object (or nothing).
    #[derive(Default)]
    struct Bucket(RefCell<Option<Vec<u8>>>);

    impl BatchStore for &Bucket {
        fn get(
            &self,
            key: &str,
        ) -> impl Future<Output = std::result::Result<Option<Vec<u8>>, String>> {
            assert_eq!(key, "checkpoint");
            std::future::ready(Ok(self.0.borrow().clone()))
        }

        fn put_if_absent(
            &self,
            _: &str,
            _: Vec<u8>,
        ) -> impl Future<Output = std::result::Result<bool, String>> {
            std::future::ready(Err("the Cleaner's verifier source never writes".into()))
        }
    }

    /// Opens the bucket's checkpoint as Azul's Cleaner does: the source's list, then
    /// `open_checkpoint` (`GenericCleaner::current_size`).
    fn cleaner_size(
        origin: &str,
        v: &Verifiers<BucketCheckpoint<&Bucket>>,
        bucket: &Bucket,
    ) -> Result<u64> {
        let list = v.verifiers().now_or_never().unwrap()?;
        let note = bucket.0.borrow().clone().unwrap();
        tlog_checkpoint::open_checkpoint(origin, &list, u64::MAX, &note)
            .map(|(cp, _)| cp.size())
            .map_err(|e| Error::RustError(e.to_string()))
    }

    /// The Cleaner starts under a two-key genesis (v0.3.0 refused anything but one key), and
    /// opens a checkpoint signed by either key, before and after a failover, but none signed
    /// by a key outside the genesis.
    #[test]
    fn the_cleaner_starts_with_two_keys_and_follows_a_failover() {
        let (ka, kb) = (fast_key(21), fast_key(22));
        let genesis = genesis_with_keys(&[&ka, &kb]);
        let bucket = Bucket::default();
        let log = Log::from_genesis(genesis.clone()).unwrap();
        let (name, v) = verifiers(&log, BucketCheckpoint(&bucket)).unwrap();
        assert_eq!(name.as_str(), genesis.origin());
        // No checkpoint yet: an error, not a panic.
        assert!(v.verifiers().now_or_never().unwrap().is_err());
        let (a, b) = (signer(&genesis, &ka), signer(&genesis, &kb));
        *bucket.0.borrow_mut() = Some(azul_note(genesis.origin(), 300, 1, &[&a]));
        assert_eq!(cleaner_size(genesis.origin(), &v, &bucket).unwrap(), 300);
        *bucket.0.borrow_mut() = Some(azul_note(genesis.origin(), 600, 2, &[&b]));
        assert_eq!(cleaner_size(genesis.origin(), &v, &bucket).unwrap(), 600);
        // A key outside the genesis, under the same origin and pin.
        let outside = rpl_tlog::LogSigner::with_binding(
            rpl_tlog::LogBinding::rpl(genesis.origin(), genesis.pin()).unwrap(),
            fast_key(23),
            getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        );
        *bucket.0.borrow_mut() = Some(azul_note(genesis.origin(), 900, 3, &[&outside]));
        assert!(v.verifiers().now_or_never().unwrap().is_err());
        *bucket.0.borrow_mut() = Some(azul_note(genesis.origin(), 900, 3, &[&a, &b]));
        assert!(v.verifiers().now_or_never().unwrap().is_err());
    }

    #[test]
    fn the_cleaner_starts_with_the_embedded_genesis() {
        let bucket = Bucket::default();
        assert!(verifiers(crate::log(), BucketCheckpoint(&bucket)).is_ok());
    }

    /// External-genesis mode: the Cleaner opens checkpoints of the configured keys under the
    /// configured binding, before and after a failover, and none signed under RPL's binding.
    #[test]
    fn the_cleaner_follows_an_external_log() {
        use crate::signer::{signer_for, tests::external_log};
        let (ka, kb) = (fast_key(41), fast_key(42));
        let log = external_log(&[&ka, &kb]);
        let origin = log.origin().to_owned();
        let bucket = Bucket::default();
        let (name, v) = verifiers(&log, BucketCheckpoint(&bucket)).unwrap();
        assert_eq!(name.as_str(), origin);
        let copy = |k: &rpl_tlog::rpl_sig::SigningKey| {
            rpl_tlog::rpl_sig::SigningKey::from_bytes(k.public_key().algorithm(), &k.to_bytes())
                .unwrap()
        };
        let (a, b) = (
            signer_for(&log, copy(&ka)).unwrap(),
            signer_for(&log, copy(&kb)).unwrap(),
        );
        *bucket.0.borrow_mut() = Some(azul_note(&origin, 300, 1, &[&a]));
        assert_eq!(cleaner_size(&origin, &v, &bucket).unwrap(), 300);
        *bucket.0.borrow_mut() = Some(azul_note(&origin, 600, 2, &[&b]));
        assert_eq!(cleaner_size(&origin, &v, &bucket).unwrap(), 600);
        let rpl = rpl_tlog::LogSigner::with_binding(
            rpl_tlog::LogBinding::rpl(&origin, log.binding.genesis_pin()).unwrap(),
            copy(&ka),
            getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        );
        *bucket.0.borrow_mut() = Some(azul_note(&origin, 900, 3, &[&rpl]));
        assert!(v.verifiers().now_or_never().unwrap().is_err());
    }
}
