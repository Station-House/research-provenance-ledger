// The Durable Object classes follow the shape of Azul's `ct_worker` (Copyright (c) 2025
// Cloudflare, Inc.; BSD-3-Clause, https://opensource.org/licenses/BSD-3-Clause).

//! The Cleaner Durable Object: Azul's `GenericCleaner`, deleting partial tiles that full tiles
//! have superseded. It verifies the checkpoint it reads with the genesis's log key, and never
//! reads the signing secret.

use std::{rc::Rc, time::Duration};

use generic_log_worker::{CheckpointVerifierSource, CleanerConfig, GenericCleaner};
use rpl_tlog::{CompositeNoteVerifier, LogBinding, SignatureKind};
use signed_note::{KeyName, VerifierList};
use tlog_entry::{PendingLogEntry, TlogTilesPendingLogEntry};
#[allow(clippy::wildcard_imports)]
use worker::*;

use crate::{CONFIG, GENESIS};

/// The checkpoint verifier (kind 1, the log's binding), built once.
struct Verifiers(Rc<VerifierList>);

impl CheckpointVerifierSource for Verifiers {
    fn verifiers(&self) -> impl Future<Output = Result<Rc<VerifierList>>> + '_ {
        std::future::ready(Ok(Rc::clone(&self.0)))
    }
}

/// The checkpoint verifier from the genesis's log key: no secret is read. With more than one
/// log key the Cleaner can't tell which one signs (Azul's `open_checkpoint` needs exactly the
/// signing key's verifier), so it fails closed until key rotation is designed.
fn verifiers() -> std::result::Result<(KeyName, Verifiers), String> {
    crate::check_config()?;
    let [key] = GENESIS.log_keys() else {
        return Err(format!(
            "refusing to start: the genesis lists {} log keys; the Cleaner supports exactly one \
             until key rotation is designed",
            GENESIS.log_keys().len()
        ));
    };
    let name = KeyName::new(CONFIG.origin.clone()).map_err(|e| e.to_string())?;
    let binding = LogBinding::rpl(GENESIS.origin(), GENESIS.pin()).map_err(|e| e.to_string())?;
    let verifier = CompositeNoteVerifier::new(
        name.clone(),
        key.clone(),
        SignatureKind::Checkpoint,
        &binding,
    );
    Ok((
        name,
        Verifiers(Rc::new(VerifierList::new(vec![Box::new(verifier)]))),
    ))
}

#[durable_object(alarm)]
struct Cleaner(std::result::Result<GenericCleaner<Verifiers>, String>);

impl DurableObject for Cleaner {
    fn new(state: State, env: Env) -> Self {
        let (origin, verifiers) = match verifiers() {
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
