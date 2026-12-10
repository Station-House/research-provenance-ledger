#![doc = include_str!("../README.md")]

use std::sync::LazyLock;

use rpl_tlog::Genesis;

mod batch;
mod batch_writer;
mod batcher_do;
mod cleaner_do;
mod config;
mod entry;
mod frontend;
mod metadata;
mod seal;
mod sequencer_do;
mod signer;

/// TEST-ONLY: RFC 3161 tokens by the fixture authorities of `rpl-tlog`'s tests, for the unit
/// tests of `/seal`.
#[cfg(test)]
#[path = "../../rpl-tlog/tests/common/tsa.rs"]
mod test_only_tsa;

pub(crate) use entry::RplLogEntry;
pub(crate) use metadata::RplSequenceMetadata;

/// The deployment's configuration, `config.<DEPLOY_ENV>.json`, embedded and validated by
/// `build.rs`.
pub(crate) static CONFIG: LazyLock<config::Config> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/config.json")))
        .expect("build.rs validated the config")
});

/// The deployment's genesis bytes (entry 0), embedded by `build.rs`.
pub(crate) static GENESIS_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/genesis.bin"));

/// The deployment's genesis.
pub(crate) static GENESIS: LazyLock<Genesis> =
    LazyLock::new(|| Genesis::from_bytes(GENESIS_BYTES).expect("build.rs validated the genesis"));

/// The startup check every component runs: the configuration is valid and its origin is the
/// genesis's.
///
/// # Errors
///
/// A message if not (`build.rs` already refuses to build such a Worker).
pub(crate) fn check_config() -> Result<(), String> {
    CONFIG
        .validate()
        .map_err(|e| format!("refusing to start: config: {e}"))?;
    if CONFIG.origin == GENESIS.origin() {
        Ok(())
    } else {
        Err(format!(
            "refusing to start: the configured origin {:?} is not the genesis's {:?}",
            CONFIG.origin,
            GENESIS.origin()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_config_and_genesis_agree() {
        check_config().unwrap();
        assert!(GENESIS.as_bytes().len() <= usize::try_from(config::MAX_ENTRY_LEN).unwrap());
    }
}
