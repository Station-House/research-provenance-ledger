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
mod init;
mod metadata;
mod seal;
mod sequencer_do;
mod signer;
mod storage;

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

/// The deployment's leaf 0, embedded by `build.rs`: an RPL genesis in RPL's own mode, opaque
/// bytes in external-genesis mode (`config::ExternalGenesis`).
pub(crate) static GENESIS_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/genesis.bin"));

/// TEST-ONLY: the embedded genesis, for unit tests (they build with the dev config, RPL's own
/// mode). The Worker's code reads the log through [`log`].
#[cfg(test)]
pub(crate) static GENESIS: LazyLock<Genesis> =
    LazyLock::new(|| Genesis::from_bytes(GENESIS_BYTES).expect("unit tests embed an RPL genesis"));

/// The deployment's log: what every component signs and verifies under.
pub(crate) static LOG: LazyLock<Result<Log, String>> =
    LazyLock::new(|| match &CONFIG.external_genesis {
        None => Genesis::from_bytes(GENESIS_BYTES)
            .map_err(|e| format!("the genesis: {e}"))
            .and_then(Log::from_genesis),
        Some(ext) => ext.resolve(&CONFIG.origin, GENESIS_BYTES).map(|e| Log {
            binding: e.binding,
            keys: e.log_keys,
            genesis: None,
        }),
    });

/// The deployment's log: its binding (context prefix, key-ID domain, origin, genesis pin) and
/// its log keys, from the RPL genesis in RPL's own mode, or from the configuration in
/// external-genesis mode.
#[derive(Debug)]
pub(crate) struct Log {
    /// What every log signature is bound to: `LogBinding::rpl(origin, pin)` in RPL's mode, the
    /// configured prefix and domain in external-genesis mode.
    pub binding: rpl_tlog::LogBinding,
    /// Every key a checkpoint may be signed by.
    pub keys: Vec<rpl_tlog::rpl_sig::PublicKey>,
    /// The RPL genesis, in RPL's own mode; `None` in external-genesis mode.
    pub genesis: Option<Genesis>,
}

impl Log {
    /// The log an RPL genesis describes: RPL's binding (`LogBinding::rpl`) and the genesis's
    /// keys.
    ///
    /// # Errors
    ///
    /// A message if the binding can't be built (a valid genesis always has one).
    pub(crate) fn from_genesis(genesis: Genesis) -> Result<Self, String> {
        let binding = rpl_tlog::LogBinding::rpl(genesis.origin(), genesis.pin())
            .map_err(|e| format!("the genesis binding: {e}"))?;
        Ok(Self {
            binding,
            keys: genesis.log_keys().to_vec(),
            genesis: Some(genesis),
        })
    }

    /// The log's origin (and key name).
    pub(crate) fn origin(&self) -> &str {
        self.binding.origin()
    }

    /// The log's policy: the genesis's (`WitnessPolicy::from_genesis`, as before external
    /// mode) or the configured log's (Unattested).
    pub(crate) fn policy(&self) -> Result<rpl_tlog::WitnessPolicy, String> {
        match &self.genesis {
            Some(g) => rpl_tlog::WitnessPolicy::from_genesis(g).map_err(|e| e.to_string()),
            None => rpl_tlog::WitnessPolicy::from_parts(
                self.binding.clone(),
                &self.keys,
                &[],
                0,
                &[],
                0,
                rpl_tlog::BootstrapPhase::Unattested,
            )
            .map_err(|e| e.to_string()),
        }
    }

    /// The bootstrap phase: the genesis's, or Unattested in external-genesis mode (so no seal
    /// records).
    pub(crate) fn bootstrap(&self) -> rpl_tlog::BootstrapPhase {
        self.genesis
            .as_ref()
            .map_or(rpl_tlog::BootstrapPhase::Unattested, Genesis::bootstrap)
    }
}

/// The deployment's log, once [`check_config`] has passed (it fails if the log can't be built).
///
/// # Panics
///
/// If the log can't be built: callers run [`check_config`] first, and `build.rs` refuses to
/// build such a Worker.
pub(crate) fn log() -> &'static Log {
    LOG.as_ref()
        .expect("check_config passed and build.rs validated the log")
}

/// The startup check every component runs: the configuration is valid, asks for the TEST-ONLY
/// hooks only in a build that has them, and its origin is the genesis's (RPL's mode); or, in
/// external-genesis mode, leaf 0 matches the configured pin and the configured binding and keys
/// are valid (`config::ExternalGenesis::resolve`).
///
/// # Errors
///
/// A message if not (`build.rs` already refuses to build such a Worker).
pub(crate) fn check_config() -> Result<(), String> {
    CONFIG
        .validate()
        .and_then(|()| CONFIG.check_hooks(cfg!(feature = "test-only-hooks")))
        .map_err(|e| format!("refusing to start: config: {e}"))?;
    let log = LOG
        .as_ref()
        .map_err(|e| format!("refusing to start: {e}"))?;
    if CONFIG.origin == log.origin() {
        Ok(())
    } else {
        Err(format!(
            "refusing to start: the configured origin {:?} is not the genesis's {:?}",
            CONFIG.origin,
            log.origin()
        ))
    }
}

/// The prefix `rpl-ops dev-setup --test-only-tsa-dir` gives the TEST-ONLY authorities' names.
#[cfg(any(test, feature = "test-only-hooks"))]
const TEST_ONLY_AUTHORITY_PREFIX: &str = "test-only-tsa-";

/// Whether the TEST-ONLY hooks are on. Three gates, all required:
///
/// 1. **compile time**: the hooks exist only in a build with the `test-only-hooks` feature (or
///    in unit tests); a release build has no hook code at all;
/// 2. the configuration asks for them (`test_only_hooks`; `build.rs` refuses a configuration
///    that asks without the feature; `scripts/e2e.sh` builds with one that asks);
/// 3. the embedded genesis is a TEST-ONLY one (timestamp-authority phase, every authority named
///    `test-only-tsa-…`), as defence in depth: a genesis for a real log names real authorities,
///    so the hooks stay off whatever the configuration says.
#[cfg(any(test, feature = "test-only-hooks"))]
pub(crate) fn test_only_hooks() -> bool {
    LOG.as_ref()
        .ok()
        .and_then(|l| l.genesis.as_ref())
        .is_some_and(|g| hooks_allowed(CONFIG.test_only_hooks, g))
}

#[cfg(any(test, feature = "test-only-hooks"))]
fn hooks_allowed(configured: bool, genesis: &Genesis) -> bool {
    let authorities = genesis.timestamp_authorities();
    configured
        && genesis.bootstrap() == rpl_tlog::BootstrapPhase::TimestampAuthority
        && !authorities.is_empty()
        && authorities
            .iter()
            .all(|t| t.name.starts_with(TEST_ONLY_AUTHORITY_PREFIX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_only_hooks_need_the_flag_and_a_test_only_genesis() {
        use rpl_tlog::{BootstrapPhase, GenesisParams, TimestampAuthority};
        let named = |names: &[&str]| {
            let mut params: GenesisParams = GENESIS.params().clone();
            params.timestamp_authorities = names
                .iter()
                .zip(test_only_tsa::authorities())
                .map(|(n, t)| TimestampAuthority {
                    name: (*n).to_owned(),
                    ..t
                })
                .collect();
            params.k_tsa = 3;
            params.bootstrap = BootstrapPhase::TimestampAuthority;
            Genesis::new(params).unwrap()
        };
        let test_only = named(&["test-only-tsa-a", "test-only-tsa-b", "test-only-tsa-c"]);
        assert!(hooks_allowed(true, &test_only));
        assert!(!hooks_allowed(false, &test_only));
        let mixed = named(&["test-only-tsa-a", "test-only-tsa-b", "digicert"]);
        assert!(!hooks_allowed(true, &mixed));
        let real = named(&["digicert", "sectigo", "globalsign"]);
        assert!(!hooks_allowed(true, &real));
        // The committed build-only dev genesis names placeholders: no hooks.
        assert!(!hooks_allowed(
            true,
            &Genesis::from_bytes(include_bytes!("../genesis.dev.bin")).unwrap()
        ));
    }

    /// `build.rs` refuses a configuration asking for the TEST-ONLY hooks without the
    /// `test-only-hooks` feature; the committed dev configuration doesn't ask (so the release
    /// build, without the feature, builds).
    #[test]
    fn a_config_asking_for_the_hooks_needs_the_feature() {
        let mut c: config::Config =
            serde_json::from_str(include_str!("../config.dev.json")).unwrap();
        assert!(!c.test_only_hooks, "config.dev.json leaves the hooks off");
        c.check_hooks(false).unwrap();
        c.check_hooks(true).unwrap();
        c.test_only_hooks = true;
        let e = c.check_hooks(false).unwrap_err();
        assert!(e.contains("test-only-hooks feature"), "{e}");
        c.check_hooks(true).unwrap();
    }

    #[test]
    fn the_embedded_config_and_genesis_agree() {
        check_config().unwrap();
        assert!(GENESIS.as_bytes().len() <= usize::try_from(config::MAX_ENTRY_LEN).unwrap());
    }
}
