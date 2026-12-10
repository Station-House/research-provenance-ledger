//! The Worker's per-environment configuration, `config.<DEPLOY_ENV>.json`.
//!
//! `build.rs` reads, validates and embeds it (this file is compiled into both). Every number is a
//! named field; the values in `config.dev.json` are **development values only**, chosen for a
//! quick local loop; `config.staging.json` and `config.production.json` carry D61's (`P_batch`
//! = 5 s, `P_mmd` = 60 min; `docs/DEPLOY.md` justifies every value).
//!
//! The log runs in two tiers (SPEC §7.1, D53): the Worker closes a **batch** every `P_batch`
//! (`p_batch_millis`), signing a checkpoint and, for a non-empty batch, a receipt batch; a
//! **seal** is the batch checkpoint the operator takes every `P_seal`, attests and mirrors
//! outside the Worker. Only seals count for clients, `T_ckpt` / `T_late`, `P_mmd` / O9a and
//! verification; `P_seal` isn't a Worker setting.

use serde::Deserialize;

/// The largest entry a `tlog-tiles` entry bundle can hold (a big-endian `u16` length prefix).
pub const MAX_ENTRY_LEN: u32 = 65_535;

/// The environment variables with which `build.rs` embeds another config or genesis than the
/// environment's committed `config.<DEPLOY_ENV>.json` and `genesis.<DEPLOY_ENV>.bin`: for local
/// development only ([`check_overrides`]).
#[allow(dead_code, reason = "only build.rs and the tests call it")]
pub const OVERRIDE_VARS: [&str; 2] = ["RPL_CONFIG_FILE", "RPL_GENESIS_FILE"];

/// `build.rs`'s first check, before it reads anything: outside `DEPLOY_ENV=dev`, none of
/// [`OVERRIDE_VARS`] may be set to a non-empty value (`is_set` answers that for a variable's
/// name; `build.rs` counts a value that isn't UTF-8 as set). A deployed environment embeds
/// exactly its committed config and genesis, so a stale override left in the operator's shell
/// (local development sets both) refuses the build instead of shipping, say, staging's genesis
/// as production's.
///
/// # Errors
///
/// A message naming every override that is set.
#[allow(dead_code, reason = "only build.rs and the tests call it")]
pub fn check_overrides(deploy_env: &str, is_set: impl Fn(&str) -> bool) -> Result<(), String> {
    if deploy_env == "dev" {
        return Ok(());
    }
    let set: Vec<&str> = OVERRIDE_VARS
        .into_iter()
        .filter(|&name| is_set(name))
        .collect();
    if set.is_empty() {
        return Ok(());
    }
    let (verb, them) = if set.len() == 1 {
        ("is", "it")
    } else {
        ("are", "them")
    };
    Err(format!(
        "{} {verb} allowed only with DEPLOY_ENV=dev, not {deploy_env}: a deployed environment \
         embeds its committed config.{deploy_env}.json and genesis.{deploy_env}.bin; unset {them} \
         and build again",
        set.join(" and ")
    ))
}

/// The Worker's configuration for one deployment (one log).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The log's name: it names the Durable Objects and selects the Worker bindings
    /// `public_<name>` (the public R2 bucket) and `cache_<name>` (the KV deduplication cache).
    /// Lowercase ASCII letters and digits, 1 to 32 characters.
    pub name: String,
    /// The log's origin line and signing-key name. Must equal the embedded genesis's origin.
    pub origin: String,
    /// The log level for Worker logs (`error`, `warn`, `info`, `debug` or `trace`).
    #[serde(default)]
    pub logging_level: Option<String>,
    /// `P_mmd`, the maximum merge delay, in milliseconds: every receipt batch states
    /// `merge_deadline = sequenced_at + p_mmd_millis` (SPEC §7.1). SPEC Appendix A: 60 min (D61).
    pub p_mmd_millis: u64,
    /// `P_batch`, in milliseconds: how often the sequencer runs a sequencing round (Azul's
    /// `sequence_interval`), and so how long a submission waits for its receipt. SPEC hard
    /// bound: `0 < P_batch ≤ P_seal_min` (D53; `P_seal_min` is TBD, so only `> 0` is checked).
    /// D61: 5 s.
    ///
    /// With `max_sequence_skips = 0`, Azul closes a round on **every** alarm, empty or not: each
    /// round writes Durable Object storage and uploads the checkpoint to R2, and a non-empty
    /// round signs a checkpoint and a receipt batch (two code-1 signatures). An idle round
    /// re-uses the cached checkpoint signature (`signer::RplCheckpointSource`), so it signs
    /// nothing, but its storage writes remain: see the README's production floor.
    pub p_batch_millis: u64,
    /// Azul's `max_sequence_skips`: how many rounds entries that would only fill a partial tile
    /// may be held back (0 sequences every round). With a value above 0, Azul still closes an
    /// empty round every `max_sequence_skips + 1` alarms.
    pub max_sequence_skips: usize,
    /// Azul's `sequence_skip_threshold_millis`: entries waiting longer than this are sequenced
    /// even when skipping (`null` for no threshold).
    #[serde(default)]
    pub sequence_skip_threshold_millis: Option<u64>,
    /// The largest entry accepted, in bytes: 1 to [`MAX_ENTRY_LEN`].
    pub max_entry_size: u32,
    /// Azul's `num_batchers`: Batcher Durable Objects in front of the sequencer (0 submits
    /// directly to the sequencer). With batchers, a full pool surfaces as the batcher's `503`
    /// rather than the sequencer's `429`.
    pub num_batchers: u8,
    /// Azul's `max_batch_entries`: a batcher submits its batch once it holds this many entries.
    pub max_batch_entries: usize,
    /// Azul's `batch_timeout_millis`: a batcher submits its batch after this long.
    pub batch_timeout_millis: u64,
    /// How often the Cleaner deletes partial tiles that full tiles have superseded, in seconds.
    pub clean_interval_secs: u64,
    /// A Durable Object location hint, or `null`.
    #[serde(default)]
    pub location_hint: Option<String>,
    /// **TEST-ONLY** hooks for the local end-to-end test (default `false`; `config.dev.json`
    /// leaves it off, and `scripts/e2e.sh` builds with a copy that turns it on). A build without
    /// the `test-only-hooks` feature has no hook code, and `build.rs` refuses a configuration that
    /// sets this without the feature ([`Config::check_hooks`]). They take effect only if, in
    /// addition, the embedded genesis pins nothing but TEST-ONLY authorities
    /// (`crate::test_only_hooks`). Today there is one:
    /// `POST /seal` with the header `rpl-test-only-drop-seal-record: 1` moves the seal floor and
    /// then drops the record, as a crash before its sequencing round would, so the test can
    /// reach the stuck-floor state that `POST /seal/nudge` resolves.
    #[serde(default)]
    pub test_only_hooks: bool,
}

impl Config {
    /// `build.rs`'s check that a configuration asking for the **TEST-ONLY** hooks
    /// (`test_only_hooks`) is built with them (`hooks_compiled`: the `test-only-hooks` feature).
    ///
    /// # Errors
    ///
    /// A message if it asks for them in a build without them.
    pub fn check_hooks(&self, hooks_compiled: bool) -> Result<(), String> {
        if self.test_only_hooks && !hooks_compiled {
            Err(
                "it asks for the TEST-ONLY hooks (test_only_hooks), but this build doesn't \
                 have the test-only-hooks feature: refusing to build (only the dev \
                 environment's build enables it)"
                    .into(),
            )
        } else {
            Ok(())
        }
    }

    /// Checks the fields' ranges.
    ///
    /// # Errors
    ///
    /// A message naming the first field out of range.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name.len() > 32
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err("name: 1 to 32 lowercase ASCII letters and digits".into());
        }
        if self.p_mmd_millis == 0 {
            return Err("p_mmd_millis must be positive".into());
        }
        if self.p_batch_millis == 0 {
            return Err("p_batch_millis must be positive (0 < P_batch)".into());
        }
        if self.max_entry_size == 0 || self.max_entry_size > MAX_ENTRY_LEN {
            return Err(format!("max_entry_size must be 1 to {MAX_ENTRY_LEN}"));
        }
        if self.max_batch_entries == 0 {
            return Err("max_batch_entries must be positive".into());
        }
        if self.batch_timeout_millis == 0 {
            return Err("batch_timeout_millis must be positive".into());
        }
        if self.clean_interval_secs == 0 {
            return Err("clean_interval_secs must be positive".into());
        }
        if let Some(level) = &self.logging_level
            && !["error", "warn", "info", "debug", "trace"].contains(&level.as_str())
        {
            return Err("logging_level: error, warn, info, debug or trace".into());
        }
        if let Some(hint) = &self.location_hint
            && ![
                "wnam", "enam", "sam", "weur", "eeur", "apac", "oc", "afr", "me",
            ]
            .contains(&hint.as_str())
        {
            return Err(format!("location_hint: unknown location {hint:?}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `build.rs`'s override check: any override is refused outside `dev` (staging, production,
    /// and a `DEPLOY_ENV` that differs from `dev` only in case), whichever is set; `dev` takes
    /// them; with none set, every environment passes.
    #[test]
    fn overrides_are_refused_outside_dev() {
        let none = |_: &str| false;
        let all = |_: &str| true;
        for env in ["dev", "staging", "production"] {
            check_overrides(env, none).unwrap();
        }
        check_overrides("dev", all).unwrap();
        for env in ["staging", "production", "Dev", "DEV"] {
            for var in OVERRIDE_VARS {
                let e = check_overrides(env, |name| name == var).unwrap_err();
                assert!(e.starts_with(&format!("{var} is allowed only")), "{e}");
                assert!(e.contains(&format!("not {env}:")), "{e}");
                assert!(e.ends_with("unset it and build again"), "{e}");
            }
            let e = check_overrides(env, all).unwrap_err();
            assert!(
                e.starts_with("RPL_CONFIG_FILE and RPL_GENESIS_FILE are allowed only"),
                "{e}"
            );
            assert!(e.ends_with("unset them and build again"), "{e}");
        }
    }

    /// The deployed environments' committed configurations: valid, with D61's `P_batch` and
    /// `P_mmd`, never asking for the TEST-ONLY hooks, and each for its own genesis's origin
    /// (`build.rs` checks the same for the environment it builds; this checks both, every run).
    #[test]
    fn the_deployed_configs_validate_against_their_geneses() {
        for (env, text, genesis) in [
            (
                "staging",
                include_str!("../config.staging.json"),
                &include_bytes!("../genesis.staging.bin")[..],
            ),
            (
                "production",
                include_str!("../config.production.json"),
                &include_bytes!("../genesis.production.bin")[..],
            ),
        ] {
            let c: Config = serde_json::from_str(text).unwrap();
            c.validate().unwrap();
            c.check_hooks(false).unwrap();
            assert!(!c.test_only_hooks, "{env}");
            assert_eq!(c.name, env);
            assert_eq!(c.p_batch_millis, 5_000, "{env}: P_batch (D61)");
            assert_eq!(c.p_mmd_millis, 3_600_000, "{env}: P_mmd (D61)");
            assert_eq!(c.max_sequence_skips, 0, "{env}: every round closes");
            assert_eq!(
                c.max_entry_size, MAX_ENTRY_LEN,
                "{env}: room for seal records"
            );
            assert_eq!(
                c.location_hint.as_deref(),
                Some("wnam"),
                "{env}: the CTO's region (2026-12-10), the buckets' too (docs/DEPLOY.md)"
            );
            let g = rpl_tlog::Genesis::from_bytes(genesis).unwrap();
            assert_eq!(g.origin(), c.origin, "{env}");
        }
    }
}
