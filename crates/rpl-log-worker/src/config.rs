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

/// The environment variable naming the directory an **external-genesis** deployment is built
/// from (absolute, or relative to this crate): it holds that deployment's
/// `config.<DEPLOY_ENV>.json`, `genesis.<DEPLOY_ENV>.bin` (leaf 0) and `wrangler.jsonc`, so
/// another tenant's log is built from its own repository's files, none of them in this one.
/// See [`check_external_dir`] and [`Config::check_mode`].
#[allow(dead_code, reason = "only build.rs and the tests use it")]
pub const EXTERNAL_DIR_VAR: &str = "RPL_EXTERNAL_DIR";

/// `build.rs`'s check of [`EXTERNAL_DIR_VAR`] (`set`: it is set to a non-empty value), before
/// it reads anything: refused with `DEPLOY_ENV=dev` (local development uses the overrides), and
/// refused for an environment of this crate's own (`own_env`: `config.<DEPLOY_ENV>.json` exists
/// here), so a stale value in the operator's shell can't turn RPL's staging or production build
/// into another log's.
///
/// # Errors
///
/// A message saying which.
#[allow(dead_code, reason = "only build.rs and the tests call it")]
pub fn check_external_dir(deploy_env: &str, set: bool, own_env: bool) -> Result<(), String> {
    if !set {
        return Ok(());
    }
    if deploy_env == "dev" {
        return Err(format!(
            "{EXTERNAL_DIR_VAR} is for deployed external-genesis logs, not DEPLOY_ENV=dev (local \
             development uses RPL_CONFIG_FILE and RPL_GENESIS_FILE)"
        ));
    }
    if own_env {
        return Err(format!(
            "{EXTERNAL_DIR_VAR} is set, but {deploy_env} is one of this crate's own \
             environments (config.{deploy_env}.json): unset it and build again"
        ));
    }
    Ok(())
}

/// The Worker's configuration for one deployment (one log).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The log's name: it names the Durable Objects and selects the Worker bindings
    /// `public_<name>` (the public R2 bucket) and `cache_<name>` (the KV deduplication cache).
    /// Lowercase ASCII letters and digits, 1 to 32 characters.
    pub name: String,
    /// The log's origin line and signing-key name. In RPL's mode it must equal the embedded
    /// genesis's origin; in external-genesis mode it defines the origin.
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
    /// **External-genesis mode** (absent: RPL's own mode, unchanged): the Worker sequences a
    /// log whose leaf 0 isn't an RPL genesis, for another tenant of this crate (see
    /// [`ExternalGenesis`] and the README's "External-genesis mode").
    #[serde(default)]
    pub external_genesis: Option<ExternalGenesis>,
    /// The **writers** that may append records through `POST /add-record` (default none, so
    /// the route refuses everything): each with its own bearer token (a Worker secret), the
    /// record kinds it may append, and the contexts it may append them in ([`WriterConfig`]).
    /// RPL's own mode only: refused in external-genesis mode, whose entries are opaque.
    #[serde(default)]
    pub writers: Vec<WriterConfig>,
}

/// A writer of records (`config.<env>.json`'s `writers`): who may append which records through
/// `POST /add-record`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WriterConfig {
    /// The writer's name, which every record it appends must carry in its `writer` field
    /// (`rpl_tlog::record::valid_writer`: `[a-z][a-z0-9-]{0,31}`).
    pub name: String,
    /// The name of the Worker secret holding its bearer token: `[A-Z][A-Z0-9_]*`, distinct from
    /// every other writer's and from every other secret the Worker reads ([`OTHER_SECRETS`]).
    /// Until the secret is set (non-empty), the writer's requests are refused. The JSON key is
    /// `secret`; the field is named for what it holds, a binding's name, never a token.
    #[serde(rename = "secret")]
    pub binding: String,
    /// The record kinds it may append (each one this build knows,
    /// `rpl_tlog::record::KNOWN_KINDS`): non-empty, no duplicates.
    pub kinds: Vec<String>,
    /// The contexts it may append them in (each `rpl_tlog::record::valid_context`): non-empty,
    /// no duplicates.
    pub contexts: Vec<String>,
}

/// Every Worker secret the Worker reads other than the writers' tokens: the log key
/// (`LOG_SIGNING_KEY`), the interim submission token (`SUBMIT_TOKEN`) and the operator's token
/// (`SEAL_TOKEN`). A writer's secret may be none of them.
pub const OTHER_SECRETS: [&str; 3] = ["LOG_SIGNING_KEY", "SUBMIT_TOKEN", "SEAL_TOKEN"];

/// Whether `s` is a Worker secret name a writer may use: `[A-Z][A-Z0-9_]*`.
fn valid_secret_name(s: &str) -> bool {
    let b = s.as_bytes();
    b.first().is_some_and(u8::is_ascii_uppercase)
        && b.iter()
            .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

/// Whether `items` has no two equal elements.
fn distinct<T: Ord>(items: impl IntoIterator<Item = T>) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    items.into_iter().all(|i| seen.insert(i))
}

/// Checks the `writers` list (see [`WriterConfig`]); `external` is whether the log is in
/// external-genesis mode.
fn validate_writers(writers: &[WriterConfig], external: bool) -> Result<(), String> {
    use rpl_tlog::record::{KNOWN_KINDS, valid_context, valid_writer};
    if writers.is_empty() {
        return Ok(());
    }
    if external {
        return Err(
            "writers: records are RPL's, and an external-genesis log's entries are opaque: no \
             writers in external-genesis mode"
                .into(),
        );
    }
    for (i, w) in writers.iter().enumerate() {
        if !valid_writer(&w.name) {
            return Err(format!(
                "writers[{i}].name {:?}: [a-z][a-z0-9-]{{0,31}}",
                w.name
            ));
        }
        if !valid_secret_name(&w.binding) {
            return Err(format!(
                "writers[{i}].secret {:?}: a Worker secret name, [A-Z][A-Z0-9_]*",
                w.binding
            ));
        }
        if OTHER_SECRETS.contains(&w.binding.as_str()) {
            return Err(format!(
                "writers[{i}].secret {:?} is a secret the Worker reads for another purpose \
                 ({}): give the writer its own",
                w.binding,
                OTHER_SECRETS.join(", ")
            ));
        }
        if w.kinds.is_empty() || !distinct(&w.kinds) {
            return Err(format!("writers[{i}].kinds: at least one kind, none twice"));
        }
        if let Some(k) = w.kinds.iter().find(|k| !KNOWN_KINDS.contains(&k.as_str())) {
            return Err(format!(
                "writers[{i}].kinds: {k:?} isn't a record kind this build knows ({})",
                KNOWN_KINDS.join(", ")
            ));
        }
        if w.contexts.is_empty() || !distinct(&w.contexts) {
            return Err(format!(
                "writers[{i}].contexts: at least one context, none twice"
            ));
        }
        if let Some(c) = w.contexts.iter().find(|c| !valid_context(c)) {
            return Err(format!(
                "writers[{i}].contexts: {c:?} isn't a context (1 to 128 bytes of '/'-separated \
                 segments, each [a-z0-9] or [a-z0-9][a-z0-9.-]*[a-z0-9])"
            ));
        }
    }
    if !distinct(writers.iter().map(|w| &w.name)) {
        return Err("writers: two writers with the same name".into());
    }
    if !distinct(writers.iter().map(|w| &w.binding)) {
        return Err("writers: two writers with the same secret".into());
    }
    Ok(())
}

/// The `external_genesis` block: what an RPL genesis would otherwise supply.
///
/// In this mode leaf 0 is opaque bytes (the embedded `genesis.bin`, never parsed), the origin is
/// the config's `origin`, and checkpoints, receipt batches and the cleaner's checks are signed
/// and verified under `LogBinding::new(context_prefix, key_id_domain, origin, pin)` with the
/// keys `log_keys`, under an Unattested policy: no witnesses, no timestamp authorities (so no
/// seal records: `/seal` and `/seal/nudge` answer `404`). Entries are opaque: `add-entry`
/// doesn't reserve RPL's seal-record and seal-nudge prefixes.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalGenesis {
    /// Leaf 0's `tlog-tiles` leaf hash, `SHA-256(0x00 ‖ leaf 0)`, as 64 lowercase hex digits.
    /// The build and the startup both recompute it from the embedded leaf 0 and refuse on a
    /// mismatch.
    pub pin: String,
    /// The signing context's prefix: printable ASCII (no spaces) ending with `/`, with at least
    /// one byte other than `/`. Neither it nor RPL's own prefix (`stationhouse/rpl/1/`) may be
    /// a prefix of the other, so no signature under it can be read as RPL's
    /// (`rpl_tlog::composite`'s rule for distinct tenants).
    pub context_prefix: String,
    /// The key-ID domain: non-empty printable ASCII (no spaces), and not RPL's own
    /// (`stationhouse/rpl-key/1`), which separates tenants a second time.
    pub key_id_domain: String,
    /// The log's keys (at least one): every key a checkpoint may be signed by. The Worker's
    /// `LOG_SIGNING_KEY` must be one of them (checked at startup).
    pub log_keys: Vec<LogKeyConfig>,
}

/// A log key in the config, in the shape of `rpl-ops genesis`'s parameters.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogKeyConfig {
    /// The `rpl-sig` algorithm code: `1` (ML-DSA-87 + SLH-DSA-SHA2-128s), the only code the
    /// Worker signs with.
    pub alg: u16,
    /// The composite public key, standard base64.
    pub public_key: String,
}

/// An external-genesis log, resolved against its leaf 0 ([`ExternalGenesis::resolve`]).
#[derive(Clone, Debug)]
pub struct ExternalLog {
    /// What every log signature is bound to.
    pub binding: rpl_tlog::LogBinding,
    /// The log keys, in the config's order.
    pub log_keys: Vec<rpl_tlog::rpl_sig::PublicKey>,
}

impl ExternalLog {
    /// The log's policy: its keys under its binding, Unattested (no witnesses, `k = 0`, no
    /// timestamp authorities). [`ExternalGenesis::resolve`] built it once already, so this
    /// doesn't fail for a resolved log.
    ///
    /// # Errors
    ///
    /// As `WitnessPolicy::from_parts`.
    pub fn policy(&self) -> Result<rpl_tlog::WitnessPolicy, String> {
        external_policy(&self.binding, &self.log_keys).map_err(|e| format!("external_genesis: {e}"))
    }
}

/// An external-genesis log's policy: `keys` under `binding`, Unattested (no witnesses, `k = 0`,
/// no timestamp authorities). The one place it is built.
///
/// # Errors
///
/// As `WitnessPolicy::from_parts`.
pub fn external_policy(
    binding: &rpl_tlog::LogBinding,
    keys: &[rpl_tlog::rpl_sig::PublicKey],
) -> Result<rpl_tlog::WitnessPolicy, rpl_tlog::WitnessError> {
    rpl_tlog::WitnessPolicy::from_parts(
        binding.clone(),
        keys,
        &[],
        0,
        &[],
        0,
        rpl_tlog::BootstrapPhase::Unattested,
    )
}

/// The signed-note key IDs of Azul's grease lines: `SHA-256("grease\n" ‖ b)[:4]`, big-endian,
/// for every byte `b` (`tlog_checkpoint::gen_grease_signatures`; `rpl-ops` refuses a genesis log
/// key whose ID is one of them, and so does [`ExternalGenesis::resolve`]).
fn is_grease_key_id(id: u32) -> bool {
    use sha2::{Digest as _, Sha256};
    (0..=u8::MAX).any(|b| {
        let h = Sha256::new()
            .chain_update(b"grease\n")
            .chain_update([b])
            .finalize();
        u32::from_be_bytes([h[0], h[1], h[2], h[3]]) == id
    })
}

/// A log origin as an RPL genesis allows it (`rpl_tlog::genesis`'s origin rule): 1 to
/// `MAX_ORIGIN_LEN` (128) bytes of printable ASCII other than `+`, not starting with `/`.
fn valid_origin(origin: &str) -> bool {
    (1..=rpl_tlog::genesis::MAX_ORIGIN_LEN).contains(&origin.len())
        && !origin.starts_with('/')
        && origin
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'+')
}

/// Whether `s` is non-empty printable ASCII (no space or control character).
fn printable_ascii(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// `s` as 32 bytes from 64 lowercase hex digits.
fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64
        || !b
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(2 * bytes.len()), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

impl ExternalGenesis {
    /// Checks the block against the log's `origin` and its embedded `leaf0`, and builds the
    /// log's binding and keys. `build.rs` runs it on the files it embeds, and every component
    /// runs it again at startup.
    ///
    /// # Errors
    ///
    /// A message naming the first check that fails: leaf 0 empty or longer than
    /// [`MAX_ENTRY_LEN`]; `pin` not 64 lowercase hex digits, or not leaf 0's leaf hash; `origin`
    /// not a valid log origin; `context_prefix` not printable ASCII ending with `/`, or in a
    /// prefix relation with RPL's; `key_id_domain` not printable ASCII; the context string over
    /// 255 bytes; no key; a key not of code 1, not base64, or not a code-1 public key; a key
    /// whose signed-note key ID collides with a grease line's; two equal keys, or two keys
    /// sharing a signed-note key ID.
    pub fn resolve(&self, origin: &str, leaf0: &[u8]) -> Result<ExternalLog, String> {
        self.resolve_with(origin, leaf0, is_grease_key_id)
    }

    /// [`ExternalGenesis::resolve`] with the grease check `is_grease` (tests inject one, since
    /// a real collision needs about 2^24 keys).
    fn resolve_with(
        &self,
        origin: &str,
        leaf0: &[u8],
        is_grease: impl Fn(u32) -> bool,
    ) -> Result<ExternalLog, String> {
        use base64::{Engine as _, prelude::BASE64_STANDARD};
        use rpl_tlog::rpl_sig::{Algorithm, PublicKey};

        let len = u32::try_from(leaf0.len()).unwrap_or(u32::MAX);
        if len == 0 || len > MAX_ENTRY_LEN {
            return Err(format!(
                "external_genesis: leaf 0 must be 1 to {MAX_ENTRY_LEN} bytes, not {}",
                leaf0.len()
            ));
        }
        let pin = hex32(&self.pin)
            .ok_or("external_genesis.pin: 64 lowercase hex digits (leaf 0's leaf hash)")?;
        let computed = rpl_tlog::record_hash(leaf0);
        if computed.0 != pin {
            return Err(format!(
                "external_genesis.pin {} is not leaf 0's tlog-tiles leaf hash {}: the leaf 0 \
                 file isn't the one the configuration pins",
                self.pin,
                hex(&computed.0)
            ));
        }
        if !valid_origin(origin) {
            return Err(format!(
                "origin {origin:?}: 1 to {} bytes of printable ASCII other than '+', not \
                 starting with '/'",
                rpl_tlog::genesis::MAX_ORIGIN_LEN
            ));
        }
        let prefix = self.context_prefix.as_bytes();
        if !printable_ascii(&self.context_prefix)
            || !self.context_prefix.ends_with('/')
            || self.context_prefix.bytes().all(|b| b == b'/')
        {
            return Err(
                "external_genesis.context_prefix: printable ASCII (no spaces) ending with '/', \
                 with at least one byte other than '/'"
                    .into(),
            );
        }
        let rpl = rpl_tlog::composite::RPL_CONTEXT_PREFIX;
        if prefix.starts_with(rpl) || rpl.starts_with(prefix) {
            return Err(format!(
                "external_genesis.context_prefix {:?}: neither it nor RPL's prefix {:?} may be \
                 a prefix of the other (another tenant's signatures must never read as RPL's)",
                self.context_prefix,
                String::from_utf8_lossy(rpl)
            ));
        }
        if !printable_ascii(&self.key_id_domain) {
            return Err(
                "external_genesis.key_id_domain: non-empty printable ASCII (no spaces)".into(),
            );
        }
        if self.key_id_domain.as_bytes() == rpl_tlog::composite::RPL_KEY_ID_DOMAIN {
            return Err(format!(
                "external_genesis.key_id_domain {:?} is RPL's own: choose the tenant's (the \
                 domain separates tenants a second time, inside every signed message)",
                self.key_id_domain
            ));
        }
        let binding = rpl_tlog::LogBinding::new(
            prefix,
            self.key_id_domain.as_bytes(),
            origin,
            rpl_tlog::Hash(pin),
        )
        .map_err(|e| format!("external_genesis: {e}"))?;
        if self.log_keys.is_empty() {
            return Err("external_genesis.log_keys: at least one key".into());
        }
        let name = binding.key_name();
        let mut log_keys = Vec::with_capacity(self.log_keys.len());
        for (i, k) in self.log_keys.iter().enumerate() {
            let alg = Algorithm::MlDsa87SlhDsaSha2_128s;
            if k.alg != alg.code() {
                return Err(format!(
                    "external_genesis.log_keys[{i}].alg is {}, but the Worker signs with code-1 \
                     keys only (ML-DSA-87 + SLH-DSA-SHA2-128s)",
                    k.alg
                ));
            }
            let bytes = BASE64_STANDARD
                .decode(&k.public_key)
                .map_err(|e| format!("external_genesis.log_keys[{i}].public_key: base64: {e}"))?;
            let key = PublicKey::from_bytes(alg, &bytes)
                .map_err(|e| format!("external_genesis.log_keys[{i}].public_key: {e}"))?;
            if is_grease(rpl_tlog::composite::note_key_id(&name, &key)) {
                return Err(format!(
                    "external_genesis.log_keys[{i}]: its signed-note key ID under the origin \
                     collides with one of Azul's grease lines (some checkpoints wouldn't open); \
                     generate another key"
                ));
            }
            log_keys.push(key);
        }
        let log = ExternalLog { binding, log_keys };
        // The policy's own rules: no duplicate key, no two keys sharing a signed-note key ID.
        log.policy()?;
        Ok(log)
    }
}

impl Config {
    /// `build.rs`'s check of the mode against where the configuration came from
    /// (`from_external_dir`: [`EXTERNAL_DIR_VAR`]): a configuration from an external directory
    /// must be in external-genesis mode, and one of this crate's deployed environments
    /// (`deploy_env` other than `dev`) must be in RPL's own mode. `dev` builds either, for the
    /// local tests.
    ///
    /// # Errors
    ///
    /// A message if the mode doesn't fit.
    #[allow(dead_code, reason = "only build.rs and the tests call it")]
    pub fn check_mode(&self, deploy_env: &str, from_external_dir: bool) -> Result<(), String> {
        match (from_external_dir, self.external_genesis.is_some()) {
            (true, false) => Err(format!(
                "a configuration from {EXTERNAL_DIR_VAR} must be in external-genesis mode \
                 (an external_genesis block); RPL's own logs build from this crate's files"
            )),
            (false, true) if deploy_env != "dev" => Err(format!(
                "config.{deploy_env}.json is in external-genesis mode, but this crate's own \
                 environments are RPL's logs: build an external-genesis log from \
                 {EXTERNAL_DIR_VAR}"
            )),
            _ => Ok(()),
        }
    }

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

    /// Checks the fields' ranges, and the writers (see [`WriterConfig`]: none in
    /// external-genesis mode).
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
        if self.external_genesis.is_some() && self.test_only_hooks {
            return Err(
                "test_only_hooks: the TEST-ONLY hooks need a TEST-ONLY RPL genesis, and an \
                 external-genesis log has none"
                    .into(),
            );
        }
        validate_writers(&self.writers, self.external_genesis.is_some())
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

    /// Every committed configuration has exactly the platform's writer: its own secret (unset
    /// until the records deploy, so the route fails closed), the one kind, the pilot context.
    #[test]
    fn the_committed_configs_have_the_platform_writer() {
        for (env, text) in [
            ("dev", include_str!("../config.dev.json")),
            ("staging", include_str!("../config.staging.json")),
            ("production", include_str!("../config.production.json")),
        ] {
            let c: Config = serde_json::from_str(text).unwrap();
            assert_eq!(
                c.writers,
                [WriterConfig {
                    name: "platform".into(),
                    binding: "WRITER_TOKEN_PLATFORM".into(),
                    kinds: vec!["assessment-commitment/1".into()],
                    contexts: vec!["stationhouse/incident-assessments/pilot-1".into()],
                }],
                "{env}"
            );
        }
    }

    /// The writers' rules: each refusal on its own, from a valid list of two.
    #[test]
    fn writers_are_validated() {
        let base: Config = serde_json::from_str(include_str!("../config.dev.json")).unwrap();
        let w = |name: &str, secret: &str| WriterConfig {
            name: name.into(),
            binding: secret.into(),
            kinds: vec!["assessment-commitment/1".into()],
            contexts: vec!["stationhouse/incident-assessments/pilot-1".into()],
        };
        let two = vec![w("platform", "WRITER_TOKEN_PLATFORM"), w("b-2", "B_2")];
        let with = |writers: Vec<WriterConfig>| {
            let mut c = base.clone();
            c.writers = writers;
            c.validate()
        };
        with(two.clone()).unwrap();
        with(vec![]).unwrap();
        let refused = |change: &dyn Fn(&mut Vec<WriterConfig>), want: &str| {
            let mut ws = two.clone();
            change(&mut ws);
            let e = with(ws).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        };
        for bad in ["", "Platform", "1a", "-a", "a_b", &"a".repeat(33)] {
            refused(&|ws| ws[1].name = bad.into(), "writers[1].name");
        }
        for bad in ["", "writer", "1A", "_A", "A-B", "A B", "AÉ"] {
            refused(&|ws| ws[1].binding = bad.into(), "writers[1].secret");
        }
        for other in OTHER_SECRETS {
            refused(&|ws| ws[0].binding = other.into(), "for another purpose");
        }
        refused(&|ws| ws[1].kinds.clear(), "writers[1].kinds: at least one");
        refused(
            &|ws| ws[1].kinds.push("assessment-commitment/1".into()),
            "none twice",
        );
        for bad in [
            "assessment-commitment/2",
            "future/1",
            "",
            "Assessment-commitment/1",
        ] {
            refused(&|ws| ws[1].kinds = vec![bad.into()], "this build knows");
        }
        refused(
            &|ws| ws[1].contexts.clear(),
            "writers[1].contexts: at least one",
        );
        refused(
            &|ws| {
                ws[1]
                    .contexts
                    .push("stationhouse/incident-assessments/pilot-1".into());
            },
            "none twice",
        );
        for bad in ["", "a//b", "/a", "a/", "A", "a_b", &"a".repeat(129)] {
            refused(&|ws| ws[1].contexts = vec![bad.into()], "isn't a context");
        }
        refused(&|ws| ws[1].name = "platform".into(), "the same name");
        refused(
            &|ws| ws[1].binding = "WRITER_TOKEN_PLATFORM".into(),
            "the same secret",
        );
        // The JSON shape: unknown fields refused, `writers` optional (default none).
        let json = serde_json::json!({
            "name": "platform",
            "secret": "WRITER_TOKEN_PLATFORM",
            "kinds": ["assessment-commitment/1"],
            "contexts": ["stationhouse/incident-assessments/pilot-1"]
        });
        let _: WriterConfig = serde_json::from_value(json.clone()).unwrap();
        let mut extra = json;
        extra["token"] = serde_json::json!("inline");
        assert!(serde_json::from_value::<WriterConfig>(extra).is_err());
        let mut v: serde_json::Value =
            serde_json::from_str(include_str!("../config.dev.json")).unwrap();
        v.as_object_mut().unwrap().remove("writers");
        let c: Config = serde_json::from_value(v).unwrap();
        assert_eq!(c.writers, []);
    }

    /// The committed configurations (dev, staging, production) are all in RPL's own mode, which
    /// `check_mode` requires of staging and production.
    #[test]
    fn the_committed_configs_are_in_rpl_mode() {
        for (env, text) in [
            ("dev", include_str!("../config.dev.json")),
            ("staging", include_str!("../config.staging.json")),
            ("production", include_str!("../config.production.json")),
        ] {
            let c: Config = serde_json::from_str(text).unwrap();
            assert!(c.external_genesis.is_none(), "{env}");
            c.check_mode(env, false).unwrap();
            let e = c.check_mode(env, true).unwrap_err();
            assert!(e.contains("must be in external-genesis mode"), "{e}");
        }
    }

    mod external {
        use base64::{Engine as _, prelude::BASE64_STANDARD};
        use rpl_tlog::{
            LogBinding,
            rpl_sig::{Algorithm, SigningKey},
        };

        use super::*;

        const ORIGIN: &str = "log.example/external";
        const PREFIX: &str = "example/tenant-tlog/1/";
        const DOMAIN: &str = "example/key/1";
        const LEAF0: &[u8] = b"an opaque leaf 0\x00\xff, never parsed";

        /// A deterministic code-1 key.
        fn key(seed: u8) -> SigningKey {
            SigningKey::from_seeds(
                Algorithm::MlDsa87SlhDsaSha2_128s,
                &[seed; 32],
                &[seed ^ 1; 16],
                &[seed ^ 2; 16],
                &[seed ^ 3; 16],
            )
            .unwrap()
        }

        fn key_config(k: &SigningKey) -> LogKeyConfig {
            LogKeyConfig {
                alg: 1,
                public_key: BASE64_STANDARD.encode(k.public_key().as_bytes()),
            }
        }

        fn block(keys: &[&SigningKey]) -> ExternalGenesis {
            ExternalGenesis {
                pin: hex(&rpl_tlog::record_hash(LEAF0).0),
                context_prefix: PREFIX.into(),
                key_id_domain: DOMAIN.into(),
                log_keys: keys.iter().map(|k| key_config(k)).collect(),
            }
        }

        fn err(b: &ExternalGenesis, origin: &str, leaf0: &[u8]) -> String {
            b.resolve(origin, leaf0).unwrap_err()
        }

        /// A valid block resolves to the binding a reader builds independently, with the keys in
        /// order; the policy is Unattested with no witnesses or authorities.
        #[test]
        fn a_valid_block_resolves_to_the_readers_binding() {
            let (a, b) = (key(1), key(2));
            let log = block(&[&a, &b]).resolve(ORIGIN, LEAF0).unwrap();
            let pin = rpl_tlog::record_hash(LEAF0);
            assert_eq!(
                log.binding,
                LogBinding::new(PREFIX.as_bytes(), DOMAIN.as_bytes(), ORIGIN, pin).unwrap()
            );
            assert_eq!(
                log.log_keys,
                vec![a.public_key().clone(), b.public_key().clone()]
            );
            let policy = log.policy().unwrap();
            assert_eq!(policy.bootstrap(), rpl_tlog::BootstrapPhase::Unattested);
            assert_eq!(policy.timestamp_authorities(), []);
            assert_eq!(policy.binding(), &log.binding);
            // The engine's prefix and domain (public in rpl_tlog::composite's docs) are valid.
            let mut engine = block(&[&a]);
            engine.context_prefix = "stationhouse/engine-tlog/1/".into();
            engine.key_id_domain = "stationhouse/key/1".into();
            engine.resolve(ORIGIN, LEAF0).unwrap();
        }

        /// The pin must be leaf 0's leaf hash, in 64 lowercase hex digits; leaf 0 must fit an
        /// entry bundle.
        #[test]
        fn a_bad_pin_or_leaf_0_is_refused() {
            let a = key(1);
            let b = block(&[&a]);
            let e = err(&b, ORIGIN, b"another leaf 0");
            assert!(e.contains("is not leaf 0's tlog-tiles leaf hash"), "{e}");
            for bad in [
                b.pin.to_uppercase(),
                b.pin[..62].to_owned(),
                format!("{}00", b.pin),
                format!("{}g", &b.pin[..63]),
                String::new(),
            ] {
                let mut c = b.clone();
                c.pin = bad;
                let e = err(&c, ORIGIN, LEAF0);
                assert!(e.contains("64 lowercase hex digits"), "{e}");
            }
            // The leaf hash, not the plain SHA-256 of leaf 0.
            let mut plain = b.clone();
            plain.pin = hex(&<sha2::Sha256 as sha2::Digest>::digest(LEAF0));
            assert!(err(&plain, ORIGIN, LEAF0).contains("is not leaf 0's"));
            let e = err(&b, ORIGIN, b"");
            assert!(e.contains("leaf 0 must be 1 to 65535 bytes"), "{e}");
            let big = vec![7u8; 65_536];
            let mut c = b.clone();
            c.pin = hex(&rpl_tlog::record_hash(&big).0);
            assert!(err(&c, ORIGIN, &big).contains("leaf 0 must be 1 to 65535 bytes"));
            let max = vec![7u8; 65_535];
            c.pin = hex(&rpl_tlog::record_hash(&max).0);
            c.resolve(ORIGIN, &max).unwrap();
        }

        /// The origin follows an RPL genesis's origin rule.
        #[test]
        fn a_bad_origin_is_refused() {
            let a = key(1);
            let b = block(&[&a]);
            let long = "o".repeat(129);
            for bad in [
                "",
                "/log.example",
                "log example",
                "log+example",
                "log.example\t",
                "lög.example",
                long.as_str(),
            ] {
                let e = err(&b, bad, LEAF0);
                assert!(e.starts_with(&format!("origin {bad:?}")), "{bad:?}: {e}");
            }
            b.resolve(&"o".repeat(128), LEAF0).unwrap();
        }

        /// The prefix: printable ASCII ending with '/', in no prefix relation with RPL's; the
        /// domain: non-empty printable ASCII; the context string at most 255 bytes.
        #[test]
        fn a_bad_prefix_or_domain_is_refused() {
            let a = key(1);
            let with = |prefix: &str, domain: &str| {
                let mut b = block(&[&a]);
                b.context_prefix = prefix.into();
                b.key_id_domain = domain.into();
                b.resolve(ORIGIN, LEAF0)
            };
            for bad in ["", "/", "//", "no-slash", "with space/", "tab\t/", "é/"] {
                let e = with(bad, DOMAIN).unwrap_err();
                assert!(e.contains("context_prefix"), "{bad:?}: {e}");
            }
            with("t/", DOMAIN).unwrap();
            for overlap in [
                "stationhouse/rpl/1/",
                "stationhouse/rpl/",
                "stationhouse/",
                "stationhouse/rpl/1/tenant/",
            ] {
                let e = with(overlap, DOMAIN).unwrap_err();
                assert!(e.contains("may be a prefix of the other"), "{overlap}: {e}");
            }
            // A sibling of RPL's prefix is no prefix of it; RPL's own key-ID domain is refused
            // (the second separation), a sibling of it isn't.
            with("stationhouse/rpl-other/", DOMAIN).unwrap();
            let e = with(PREFIX, "stationhouse/rpl-key/1").unwrap_err();
            assert!(e.contains("is RPL's own"), "{e}");
            with(PREFIX, "stationhouse/rpl-key/2").unwrap();
            for bad in ["", "two words", "nul\u{0}", "tab\t"] {
                let e = with(PREFIX, bad).unwrap_err();
                assert!(e.contains("key_id_domain"), "{bad:?}: {e}");
            }
            // ctx = prefix ‖ origin ‖ pin ≤ 255 bytes: here 20 + 32 = 52 leaves 203 for the
            // prefix.
            let fits = format!("{}/", "p".repeat(202));
            let over = format!("{}/", "p".repeat(203));
            assert_eq!(ORIGIN.len(), 20);
            with(&fits, DOMAIN).unwrap();
            let e = with(&over, DOMAIN).unwrap_err();
            assert!(e.contains("255 bytes"), "{e}");
        }

        /// Keys: at least one, code 1, base64 of a code-1 public key, no duplicates.
        #[test]
        fn bad_keys_are_refused() {
            let (a, b) = (key(1), key(2));
            let e = err(&block(&[]), ORIGIN, LEAF0);
            assert!(e.contains("at least one key"), "{e}");
            let mut c = block(&[&a]);
            c.log_keys[0].alg = 2;
            let e = err(&c, ORIGIN, LEAF0);
            assert!(e.contains("log_keys[0].alg is 2"), "{e}");
            let mut c = block(&[&a, &b]);
            c.log_keys[1].public_key = "not base64!".into();
            let e = err(&c, ORIGIN, LEAF0);
            assert!(e.contains("log_keys[1].public_key: base64"), "{e}");
            let mut c = block(&[&a]);
            c.log_keys[0].public_key = BASE64_STANDARD.encode([1u8; 32]);
            let e = err(&c, ORIGIN, LEAF0);
            assert!(e.contains("log_keys[0].public_key"), "{e}");
            let e = err(&block(&[&a, &b, &a]), ORIGIN, LEAF0);
            assert!(e.contains("external_genesis:"), "{e}");
        }

        /// The grease check matches Azul's 256 grease key IDs.
        #[test]
        fn grease_key_ids_are_recognised() {
            use sha2::Digest as _;
            // All 256 of Azul's grease key IDs, SHA-256("grease\n" ‖ b)[:4].
            let ids: Vec<u32> = (0..=u8::MAX)
                .map(|b| {
                    let h = sha2::Sha256::new()
                        .chain_update(b"grease\n")
                        .chain_update([b])
                        .finalize();
                    u32::from_be_bytes([h[0], h[1], h[2], h[3]])
                })
                .collect();
            assert!(ids.iter().all(|&id| is_grease_key_id(id)));
            assert!(!is_grease_key_id(ids[0] ^ 1));
            let (a, b) = (key(1), key(2));
            let name = rpl_tlog::KeyName::new(ORIGIN.into()).unwrap();
            let id_b = rpl_tlog::composite::note_key_id(&name, b.public_key());
            assert!(!is_grease_key_id(rpl_tlog::composite::note_key_id(
                &name,
                a.public_key()
            )));
            // resolve's branch: a key whose ID is (here, is declared) a grease ID is refused,
            // naming its position.
            let e = block(&[&a, &b])
                .resolve_with(ORIGIN, LEAF0, |id| id == id_b)
                .unwrap_err();
            assert!(e.contains("log_keys[1]") && e.contains("grease"), "{e}");
        }

        /// External mode never runs the TEST-ONLY hooks; the mode must fit where the config
        /// came from.
        #[test]
        fn mode_and_hooks_checks() {
            let mut c: Config = serde_json::from_str(include_str!("../config.dev.json")).unwrap();
            c.external_genesis = Some(block(&[&key(1)]));
            // Records are RPL's: no writers in external-genesis mode (D72).
            assert!(!c.writers.is_empty(), "config.dev.json has a writer");
            let e = c.validate().unwrap_err();
            assert!(e.contains("no writers in external-genesis mode"), "{e}");
            c.writers.clear();
            c.validate().unwrap();
            c.check_mode("dev", false).unwrap();
            c.check_mode("tenant-production", true).unwrap();
            let e = c.check_mode("production", false).unwrap_err();
            assert!(
                e.contains("build an external-genesis log from RPL_EXTERNAL_DIR"),
                "{e}"
            );
            c.test_only_hooks = true;
            let e = c.validate().unwrap_err();
            assert!(e.contains("external-genesis log has none"), "{e}");
            // The block parses from JSON in the documented shape, unknown fields refused.
            let json = serde_json::json!({
                "pin": "00".repeat(32),
                "context_prefix": PREFIX,
                "key_id_domain": DOMAIN,
                "log_keys": [{"alg": 1, "public_key": "AAAA"}]
            });
            let _: ExternalGenesis = serde_json::from_value(json.clone()).unwrap();
            let mut extra = json;
            extra["witnesses"] = serde_json::json!([]);
            assert!(serde_json::from_value::<ExternalGenesis>(extra).is_err());
        }

        /// `RPL_EXTERNAL_DIR` is refused for dev and for this crate's own environments.
        #[test]
        fn the_external_dir_is_only_for_other_environments() {
            for (env, own) in [("dev", true), ("staging", true), ("production", true)] {
                check_external_dir(env, false, own).unwrap();
                let e = check_external_dir(env, true, own).unwrap_err();
                assert!(e.starts_with("RPL_EXTERNAL_DIR"), "{e}");
            }
            check_external_dir("tenant-production", true, false).unwrap();
            check_external_dir("tenant-production", false, false).unwrap();
        }
    }
}
