//! Selects, validates and embeds the deployment's config and genesis, by `DEPLOY_ENV` (as Azul's
//! workers select their per-environment config).
//!
//! - The config is `RPL_CONFIG_FILE` if set (`dev` only; a path relative to this crate, or
//!   absolute), else `config.<DEPLOY_ENV>.json` (`DEPLOY_ENV` defaults to `dev`).
//!   `scripts/e2e.sh` sets it to a copy of `config.dev.json` that asks for the TEST-ONLY hooks.
//! - A config asking for the **TEST-ONLY** hooks (`test_only_hooks`) is refused unless the
//!   build has the `test-only-hooks` feature, which only the `dev` wrangler environment's build
//!   enables: a release build can't be configured into a hook it doesn't contain, and can't
//!   silently ignore a config that expects one. The feature itself is refused for any
//!   `DEPLOY_ENV` other than `dev`, so it can't be copied into a production build by mistake.
//! - The genesis is `RPL_GENESIS_FILE` if set (`dev` only; a path relative to this crate, or
//!   absolute), else `genesis.<DEPLOY_ENV>.bin`. It must decode as an `rpl_tlog::Genesis` whose
//!   origin is the config's origin, and whose log keys are all code 1 (the only code the Worker
//!   signs with; `rpl-ops genesis` refuses the others too). The committed `genesis.dev.bin` is a
//!   **build-only** genesis: nobody holds its log key, so a Worker built with it refuses to
//!   sign. For local development, `rpl-ops dev-setup` writes `.dev/genesis.bin` with a fresh
//!   key; build with `RPL_GENESIS_FILE=.dev/genesis.bin`.
//! - **The overrides are for local development only.** Outside `DEPLOY_ENV=dev`, the build
//!   refuses, before it reads anything, if `RPL_CONFIG_FILE` or `RPL_GENESIS_FILE` is set to a
//!   non-empty value (`config::check_overrides`): a deployed environment embeds exactly its
//!   committed `config.<DEPLOY_ENV>.json` and `genesis.<DEPLOY_ENV>.bin`, so an override left in
//!   the operator's shell can't ship another environment's config or genesis.
//! - Outside `DEPLOY_ENV=dev`, the build refuses while `wrangler.jsonc` still holds a
//!   placeholder for that environment: any `REPLACE_WITH_<ENV>_` (`<ENV>` the upper-cased
//!   `DEPLOY_ENV`, `-` as `_`), the convention for resource IDs known only once the operator has
//!   created them (docs/DEPLOY.md). `wrangler deploy -e <env>` runs this build first, so a
//!   placeholder can't reach Cloudflare.
//! - **External-genesis mode** (a config with an `external_genesis` block, see
//!   `src/config.rs`): another tenant's log, built from its own files. With `RPL_EXTERNAL_DIR`
//!   set (a directory, absolute or relative to this crate), the config is
//!   `$RPL_EXTERNAL_DIR/config.<DEPLOY_ENV>.json`, leaf 0 is
//!   `$RPL_EXTERNAL_DIR/genesis.<DEPLOY_ENV>.bin` (opaque bytes, never parsed: its leaf hash
//!   must be the config's `external_genesis.pin`), and the placeholder check reads
//!   `$RPL_EXTERNAL_DIR/wrangler.jsonc`. The config there must be in external-genesis mode;
//!   `RPL_EXTERNAL_DIR` is refused with `DEPLOY_ENV=dev` and for any environment this crate has
//!   a `config.<DEPLOY_ENV>.json` for (`config::check_external_dir`), and this crate's own
//!   deployed environments must be in RPL's mode (`Config::check_mode`). `dev` builds either
//!   mode through the overrides, for the local tests.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

#[path = "src/config.rs"]
#[allow(dead_code)]
mod config;

fn main() {
    let deploy_env = env::var("DEPLOY_ENV").unwrap_or_else(|_| "dev".to_owned());
    assert!(
        !deploy_env.is_empty()
            && deploy_env
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "DEPLOY_ENV must be ASCII letters, digits and '-'"
    );
    // First, before reading anything: outside dev, no override of the committed config or
    // genesis (a value that isn't UTF-8 counts as set).
    config::check_overrides(&deploy_env, |name| {
        env::var_os(name).is_some_and(|v| !v.is_empty())
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    // An external-genesis deployment's directory: never for dev, never for this crate's own
    // environments.
    let external_dir = env::var_os(config::EXTERNAL_DIR_VAR)
        .filter(|v| !v.is_empty())
        .map(|v| dir.join(v));
    config::check_external_dir(
        &deploy_env,
        external_dir.is_some(),
        dir.join(format!("config.{deploy_env}.json")).exists(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let files_dir = external_dir.as_deref().unwrap_or(&dir);
    check_placeholders(files_dir, &deploy_env);

    let config_path = match env::var("RPL_CONFIG_FILE") {
        Ok(p) if !p.is_empty() => dir.join(p),
        _ => files_dir.join(format!("config.{deploy_env}.json")),
    };
    let config_text = fs::read_to_string(&config_path)
        .unwrap_or_else(|e| panic!("reading {}: {e}", config_path.display()));
    let config: config::Config = serde_json::from_str(&config_text)
        .unwrap_or_else(|e| panic!("parsing {}: {e}", config_path.display()));
    config
        .validate()
        .unwrap_or_else(|e| panic!("{}: {e}", config_path.display()));
    let hooks_feature = env::var_os("CARGO_FEATURE_TEST_ONLY_HOOKS").is_some();
    assert!(
        !hooks_feature || deploy_env == "dev",
        "the TEST-ONLY `test-only-hooks` feature is allowed only with DEPLOY_ENV=dev, not {deploy_env}"
    );
    config
        .check_hooks(hooks_feature)
        .unwrap_or_else(|e| panic!("{}: {e}", config_path.display()));
    config
        .check_mode(&deploy_env, external_dir.is_some())
        .unwrap_or_else(|e| panic!("{}: {e}", config_path.display()));

    let genesis_path = match env::var("RPL_GENESIS_FILE") {
        Ok(p) if !p.is_empty() => dir.join(p),
        _ => files_dir.join(format!("genesis.{deploy_env}.bin")),
    };
    let genesis_bytes = fs::read(&genesis_path)
        .unwrap_or_else(|e| panic!("reading the genesis {}: {e}", genesis_path.display()));
    if let Some(ext) = &config.external_genesis {
        // External-genesis mode: leaf 0 is opaque; only its pin, the origin, the binding and
        // the keys are checked.
        ext.resolve(&config.origin, &genesis_bytes)
            .unwrap_or_else(|e| panic!("{}: {e}", config_path.display()));
    } else {
        check_rpl_genesis(&genesis_bytes, &genesis_path, &config, &config_path);
    }

    fs::write(out.join("config.json"), &config_text).expect("writing config.json");
    fs::write(out.join("genesis.bin"), &genesis_bytes).expect("writing genesis.bin");

    println!("cargo::rustc-env=DEPLOY_ENV={deploy_env}");
    println!("cargo::rerun-if-env-changed=DEPLOY_ENV");
    println!("cargo::rerun-if-env-changed=RPL_GENESIS_FILE");
    println!("cargo::rerun-if-env-changed=RPL_CONFIG_FILE");
    println!("cargo::rerun-if-env-changed={}", config::EXTERNAL_DIR_VAR);
    println!("cargo::rerun-if-changed={}", config_path.display());
    println!("cargo::rerun-if-changed={}", genesis_path.display());
    println!("cargo::rerun-if-changed=src/config.rs");
    println!("cargo::rerun-if-changed=wrangler.jsonc");
    if let Some(ext) = &external_dir {
        println!(
            "cargo::rerun-if-changed={}",
            ext.join("wrangler.jsonc").display()
        );
    }
}

/// RPL's own mode: the genesis must decode, be for the config's origin, and have code-1 log
/// keys only.
fn check_rpl_genesis(
    genesis_bytes: &[u8],
    genesis_path: &Path,
    config: &config::Config,
    config_path: &Path,
) {
    let genesis = rpl_tlog::Genesis::from_bytes(genesis_bytes)
        .unwrap_or_else(|e| panic!("{}: not a valid genesis: {e}", genesis_path.display()));
    assert_eq!(
        genesis.origin(),
        config.origin,
        "the genesis {} is for another origin than {}",
        genesis_path.display(),
        config_path.display()
    );
    // The Worker decodes `LOG_SIGNING_KEY` as a code-1 key only (`signer::LOG_KEY_ALG`), so a
    // genesis log key of another code could never sign: a standby key of code 2 or 3 would fail
    // at failover. `rpl-ops genesis` refuses such a genesis too.
    for (i, key) in genesis.log_keys().iter().enumerate() {
        assert!(
            key.algorithm() == rpl_tlog::rpl_sig::Algorithm::MlDsa87SlhDsaSha2_128s,
            "{}: log_keys[{i}] has algorithm code {}, but the Worker signs with code-1 keys only \
             (ML-DSA-87 + SLH-DSA-SHA2-128s)",
            genesis_path.display(),
            key.algorithm().code()
        );
    }
}

/// Refuses a build for a deployed environment (any `DEPLOY_ENV` but `dev`) while `wrangler.jsonc`
/// still holds one of its placeholders, `REPLACE_WITH_<ENV>_...`: a resource ID (a KV namespace,
/// say) that exists only once the operator has created it and committed it in place of the
/// placeholder (docs/DEPLOY.md). Only that environment's placeholders count, so staging can be
/// built and deployed before production's resources exist.
fn check_placeholders(dir: &Path, deploy_env: &str) {
    if deploy_env == "dev" {
        return;
    }
    let path = dir.join("wrangler.jsonc");
    let text =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let marker = format!(
        "REPLACE_WITH_{}_",
        deploy_env.to_ascii_uppercase().replace('-', "_")
    );
    assert!(
        !text.contains(&marker),
        "{} still holds a placeholder {marker}...: create the resource and put its ID in its \
         place (docs/DEPLOY.md) before building for DEPLOY_ENV={deploy_env}",
        path.display()
    );
}
