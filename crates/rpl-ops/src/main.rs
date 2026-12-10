//! `rpl-ops`: operator tools for the Research Provenance Ledger's log.
//!
//! ```text
//! rpl-ops keygen --origin <origin> --out <file>
//! rpl-ops genesis --params <file.json> --out <genesis.bin> [--force]
//! rpl-ops dev-setup [--dir <worker dir>] [--origin <origin>] [--test-only-tsa-dir <dir>]
//!                   [--test-only-standby-key] [--force]
//! rpl-ops resign-checkpoint --genesis <genesis.bin> --checkpoint <note file> --key <key file>
//!                           --out <file> [--force]
//! ```
//!
//! - `keygen` generates a code-1 composite key (ML-DSA-87 + SLH-DSA-SHA2-128s) for the log
//!   `origin` and writes the hex of its secret-key bytes (`rpl_sig::SigningKey::to_bytes`) to a
//!   new file with mode 0600, refusing to overwrite one. It prints the public key (base64) and
//!   its RPL key ID.
//! - `genesis` builds a genesis from a JSON description ([`params`] documents the schema),
//!   writes its canonical encoding (the log's entry 0) and prints its pin. It refuses a log key
//!   of any algorithm but code 1: the sequencer Worker signs with code-1 keys only, so a key of
//!   another code (a standby key, say) could never sign for the log.
//! - `dev-setup` generates, for the sequencer Worker's local development only, a dev key, a dev
//!   genesis (the timestamp-authority phase with three placeholder authorities) and the Worker's
//!   `.dev.vars` (`LOG_SIGNING_KEY`, and random `SUBMIT_TOKEN` and `SEAL_TOKEN`), in
//!   `<dir>/.dev/` and `<dir>/.dev.vars`. None of these files may be committed. **TEST-ONLY:**
//!   with `--test-only-tsa-dir <dir>`, the dev genesis instead pins the issuing CAs
//!   `<dir>/ca/*.cer` of the TEST-ONLY fixture authorities in
//!   `crates/rpl-tlog/tests/fixtures/tsa`, so a local Worker accepts seal records with tokens
//!   signed by their committed keys; see `test_only_tsas`. Nothing else in this tool reads test material. **TEST-ONLY:** with
//!   `--test-only-standby-key`, the dev genesis pins a second, standby log key after the active
//!   one (as D61's genesis does), and `<dir>/.dev/test-only-standby.vars` (mode 0600) is a
//!   complete `.dev.vars` with the standby key as `LOG_SIGNING_KEY` and the same tokens, so the
//!   end-to-end test can restart the Worker under the standby key (a failover).
//! - `resign-checkpoint` re-signs a checkpoint the log has already published with another
//!   genesis log key, for the sequencer's failover runbook (`crates/rpl-log-worker/README.md`):
//!   it opens the note (the bucket's current `checkpoint`) under the genesis policy, signs that
//!   exact checkpoint text with the code-1 genesis log key in `--key` (a file as `keygen`
//!   writes), and writes a note carrying only the new key's signature line to `--out` (mode
//!   0644, refusing to overwrite unless `--force`). It refuses anything else. Re-signing a tree
//!   head that is already published adds no tree state, so it can't equivocate; see
//!   [`resign`]. It reads and writes local files only: uploading the result is the operator's
//!   step.
//!
//! **Grease collisions.** Azul's checkpoint signing adds a grease signature line under the log's
//! origin whose signed-note key ID is one of 256 fixed values (`SHA-256("grease\n" ‖ b)[:4]`).
//! A log key whose note key ID (which depends on the origin) is one of them would collide with
//! that line and make some checkpoints fail to open, so `keygen` and `dev-setup` generate again
//! (a 2^-24 chance per key), and `genesis` rejects such a key.

mod params;
mod resign;

use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

use base64::{Engine, prelude::BASE64_STANDARD};
use getrandom::{SysRng, rand_core::UnwrapErr};
use rpl_tlog::{
    Genesis, KeyName,
    composite::{note_key_id, rpl_key_id},
    rpl_sig::{Algorithm, PublicKey, SigningKey},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use params::{GenesisJson, dev_genesis_json, dev_genesis_json_with_keys, encode_hex};

/// The log's key algorithm: code 1, ML-DSA-87 + SLH-DSA-SHA2-128s.
const LOG_KEY_ALG: Algorithm = Algorithm::MlDsa87SlhDsaSha2_128s;

/// The first line of `.dev.vars`.
const DEV_VARS_HEADER: &str =
    "# Local development only (rpl-ops dev-setup). Never commit this file.\n";

const USAGE: &str = "usage:
  rpl-ops keygen --origin <origin> --out <file>
  rpl-ops genesis --params <file.json> --out <genesis.bin> [--force]
  rpl-ops dev-setup [--dir <worker dir>] [--origin <origin>] [--test-only-tsa-dir <dir>]
                    [--test-only-standby-key] [--force]
  rpl-ops resign-checkpoint --genesis <genesis.bin> --checkpoint <note file> --key <key file>
                            --out <file> [--force]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rpl-ops: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Parsed `--name value` options and `--flag` switches.
struct Opts {
    values: Vec<(String, String)>,
    flags: Vec<String>,
}

impl Opts {
    fn parse(args: &[String], with_value: &[&str], switches: &[&str]) -> Result<Self, String> {
        let mut values: Vec<(String, String)> = Vec::new();
        let mut flags = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if with_value.contains(&a.as_str()) {
                if values.iter().any(|(k, _)| k == a) {
                    return Err(format!("{a} given twice"));
                }
                let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
                values.push((a.clone(), v.clone()));
            } else if switches.contains(&a.as_str()) {
                flags.push(a.clone());
            } else {
                return Err(format!("unexpected argument {a:?}\n{USAGE}"));
            }
        }
        Ok(Self { values, flags })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn require(&self, name: &str) -> Result<&str, String> {
        self.get(name)
            .ok_or_else(|| format!("{name} is required\n{USAGE}"))
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let (cmd, rest) = args.split_first().ok_or(USAGE)?;
    match cmd.as_str() {
        "keygen" => {
            let o = Opts::parse(rest, &["--origin", "--out"], &[])?;
            keygen(o.require("--origin")?, Path::new(o.require("--out")?))
        }
        "genesis" => {
            let o = Opts::parse(rest, &["--params", "--out"], &["--force"])?;
            genesis(
                Path::new(o.require("--params")?),
                Path::new(o.require("--out")?),
                o.flag("--force"),
            )
        }
        "dev-setup" => {
            let o = Opts::parse(
                rest,
                &["--dir", "--origin", "--test-only-tsa-dir"],
                &["--test-only-standby-key", "--force"],
            )?;
            dev_setup(
                Path::new(o.get("--dir").unwrap_or(".")),
                o.get("--origin"),
                o.get("--test-only-tsa-dir").map(Path::new),
                o.flag("--test-only-standby-key"),
                o.flag("--force"),
            )
        }
        "resign-checkpoint" => {
            let o = Opts::parse(
                rest,
                &["--genesis", "--checkpoint", "--key", "--out"],
                &["--force"],
            )?;
            resign_checkpoint(
                Path::new(o.require("--genesis")?),
                Path::new(o.require("--checkpoint")?),
                Path::new(o.require("--key")?),
                Path::new(o.require("--out")?),
                o.flag("--force"),
            )
        }
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(format!("unknown command {other:?}\n{USAGE}")),
    }
}

/// Creates `path` with mode 0600 (on Unix) and writes `contents`, refusing to overwrite an
/// existing file unless `force`, in which case the old file is removed first (so the new one
/// gets the restrictive mode).
fn write_new_file(path: &Path, contents: &[u8], force: bool, secret: bool) -> io::Result<()> {
    if force {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(if secret { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut f = opts.open(path)?;
    f.write_all(contents)?;
    f.sync_all()
}

fn io_err(path: &Path) -> impl Fn(io::Error) -> String + '_ {
    move |e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            format!("{} exists; refusing to overwrite it", path.display())
        } else {
            format!("{}: {e}", path.display())
        }
    }
}

/// The 256 signed-note key IDs of Azul's grease lines: `SHA-256("grease\n" ‖ b)[:4]`, read as
/// a big-endian `u32`, for every byte `b` (`tlog_checkpoint::gen_grease_signatures`).
fn grease_key_ids() -> BTreeSet<u32> {
    (0..=u8::MAX)
        .map(|b| {
            let h = Sha256::new()
                .chain_update(b"grease\n")
                .chain_update([b])
                .finalize();
            u32::from_be_bytes([h[0], h[1], h[2], h[3]])
        })
        .collect()
}

/// The origin as a signed-note key name (the log key's name in notes).
fn origin_name(origin: &str) -> Result<KeyName, String> {
    KeyName::new(origin.to_owned())
        .map_err(|_| format!("bad origin {origin:?}: not a signed-note key name"))
}

/// Whether `key`'s signed-note key ID as the log key named `name` collides with a grease
/// line's.
fn collides_with_grease(name: &KeyName, key: &PublicKey) -> bool {
    grease_key_ids().contains(&note_key_id(name, key))
}

/// A new code-1 log key for `origin` from `generate`, generating again while `bad` holds (at
/// most 16 tries; a grease collision has probability 2^-24 per key).
fn new_log_key_with(
    mut generate: impl FnMut() -> SigningKey,
    bad: impl Fn(&SigningKey) -> bool,
) -> Result<SigningKey, String> {
    for _ in 0..16 {
        let key = generate();
        if !bad(&key) {
            return Ok(key);
        }
    }
    Err("no usable key after 16 tries".into())
}

/// A new code-1 log key for `origin` from `generate`, whose note key ID doesn't collide with
/// Azul's grease lines. The origin is validated first, before any key is generated.
fn new_log_key_from(
    origin: &str,
    generate: impl FnMut() -> SigningKey,
) -> Result<SigningKey, String> {
    let name = origin_name(origin)?;
    new_log_key_with(generate, |k| collides_with_grease(&name, k.public_key()))
}

/// A new code-1 log key for `origin` from the OS's random source (see [`new_log_key_from`]).
fn new_log_key(origin: &str) -> Result<SigningKey, String> {
    new_log_key_from(origin, || {
        SigningKey::generate(LOG_KEY_ALG, &mut UnwrapErr(SysRng))
    })
}

/// Appends the lowercase hex of `bytes` to `out` without reallocating (the caller reserves the
/// capacity), so a secret never lands in an unzeroized buffer.
fn push_hex(out: &mut Zeroizing<String>, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    debug_assert!(out.capacity() - out.len() >= 2 * bytes.len());
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
}

fn keygen(origin: &str, out: &Path) -> Result<(), String> {
    let key = new_log_key(origin)?;
    let secret = key.to_bytes();
    let mut contents = Zeroizing::new(String::with_capacity(2 * secret.len() + 1));
    push_hex(&mut contents, &secret);
    contents.push('\n');
    write_new_file(out, contents.as_bytes(), false, true).map_err(io_err(out))?;
    let pk = key.public_key();
    println!("wrote the secret key to {} (mode 0600)", out.display());
    println!(
        "algorithm: {} (ML-DSA-87 + SLH-DSA-SHA2-128s)",
        pk.algorithm().code()
    );
    println!("key_id: {}", encode_hex(&rpl_key_id(pk)));
    println!("public_key: {}", BASE64_STANDARD.encode(pk.as_bytes()));
    Ok(())
}

fn read_genesis_json(path: &Path) -> Result<GenesisJson, String> {
    let text = fs::read_to_string(path).map_err(io_err(path))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn build_genesis(json: &GenesisJson) -> Result<Genesis, String> {
    let genesis = Genesis::new(json.to_params()?).map_err(|e| e.to_string())?;
    check_log_keys(&genesis, collides_with_grease)?;
    Ok(genesis)
}

/// Rejects a genesis with a log key the sequencer Worker can't sign with: a key of any
/// algorithm but code 1 ([`LOG_KEY_ALG`]; the Worker decodes `LOG_SIGNING_KEY` as code 1 only,
/// so a standby key of code 2 or 3 would fail at failover, and the genesis can't be changed),
/// or one for which `bad` holds (a grease collision).
fn check_log_keys(
    genesis: &Genesis,
    bad: impl Fn(&KeyName, &PublicKey) -> bool,
) -> Result<(), String> {
    let name = origin_name(genesis.origin())?;
    for (i, key) in genesis.log_keys().iter().enumerate() {
        if key.algorithm() != LOG_KEY_ALG {
            return Err(format!(
                "log_keys[{i}]: algorithm code {}, but the sequencer (rpl-log-worker) signs with \
                 code-{} keys only (ML-DSA-87 + SLH-DSA-SHA2-128s), so this key could never sign \
                 for the log; use a code-{} key (rpl-ops keygen)",
                key.algorithm().code(),
                LOG_KEY_ALG.code(),
                LOG_KEY_ALG.code()
            ));
        }
        if bad(&name, key) {
            return Err(format!(
                "log_keys[{i}]: its signed-note key ID collides with one of Azul's grease lines \
                 for this origin; generate another key"
            ));
        }
    }
    Ok(())
}

fn print_genesis(genesis: &Genesis, out: &Path) {
    println!(
        "wrote the genesis ({} bytes) to {}",
        genesis.as_bytes().len(),
        out.display()
    );
    println!("origin: {}", genesis.origin());
    println!(
        "format: {} (timestamp authorities pinned by issuing CA)",
        genesis.format()
    );
    println!("pin: {}", encode_hex(&genesis.pin().0));
    println!("pin_base64: {}", BASE64_STANDARD.encode(genesis.pin().0));
}

fn genesis(params: &Path, out: &Path, force: bool) -> Result<(), String> {
    let genesis = build_genesis(&read_genesis_json(params)?)?;
    write_new_file(out, genesis.as_bytes(), force, false).map_err(io_err(out))?;
    print_genesis(&genesis, out);
    Ok(())
}

/// `resign-checkpoint` (see [`resign`]): reads the genesis, the checkpoint note and the key,
/// re-signs, and writes the new note to `out` only if every check passes.
fn resign_checkpoint(
    genesis_path: &Path,
    checkpoint: &Path,
    key: &Path,
    out: &Path,
    force: bool,
) -> Result<(), String> {
    let genesis = Genesis::from_bytes(&fs::read(genesis_path).map_err(io_err(genesis_path))?)
        .map_err(|e| format!("{}: not a valid genesis: {e}", genesis_path.display()))?;
    let note = fs::read(checkpoint).map_err(io_err(checkpoint))?;
    let key = resign::read_key_file(key)?;
    let r = resign::resign(&genesis, &note, key)?;
    write_new_file(out, &r.note, force, false).map_err(io_err(out))?;
    println!(
        "wrote {}: the checkpoint of size {} (origin {}), its text unchanged, signed by genesis \
         log key {} alone (the input was signed by genesis log key(s) {:?})",
        out.display(),
        r.size,
        genesis.origin(),
        r.signer,
        r.input_signers
    );
    println!(
        "Upload it as the bucket's `checkpoint` only as the runbook in crates/rpl-log-worker's \
         README says (content type `text/plain; charset=utf-8`, cache control `no-store`)."
    );
    Ok(())
}

/// The origin in `<dir>/config.dev.json`.
fn dev_config_origin(dir: &Path) -> Result<String, String> {
    let path = dir.join("config.dev.json");
    let text = fs::read_to_string(&path).map_err(io_err(&path))?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    v.get("origin")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("{}: no \"origin\" string", path.display()))
}

/// **TEST-ONLY.** The authorities pinned by the issuing-CA certificates `<dir>/ca/*.cer`, for a
/// local dev genesis (format 3): one authority per file stem with its trailing digits removed
/// (so `ca/d.cer` and `ca/d2.cer` are one authority with two pins, as in the fixtures), named
/// `test-only-tsa-<stem>`, in name order, each pin the SHA-256 of the file's bytes.
///
/// # Errors
///
/// A message if `<dir>/ca` or one of its entries can't be read, a `*.cer` entry isn't a
/// regular file, or it holds no certificate.
fn test_only_tsas(dir: &Path) -> Result<Vec<params::TsaJson>, String> {
    let dir = &dir.join("ca");
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir).map_err(io_err(dir))? {
        let path = entry.map_err(io_err(dir))?.path();
        if path.extension().is_none_or(|x| x != "cer") {
            continue;
        }
        if !path.is_file() {
            return Err(format!("{}: not a regular file", path.display()));
        }
        files.push(path);
    }
    files.sort();
    let mut groups: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for f in &files {
        let stem = f
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("{}: not a UTF-8 file name", f.display()))?;
        let group = stem.trim_end_matches(|c: char| c.is_ascii_digit());
        let group = if group.is_empty() { stem } else { group };
        let bytes = fs::read(f).map_err(io_err(f))?;
        groups
            .entry(format!("test-only-tsa-{group}"))
            .or_default()
            .push(encode_hex(&Sha256::digest(&bytes)));
    }
    if groups.is_empty() {
        return Err(format!("{}: no *.cer certificates", dir.display()));
    }
    Ok(groups
        .into_iter()
        .map(|(name, ca_pins)| params::TsaJson { name, ca_pins })
        .collect())
}

/// The standby key's `.dev.vars` (TEST-ONLY), in `<dir>/.dev/`.
const STANDBY_VARS: &str = "test-only-standby.vars";

/// A `.dev.vars` with `key` as `LOG_SIGNING_KEY` and the two tokens, built in one zeroizing
/// buffer reserved up front, so no secret is ever copied into a reallocated or temporary string.
fn dev_vars(key: &SigningKey, token: &[u8; 32], seal_token: &[u8; 32]) -> Zeroizing<String> {
    let secret = key.to_bytes();
    let mut vars = Zeroizing::new(String::with_capacity(
        DEV_VARS_HEADER.len()
            + 16
            + 2 * secret.len()
            + 14
            + 2 * token.len()
            + 12
            + 2 * seal_token.len()
            + 2,
    ));
    vars.push_str(DEV_VARS_HEADER);
    vars.push_str("LOG_SIGNING_KEY=");
    push_hex(&mut vars, &secret);
    vars.push_str("\nSUBMIT_TOKEN=");
    push_hex(&mut vars, token);
    vars.push_str("\nSEAL_TOKEN=");
    push_hex(&mut vars, seal_token);
    vars.push('\n');
    vars
}

fn dev_setup(
    dir: &Path,
    origin: Option<&str>,
    test_only_tsa_dir: Option<&Path>,
    test_only_standby_key: bool,
    force: bool,
) -> Result<(), String> {
    let origin = match origin {
        Some(o) => o.to_owned(),
        None => dev_config_origin(dir)?,
    };
    // Read before writing anything, so a bad directory leaves no partial setup.
    let test_only = test_only_tsa_dir.map(test_only_tsas).transpose()?;
    let dev_dir: PathBuf = dir.join(".dev");
    fs::create_dir_all(&dev_dir).map_err(io_err(&dev_dir))?;

    let key = new_log_key(&origin)?;
    // Two fresh keys are distinct, with distinct note key IDs but with probability 2^-32;
    // `build_genesis` refuses a genesis where they aren't.
    let standby = test_only_standby_key
        .then(|| new_log_key(&origin))
        .transpose()?;
    let mut json = match &standby {
        Some(s) => dev_genesis_json_with_keys(&origin, &[key.public_key(), s.public_key()]),
        None => dev_genesis_json(&origin, key.public_key()),
    };
    if let Some(tsas) = test_only {
        json.timestamp_authorities = tsas;
    }
    let genesis = build_genesis(&json)?;

    let json_path = dev_dir.join("genesis.json");
    let mut json_text = serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?;
    json_text.push('\n');
    write_new_file(&json_path, json_text.as_bytes(), force, false).map_err(io_err(&json_path))?;
    let bin_path = dev_dir.join("genesis.bin");
    write_new_file(&bin_path, genesis.as_bytes(), force, false).map_err(io_err(&bin_path))?;

    let mut token = Zeroizing::new([0u8; 32]);
    getrandom::fill(token.as_mut()).map_err(|e| format!("random source: {e}"))?;
    let mut seal_token = Zeroizing::new([0u8; 32]);
    getrandom::fill(seal_token.as_mut()).map_err(|e| format!("random source: {e}"))?;
    let standby_path = dev_dir.join(STANDBY_VARS);
    if let Some(standby) = &standby {
        let vars = dev_vars(standby, &token, &seal_token);
        write_new_file(&standby_path, vars.as_bytes(), force, true)
            .map_err(io_err(&standby_path))?;
    } else if force {
        // A standby file from an earlier setup names a key this genesis doesn't pin.
        match fs::remove_file(&standby_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&standby_path)(e)),
        }
    }
    let vars = dev_vars(&key, &token, &seal_token);
    let vars_path = dir.join(".dev.vars");
    write_new_file(&vars_path, vars.as_bytes(), force, true).map_err(io_err(&vars_path))?;

    println!("dev setup for the origin {origin}:");
    println!(
        "  {} (mode 0600): LOG_SIGNING_KEY, SUBMIT_TOKEN, SEAL_TOKEN",
        vars_path.display()
    );
    println!("  {}", json_path.display());
    print_genesis(&genesis, &bin_path);
    println!("key_id: {}", encode_hex(&rpl_key_id(key.public_key())));
    if let Some(standby) = &standby {
        println!(
            "TEST-ONLY: standby log key_id {}; {} (mode 0600) is a .dev.vars with it as \
             LOG_SIGNING_KEY, for a failover test",
            encode_hex(&rpl_key_id(standby.public_key())),
            standby_path.display()
        );
    }
    if test_only_tsa_dir.is_some() {
        println!(
            "TEST-ONLY: the dev genesis pins the TEST-ONLY authorities {:?} by their issuing CAs; \
             never use it for a real log",
            genesis
                .timestamp_authorities()
                .iter()
                .map(|t| t.name.as_str())
                .collect::<Vec<_>>()
        );
    }
    println!(
        "Build the Worker against this genesis with RPL_GENESIS_FILE=.dev/genesis.bin \
         (relative to the Worker crate); see the Worker's README."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rpl-ops-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn grease_key_ids_match_azul() {
        let ids = grease_key_ids();
        assert_eq!(ids.len(), 256);
        // SHA-256("grease\n" ‖ 0x00)[:4].
        let h = Sha256::digest(b"grease\n\x00");
        assert!(ids.contains(&u32::from_be_bytes([h[0], h[1], h[2], h[3]])));
    }

    #[test]
    fn colliding_keys_are_regenerated_or_rejected() {
        let keys: Vec<SigningKey> = (1..=3u8)
            .map(|i| {
                SigningKey::from_seeds(LOG_KEY_ALG, &[i; 32], &[i; 16], &[i; 16], &[i; 16]).unwrap()
            })
            .collect();
        let bad_ones = [keys[0].public_key().clone(), keys[1].public_key().clone()];
        let mut next = 0;
        let key = new_log_key_with(
            || {
                let k = &keys[next];
                next += 1;
                SigningKey::from_bytes(LOG_KEY_ALG, &k.to_bytes()).unwrap()
            },
            |k| bad_ones.contains(k.public_key()),
        )
        .unwrap();
        assert_eq!(
            key.public_key(),
            keys[2].public_key(),
            "generated again twice"
        );
        assert!(
            new_log_key_with(
                || SigningKey::from_bytes(LOG_KEY_ALG, &keys[0].to_bytes()).unwrap(),
                |_| true
            )
            .is_err()
        );
        // A genesis with a colliding key is rejected.
        let json = dev_genesis_json("x.example/log", keys[0].public_key());
        let genesis = Genesis::new(json.to_params().unwrap()).unwrap();
        assert!(check_log_keys(&genesis, |_, _| false).is_ok());
        let err = check_log_keys(&genesis, |_, k| k == keys[0].public_key()).unwrap_err();
        assert!(err.contains("grease"), "{err}");
        // The real predicate on real keys (a collision has probability 2^-24).
        let name = origin_name("x.example/log").unwrap();
        assert!(!collides_with_grease(&name, keys[2].public_key()));
    }

    /// A log key of code 2 or 3 is refused (the sequencer signs with code 1 only), alone or as
    /// a standby key beside a code-1 key, by `build_genesis` and by the `genesis` command, which
    /// then writes nothing.
    #[test]
    fn a_genesis_with_a_log_key_not_of_code_1_is_refused() {
        let key = |alg: Algorithm, seed: u8| {
            let n = alg.slh_dsa_n();
            SigningKey::from_seeds(
                alg,
                &[seed; 32],
                &vec![seed; n],
                &vec![seed; n],
                &vec![seed; n],
            )
            .unwrap()
        };
        let active = key(LOG_KEY_ALG, 1);
        let dir = tmp_dir("genesis-codes");
        for (code, alg) in [
            (2, Algorithm::MlDsa87SlhDsaSha2_192s),
            (3, Algorithm::MlDsa87SlhDsaSha2_128f),
        ] {
            let other = key(alg, 2);
            for (keys, i) in [
                (vec![other.public_key()], 0),
                (vec![active.public_key(), other.public_key()], 1),
            ] {
                let json = dev_genesis_json_with_keys("x.example/log", &keys);
                // rpl-tlog's format allows it.
                assert!(Genesis::new(json.to_params().unwrap()).is_ok());
                let err = build_genesis(&json).unwrap_err();
                assert!(
                    err.contains(&format!("log_keys[{i}]: algorithm code {code}"))
                        && err.contains("code-1 keys only"),
                    "{err}"
                );
                let params = dir.join("g.json");
                fs::write(&params, serde_json::to_string(&json).unwrap()).unwrap();
                let out = dir.join("g.bin");
                assert!(genesis(&params, &out, false).is_err());
                assert!(!out.exists());
            }
        }
        // Code 1 alone, and two code-1 keys, pass.
        let standby = key(LOG_KEY_ALG, 3);
        build_genesis(&dev_genesis_json("x.example/log", active.public_key())).unwrap();
        build_genesis(&dev_genesis_json_with_keys(
            "x.example/log",
            &[active.public_key(), standby.public_key()],
        ))
        .unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_invalid_origin_is_rejected_before_any_key_is_generated() {
        for bad in ["", "has space", "a+b", "line\nbreak"] {
            let mut generated = 0;
            let err = new_log_key_from(bad, || {
                generated += 1;
                SigningKey::from_seeds(LOG_KEY_ALG, &[1; 32], &[1; 16], &[1; 16], &[1; 16]).unwrap()
            })
            .unwrap_err();
            assert!(err.contains("bad origin"), "{err}");
            assert_eq!(generated, 0, "{bad:?}: no key generated");
        }
        // keygen refuses too, and writes nothing.
        let dir = tmp_dir("keygen-bad-origin");
        let out = dir.join("key.hex");
        assert!(
            keygen("has space", &out)
                .unwrap_err()
                .contains("bad origin")
        );
        assert!(!out.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hex_into_zeroizing_buffers_without_reallocating() {
        let mut out = Zeroizing::new(String::with_capacity(6));
        let cap = out.capacity();
        push_hex(&mut out, &[0x00, 0xab, 0x7f]);
        assert_eq!(out.as_str(), "00ab7f");
        assert_eq!(out.capacity(), cap);
    }

    #[test]
    fn options_parse_strictly() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let o = Opts::parse(&a(&["--out", "x", "--force"]), &["--out"], &["--force"]).unwrap();
        assert_eq!(o.get("--out"), Some("x"));
        assert!(o.flag("--force"));
        assert!(Opts::parse(&a(&["--out"]), &["--out"], &[]).is_err());
        assert!(Opts::parse(&a(&["--out", "x", "--out", "y"]), &["--out"], &[]).is_err());
        assert!(Opts::parse(&a(&["--bogus"]), &["--out"], &[]).is_err());
        assert!(run(&a(&[])).is_err());
        assert!(run(&a(&["nope"])).is_err());
    }

    #[test]
    fn keygen_writes_a_0600_file_and_refuses_to_overwrite() {
        let dir = tmp_dir("keygen");
        let out = dir.join("key.hex");
        keygen("rpl-dev.example/log", &out).unwrap();
        let text = fs::read_to_string(&out).unwrap();
        let bytes = params::decode_hex(text.trim_end()).unwrap();
        let key = SigningKey::from_bytes(LOG_KEY_ALG, &bytes).unwrap();
        assert_eq!(key.algorithm(), LOG_KEY_ALG);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&out).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let err = keygen("rpl-dev.example/log", &out).unwrap_err();
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert_eq!(fs::read_to_string(&out).unwrap(), text);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dev_setup_produces_a_matching_key_genesis_and_vars() {
        let dir = tmp_dir("dev-setup");
        fs::write(
            dir.join("config.dev.json"),
            r#"{ "origin": "rpl-dev.example/log" }"#,
        )
        .unwrap();
        dev_setup(&dir, None, None, false, false).unwrap();
        let genesis =
            Genesis::from_bytes(&fs::read(dir.join(".dev/genesis.bin")).unwrap()).unwrap();
        assert_eq!(genesis.origin(), "rpl-dev.example/log");
        let json = read_genesis_json(&dir.join(".dev/genesis.json")).unwrap();
        assert_eq!(build_genesis(&json).unwrap(), genesis);
        let vars = fs::read_to_string(dir.join(".dev.vars")).unwrap();
        let get = |name: &str| {
            vars.lines()
                .find_map(|l| l.strip_prefix(&format!("{name}=")))
                .unwrap()
                .to_owned()
        };
        let key = SigningKey::from_bytes(
            LOG_KEY_ALG,
            &params::decode_hex(&get("LOG_SIGNING_KEY")).unwrap(),
        )
        .unwrap();
        assert!(genesis.log_keys().contains(key.public_key()));
        assert_eq!(get("SUBMIT_TOKEN").len(), 64);
        assert_eq!(get("SEAL_TOKEN").len(), 64);
        assert_ne!(get("SEAL_TOKEN"), get("SUBMIT_TOKEN"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(dir.join(".dev.vars"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Refuses to overwrite without --force; replaces everything with it.
        assert!(dev_setup(&dir, None, None, false, false).is_err());
        dev_setup(&dir, Some("other.example/log"), None, false, true).unwrap();
        let g2 = Genesis::from_bytes(&fs::read(dir.join(".dev/genesis.bin")).unwrap()).unwrap();
        assert_eq!(g2.origin(), "other.example/log");
        assert_ne!(g2.log_keys(), genesis.log_keys());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// TEST-ONLY: `--test-only-standby-key` pins a standby key after the active one and writes
    /// its `.dev.vars` beside the active one's, with the same tokens; a later setup without it
    /// removes the stale standby file.
    #[test]
    fn dev_setup_can_pin_a_test_only_standby_key() {
        let dir = tmp_dir("dev-setup-standby");
        fs::write(
            dir.join("config.dev.json"),
            r#"{ "origin": "rpl-dev.example/log" }"#,
        )
        .unwrap();
        dev_setup(&dir, None, None, true, false).unwrap();
        let genesis =
            Genesis::from_bytes(&fs::read(dir.join(".dev/genesis.bin")).unwrap()).unwrap();
        assert_eq!(genesis.log_keys().len(), 2);
        let vars = |path: &Path| {
            let text = fs::read_to_string(path).unwrap();
            let get = |name: &str| {
                text.lines()
                    .find_map(|l| l.strip_prefix(&format!("{name}=")))
                    .unwrap()
                    .to_owned()
            };
            let key = SigningKey::from_bytes(
                LOG_KEY_ALG,
                &params::decode_hex(&get("LOG_SIGNING_KEY")).unwrap(),
            )
            .unwrap();
            (
                key.public_key().clone(),
                get("SUBMIT_TOKEN"),
                get("SEAL_TOKEN"),
            )
        };
        let standby_path = dir.join(".dev").join(STANDBY_VARS);
        let (active, t1, s1) = vars(&dir.join(".dev.vars"));
        let (standby, t2, s2) = vars(&standby_path);
        assert_eq!(genesis.log_keys(), [active, standby]);
        assert_eq!((t1, s1), (t2, s2), "the same tokens");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&standby_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Without the flag (and --force): one key, and the stale standby file is gone.
        dev_setup(&dir, None, None, false, true).unwrap();
        let genesis =
            Genesis::from_bytes(&fs::read(dir.join(".dev/genesis.bin")).unwrap()).unwrap();
        assert_eq!(genesis.log_keys().len(), 1);
        assert!(!standby_path.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dev_setup_can_pin_the_test_only_authorities() {
        let dir = tmp_dir("dev-setup-tsa");
        fs::write(
            dir.join("config.dev.json"),
            r#"{ "origin": "rpl-dev.example/log" }"#,
        )
        .unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rpl-tlog/tests/fixtures/tsa");
        dev_setup(&dir, None, Some(&fixtures), false, false).unwrap();
        let genesis =
            Genesis::from_bytes(&fs::read(dir.join(".dev/genesis.bin")).unwrap()).unwrap();
        let tsas: Vec<(&str, usize)> = genesis
            .timestamp_authorities()
            .iter()
            .map(|t| (t.name.as_str(), t.pins.len()))
            .collect();
        assert_eq!(
            tsas,
            [
                ("test-only-tsa-a", 1),
                ("test-only-tsa-b", 1),
                ("test-only-tsa-c", 1),
                ("test-only-tsa-d", 2)
            ]
        );
        assert_eq!(genesis.k_tsa(), 3);
        assert_eq!(genesis.format(), 3);
        // The pins are the issuing CAs', not the signing certificates'.
        let ca = fs::read(fixtures.join("ca/a.cer")).unwrap();
        assert_eq!(
            genesis.timestamp_authorities()[0].pins[0],
            <[u8; 32]>::from(Sha256::digest(&ca))
        );
        let leaf = fs::read(fixtures.join("a.cer")).unwrap();
        assert!(
            genesis
                .timestamp_authorities()
                .iter()
                .all(|t| !t.pins.contains(&Sha256::digest(&leaf).into()))
        );
        // A directory without a ca/ directory, or without certificates in it, fails before
        // anything is written.
        let empty = tmp_dir("dev-setup-tsa-empty");
        let err = dev_setup(&empty, Some("x.example/log"), Some(&empty), false, false).unwrap_err();
        assert!(err.contains("ca"), "{err}");
        assert!(!empty.join(".dev").exists());
        fs::create_dir(empty.join("ca")).unwrap();
        let err = dev_setup(&empty, Some("x.example/log"), Some(&empty), false, false).unwrap_err();
        assert!(err.contains("no *.cer"), "{err}");
        assert!(!empty.join(".dev").exists());
        // A *.cer that isn't a file is refused, not skipped.
        fs::create_dir(empty.join("ca/x.cer")).unwrap();
        let err = dev_setup(&empty, Some("x.example/log"), Some(&empty), false, false).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        assert!(!empty.join(".dev").exists());
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&empty).unwrap();
    }

    #[test]
    fn genesis_command_builds_from_json() {
        let dir = tmp_dir("genesis");
        let key = new_log_key("x.example/log").unwrap();
        let json = dev_genesis_json("x.example/log", key.public_key());
        let params = dir.join("g.json");
        fs::write(&params, serde_json::to_string(&json).unwrap()).unwrap();
        let out = dir.join("g.bin");
        genesis(&params, &out, false).unwrap();
        let g = Genesis::from_bytes(&fs::read(&out).unwrap()).unwrap();
        assert_eq!(g.log_keys(), std::slice::from_ref(key.public_key()));
        assert!(genesis(&params, &out, false).is_err());
        genesis(&params, &out, true).unwrap();
        // An invalid policy is reported.
        let mut bad = json;
        bad.k_tsa = 2;
        fs::write(&params, serde_json::to_string(&bad).unwrap()).unwrap();
        assert!(genesis(&params, &dir.join("bad.bin"), false).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The production genesis the CTO approved (2026-12-10): its pin.
    const PRODUCTION_PIN: &str = "f7e3b32d710af49abca2fdd15caeb22f8789346e10839c473a077c90e202d893";

    /// Every committed genesis is exactly what `rpl-ops genesis` builds from the JSON beside it,
    /// so the parameters stay the reviewable source of the bytes; the production genesis keeps
    /// the approved pin, and staging pins the same authorities and policy under its own origin
    /// and keys.
    #[test]
    fn the_committed_geneses_rebuild_byte_for_byte() {
        let worker = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rpl-log-worker");
        let mut built = Vec::new();
        for env in ["dev", "staging", "production"] {
            let json = read_genesis_json(&worker.join(format!("genesis.{env}.json"))).unwrap();
            let rebuilt = build_genesis(&json).unwrap();
            let committed = fs::read(worker.join(format!("genesis.{env}.bin"))).unwrap();
            assert_eq!(
                rebuilt.as_bytes(),
                committed.as_slice(),
                "genesis.{env}.bin"
            );
            built.push(rebuilt);
        }
        let (staging, production) = (&built[1], &built[2]);
        assert_eq!(encode_hex(&production.pin().0), PRODUCTION_PIN);
        assert_eq!(production.origin(), "rpl.stationhouse.ai/log");
        assert_eq!(staging.origin(), "rpl-staging.stationhouse.ai/log");
        assert_eq!(
            staging.timestamp_authorities(),
            production.timestamp_authorities()
        );
        assert_eq!(staging.k_tsa(), production.k_tsa());
        assert_eq!(production.k_tsa(), 3);
        assert!(staging.witnesses().is_empty() && production.witnesses().is_empty());
        assert_eq!(staging.bootstrap(), production.bootstrap());
        assert_eq!(staging.log_keys().len(), 2);
        assert!(
            staging
                .log_keys()
                .iter()
                .all(|k| !production.log_keys().contains(k)),
            "staging never uses a production key"
        );
    }
}
