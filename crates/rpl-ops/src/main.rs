//! `rpl-ops`: operator tools for the Research Provenance Ledger's log.
//!
//! ```text
//! rpl-ops keygen --out <file>
//! rpl-ops genesis --params <file.json> --out <genesis.bin> [--force]
//! rpl-ops dev-setup [--dir <worker dir>] [--origin <origin>] [--force]
//! ```
//!
//! - `keygen` generates a code-1 composite key (ML-DSA-87 + SLH-DSA-SHA2-128s) and writes the
//!   hex of its secret-key bytes (`rpl_sig::SigningKey::to_bytes`) to a new file with mode 0600,
//!   refusing to overwrite one. It prints the public key (base64) and its RPL key ID.
//! - `genesis` builds a genesis from a JSON description ([`params`] documents the schema),
//!   writes its canonical encoding (the log's entry 0) and prints its pin.
//! - `dev-setup` generates, for the sequencer Worker's local development only, a dev key, a dev
//!   genesis (the timestamp-authority phase with three placeholder authorities) and the Worker's
//!   `.dev.vars` (`LOG_SIGNING_KEY` and a random `SUBMIT_TOKEN`), in `<dir>/.dev/` and
//!   `<dir>/.dev.vars`. None of these files may be committed.

mod params;

use std::{
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

use base64::{Engine, prelude::BASE64_STANDARD};
use getrandom::{SysRng, rand_core::UnwrapErr};
use rpl_tlog::{
    Genesis,
    composite::rpl_key_id,
    rpl_sig::{Algorithm, SigningKey},
};
use zeroize::Zeroizing;

use params::{GenesisJson, dev_genesis_json, encode_hex};

/// The log's key algorithm: code 1, ML-DSA-87 + SLH-DSA-SHA2-128s.
const LOG_KEY_ALG: Algorithm = Algorithm::MlDsa87SlhDsaSha2_128s;

const USAGE: &str = "usage:
  rpl-ops keygen --out <file>
  rpl-ops genesis --params <file.json> --out <genesis.bin> [--force]
  rpl-ops dev-setup [--dir <worker dir>] [--origin <origin>] [--force]";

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
            let o = Opts::parse(rest, &["--out"], &[])?;
            keygen(Path::new(o.require("--out")?))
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
            let o = Opts::parse(rest, &["--dir", "--origin"], &["--force"])?;
            dev_setup(
                Path::new(o.get("--dir").unwrap_or(".")),
                o.get("--origin"),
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

/// A new code-1 log key from the OS's random source.
fn new_log_key() -> SigningKey {
    SigningKey::generate(LOG_KEY_ALG, &mut UnwrapErr(SysRng))
}

/// The hex of `key`'s secret-key bytes, in zeroizing storage.
fn secret_hex(key: &SigningKey) -> Zeroizing<String> {
    Zeroizing::new(encode_hex(&key.to_bytes()))
}

fn keygen(out: &Path) -> Result<(), String> {
    let key = new_log_key();
    let mut contents = secret_hex(&key);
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
    Genesis::new(json.to_params()?).map_err(|e| e.to_string())
}

fn print_genesis(genesis: &Genesis, out: &Path) {
    println!(
        "wrote the genesis ({} bytes) to {}",
        genesis.as_bytes().len(),
        out.display()
    );
    println!("origin: {}", genesis.origin());
    println!("pin: {}", encode_hex(&genesis.pin().0));
    println!("pin_base64: {}", BASE64_STANDARD.encode(genesis.pin().0));
}

fn genesis(params: &Path, out: &Path, force: bool) -> Result<(), String> {
    let genesis = build_genesis(&read_genesis_json(params)?)?;
    write_new_file(out, genesis.as_bytes(), force, false).map_err(io_err(out))?;
    print_genesis(&genesis, out);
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

fn dev_setup(dir: &Path, origin: Option<&str>, force: bool) -> Result<(), String> {
    let origin = match origin {
        Some(o) => o.to_owned(),
        None => dev_config_origin(dir)?,
    };
    let dev_dir: PathBuf = dir.join(".dev");
    fs::create_dir_all(&dev_dir).map_err(io_err(&dev_dir))?;

    let key = new_log_key();
    let json = dev_genesis_json(&origin, key.public_key());
    let genesis = build_genesis(&json)?;

    let json_path = dev_dir.join("genesis.json");
    let mut json_text = serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?;
    json_text.push('\n');
    write_new_file(&json_path, json_text.as_bytes(), force, false).map_err(io_err(&json_path))?;
    let bin_path = dev_dir.join("genesis.bin");
    write_new_file(&bin_path, genesis.as_bytes(), force, false).map_err(io_err(&bin_path))?;

    let mut token = Zeroizing::new([0u8; 32]);
    getrandom::fill(token.as_mut()).map_err(|e| format!("random source: {e}"))?;
    let vars = Zeroizing::new(format!(
        "# Local development only (rpl-ops dev-setup). Never commit this file.\n\
         LOG_SIGNING_KEY={}\nSUBMIT_TOKEN={}\n",
        secret_hex(&key).as_str(),
        encode_hex(token.as_ref()),
    ));
    let vars_path = dir.join(".dev.vars");
    write_new_file(&vars_path, vars.as_bytes(), force, true).map_err(io_err(&vars_path))?;

    println!("dev setup for the origin {origin}:");
    println!(
        "  {} (mode 0600): LOG_SIGNING_KEY, SUBMIT_TOKEN",
        vars_path.display()
    );
    println!("  {}", json_path.display());
    print_genesis(&genesis, &bin_path);
    println!("key_id: {}", encode_hex(&rpl_key_id(key.public_key())));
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
        keygen(&out).unwrap();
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
        let err = keygen(&out).unwrap_err();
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
        dev_setup(&dir, None, false).unwrap();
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
        assert!(dev_setup(&dir, None, false).is_err());
        dev_setup(&dir, Some("other.example/log"), true).unwrap();
        let g2 = Genesis::from_bytes(&fs::read(dir.join(".dev/genesis.bin")).unwrap()).unwrap();
        assert_eq!(g2.origin(), "other.example/log");
        assert_ne!(g2.log_keys(), genesis.log_keys());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn genesis_command_builds_from_json() {
        let dir = tmp_dir("genesis");
        let key = new_log_key();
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
}
