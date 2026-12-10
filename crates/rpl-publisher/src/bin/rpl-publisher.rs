//! `rpl-publisher`: the seal publisher's native CLI (the `native` feature).
//!
//! ```text
//! rpl-publisher seal-once --config <file.toml> [--state <file>]
//! rpl-publisher check-mirror --config <file.toml>
//! rpl-publisher bootstrap-worker-state --config <file.toml> --state-prefix <prefix> --out <dir>
//!     [--state-key-file <file>]
//! ```
//!
//! `bootstrap-worker-state` is for the seal publisher Worker (`rpl-publisher-worker`): with
//! `mirror_dir` a clean `git clone` of the GitHub mirror, it runs the whole `check-mirror`
//! against it and the log, then writes the Worker's `mirror-tip` (the clone's `HEAD` and the
//! head's size) and `scan-state` (the state of the scan from leaf 0 at the mirror's head)
//! objects into `<dir>`, authenticated with the Worker's `STATE_HMAC_KEY` for the keys
//! `<prefix>mirror-tip` and `<prefix>scan-state`, for the operator to upload with `wrangler r2
//! object put`. The key is read from `--state-key-file` (preferred: nothing in the shell's
//! history or the process's environment; at most 4096 bytes), else from the environment variable
//! `STATE_HMAC_KEY`; either way exactly one trailing `\n` or `\r\n` is dropped, as the Worker
//! drops it (`rpl_publisher::worker_state::key_material`). It needs `git` on the `PATH`. Exit
//! codes as for `check-mirror`, and 1 if the clone isn't clean (an untracked or ignored file
//! included), the key is missing, unreadable or too short, or a file in `<dir>` already exists
//! (nothing is overwritten).
//!
//! With `--state`, `seal-once` keeps its seal scan's progress in that file between runs, so a
//! run reads only the entries appended since the last (a missing, undecodable or foreign file
//! means a scan from leaf 0; a log that doesn't extend the saved head is a safety stop, exit 4).
//! `check-mirror` always scans from leaf 0 and takes no state.
//!
//! One run per invocation; the host's scheduler (cron, a systemd timer, a CI schedule) runs it
//! every `P_seal`. The configuration format and the exit codes are in the crate's README:
//! 0 success (sealed, caught up or idle, including a run that recovered from a seal floor;
//! `check-mirror`: the mirror verifies), 1 usage or configuration error, 2 transient, 3 refused
//! by the sequencer, 4 safety alarm, 5 mirror error (including a missing mirror directory, a
//! mirror locked by another run, and, for `check-mirror`, a stale head copy).

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use rpl_publisher::{
    AuthorityEndpoint, DirMirror, ErrorClass, FileScanState, LogConfig, Options, OsEntropy,
    PublishError, PublisherConfig, ScanStateEvent, SealOutcome, SealSummary, SecretToken,
    TokenError, check_mirror, check_mirror_with_state,
    native::{ReqwestHttp, TokioClock},
    seal_once, seal_once_with_state,
    worker_state::{self, MirrorTip, StateKey, is_object_name, seal_object},
};
use serde::Deserialize;
use zeroize::Zeroizing;

const USAGE: &str = "usage:
  rpl-publisher seal-once --config <file.toml> [--state <file>]
  rpl-publisher check-mirror --config <file.toml>
  rpl-publisher bootstrap-worker-state --config <file.toml> --state-prefix <prefix> --out <dir>
      [--state-key-file <file>]";

/// The environment variable holding the Worker's state-authentication key (without
/// `--state-key-file`).
const STATE_KEY_ENV: &str = "STATE_HMAC_KEY";

/// The most bytes read from `--state-key-file`: a key is 32 bytes to a few hundred (64 hex
/// digits from `openssl rand -hex 32`); a longer file is the wrong file.
const MAX_STATE_KEY_FILE: usize = 4096;

/// The configuration file (TOML). Relative paths are relative to the file's directory.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    /// The log's base URL (`https://`, or `http://` to a loopback host).
    log_url: String,
    /// The log's origin; must be the genesis's.
    origin: String,
    /// The genesis entry's bytes (format 3, or 2).
    genesis_file: PathBuf,
    /// The mirror directory (`DirMirror`).
    mirror_dir: PathBuf,
    /// The environment variable holding the operator's seal token (default `SEAL_TOKEN`).
    #[serde(default = "default_token_env")]
    seal_token_env: String,
    #[serde(default)]
    options: FileOptions,
    #[serde(default, rename = "authority")]
    authorities: Vec<FileAuthority>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileOptions {
    tsa_timeout_ms: Option<u64>,
    http_timeout_ms: Option<u64>,
    poll_interval_ms: Option<u64>,
    poll_attempts: Option<u32>,
    max_entry_size: Option<usize>,
    tile_concurrency: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAuthority {
    name: String,
    url: String,
}

fn default_token_env() -> String {
    "SEAL_TOKEN".into()
}

impl FileOptions {
    fn resolve(&self) -> Options {
        let d = Options::default();
        Options {
            tsa_timeout_ms: self.tsa_timeout_ms.unwrap_or(d.tsa_timeout_ms),
            http_timeout_ms: self.http_timeout_ms.unwrap_or(d.http_timeout_ms),
            poll_interval_ms: self.poll_interval_ms.unwrap_or(d.poll_interval_ms),
            poll_attempts: self.poll_attempts.unwrap_or(d.poll_attempts),
            max_entry_size: self.max_entry_size.unwrap_or(d.max_entry_size),
            tile_concurrency: self.tile_concurrency.unwrap_or(d.tile_concurrency),
        }
    }
}

enum Command {
    /// With the saved scan state's file, if any.
    SealOnce(Option<PathBuf>),
    CheckMirror,
    /// The Worker's state objects.
    BootstrapWorkerState(Bootstrap),
}

/// `bootstrap-worker-state`'s arguments: the Worker's state objects, for keys under `prefix`,
/// into the directory `out`, with the key from `key_file` (else the environment).
struct Bootstrap {
    prefix: String,
    out: PathBuf,
    key_file: Option<PathBuf>,
}

/// Whether `p` is a valid Worker `state_prefix` (as the Worker's config checks it): at most 64
/// lowercase ASCII letters, digits, `-`, `_` and `/`.
fn is_state_prefix(p: &str) -> bool {
    p.len() <= 64
        && p.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'/')
        })
}

fn parse_args(args: &[String]) -> Result<(Command, PathBuf), String> {
    let (cmd, mut rest) = args.split_first().ok_or("no command")?;
    let kind = match cmd.as_str() {
        k @ ("seal-once" | "check-mirror" | "bootstrap-worker-state") => k,
        other => return Err(format!("unknown command {other:?}")),
    };
    let (mut config, mut state, mut prefix, mut out, mut key_file) = (None, None, None, None, None);
    while let [flag, value, more @ ..] = rest {
        let slot = match (kind, flag.as_str()) {
            (_, "--config") => &mut config,
            ("seal-once", "--state") => &mut state,
            ("bootstrap-worker-state", "--state-prefix") => &mut prefix,
            ("bootstrap-worker-state", "--out") => &mut out,
            ("bootstrap-worker-state", "--state-key-file") => &mut key_file,
            (_, other) => return Err(format!("unexpected argument {other:?}")),
        };
        if slot.replace(value.clone()).is_some() {
            return Err(format!("{flag} given twice"));
        }
        rest = more;
    }
    if !rest.is_empty() {
        return Err(format!("{} needs a value", rest[0]));
    }
    let config = PathBuf::from(config.ok_or("expected --config <file.toml>")?);
    let cmd = match kind {
        "seal-once" => Command::SealOnce(state.map(PathBuf::from)),
        "check-mirror" => Command::CheckMirror,
        _ => {
            let prefix = prefix.ok_or("expected --state-prefix <prefix>")?;
            if !is_state_prefix(&prefix) {
                return Err(
                    "--state-prefix: at most 64 lowercase ASCII letters, digits, '-', '_' and '/'"
                        .into(),
                );
            }
            Command::BootstrapWorkerState(Bootstrap {
                prefix,
                out: PathBuf::from(out.ok_or("expected --out <dir>")?),
                key_file: key_file.map(PathBuf::from),
            })
        }
    };
    Ok((cmd, config))
}

/// Prints what a run did with its saved scan state, on stderr (stdout is the outcome).
fn report_state(event: &ScanStateEvent) {
    match event {
        ScanStateEvent::SaveFailed { .. } => eprintln!("warning: {event}"),
        _ => eprintln!("{event}"),
    }
}

struct Loaded {
    file: FileConfig,
    log: LogConfig,
    options: Options,
    mirror_dir: PathBuf,
}

fn resolve(base: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_owned()
    } else {
        base.join(p)
    }
}

fn load(path: &Path) -> Result<Loaded, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file: FileConfig = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let genesis_path = resolve(base, &file.genesis_file);
    let genesis =
        std::fs::read(&genesis_path).map_err(|e| format!("{}: {e}", genesis_path.display()))?;
    let log = LogConfig::new(&file.log_url, &file.origin, &genesis).map_err(|e| e.to_string())?;
    let options = file.options.resolve();
    options.check().map_err(|e| e.to_string())?;
    let mirror_dir = resolve(base, &file.mirror_dir);
    Ok(Loaded {
        file,
        log,
        options,
        mirror_dir,
    })
}

fn describe(seal: &SealSummary) -> String {
    format!(
        "size={} record_index={} authorities={} t_ckpt_ms={} t_late_ms={}",
        seal.checkpoint.size,
        seal.leaf_index,
        seal.authorities.join(","),
        seal.t_ckpt_ms.map_or_else(|| "-".into(), |t| t.to_string()),
        seal.t_late_ms.map_or_else(|| "-".into(), |t| t.to_string()),
    )
}

fn report(outcome: &SealOutcome) {
    match outcome {
        SealOutcome::Idle {
            log,
            mirrored,
            last_seal,
            head_repaired,
        } => {
            if *head_repaired {
                println!(
                    "repaired: the mirror's head copy was missing or stale (an interrupted \
                     publish) and was rewritten from its largest entry"
                );
            }
            println!(
                "idle: log size {}, mirrored size {}, nothing to seal",
                log.size,
                mirrored
                    .as_ref()
                    .map_or_else(|| "-".into(), |m| m.size.to_string())
            );
            if let Some(s) = last_seal {
                println!("last seal: {}", describe(s));
            }
        }
        SealOutcome::CaughtUp { mirrored, seal } => {
            println!(
                "caught up: mirrored size {} covering {}",
                mirrored.size,
                describe(seal)
            );
        }
        SealOutcome::Sealed {
            seal,
            mirrored,
            tokens,
            caught_up,
            recovered,
        } => {
            if let Some(r) = recovered {
                println!(
                    "recovered: the seal of size {} was refused at the sequencer's seal floor {}; {}",
                    r.refused.size,
                    r.floor,
                    match (r.nudged, r.nudge_index) {
                        (false, _) => "the log had grown past it".to_owned(),
                        (true, Some(i)) => format!("nudged the idle log (nudge at {i})"),
                        (true, None) => {
                            "nudged; the log had meanwhile grown past it (409)".to_owned()
                        }
                    }
                );
            }
            if let Some(c) = caught_up {
                println!("caught up first: mirrored size {}", c.size);
            }
            println!("sealed: {}", describe(seal));
            println!("mirrored: size {}", mirrored.size);
            for (name, why) in &tokens.failures {
                println!("authority {name}: no token: {why}");
            }
            for (name, len) in &tokens.dropped {
                println!("authority {name}: token of {len} bytes dropped for the size budget");
            }
        }
        _ => println!("{outcome:?}"),
    }
}

/// What a failed run prints: the error and its class, then, when too few authorities gave a
/// token, each one's failure.
fn failure_lines(e: &PublishError) -> Vec<String> {
    let mut lines = vec![format!("error ({:?}): {e}", e.class())];
    if let PublishError::Tokens(TokenError::Insufficient { failures, .. }) = e {
        lines.extend(
            failures
                .iter()
                .map(|(name, why)| format!("authority {name}: no token: {why}")),
        );
    }
    lines
}

fn fail(e: &PublishError) -> ExitCode {
    for line in failure_lines(e) {
        eprintln!("{line}");
    }
    ExitCode::from(e.class().exit_code())
}

/// A mirror that can't be opened: exit code 5.
fn mirror_failure(e: &rpl_publisher::DirMirrorError) -> ExitCode {
    eprintln!("error ({:?}): mirror: {e}", ErrorClass::Mirror);
    ExitCode::from(ErrorClass::Mirror.exit_code())
}

async fn run(cmd: Command, loaded: Loaded) -> ExitCode {
    let Loaded {
        file,
        log,
        options,
        mirror_dir,
    } = loaded;
    let http = match ReqwestHttp::new(Duration::from_millis(
        options.http_timeout_ms.max(options.tsa_timeout_ms),
    )) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("http client: {e}");
            return ExitCode::from(1);
        }
    };
    match cmd {
        Command::SealOnce(state) => {
            let Ok(token) = std::env::var(&file.seal_token_env) else {
                eprintln!(
                    "the environment variable {} is not set",
                    file.seal_token_env
                );
                return ExitCode::from(1);
            };
            let config = SecretToken::new(token).and_then(|token| {
                PublisherConfig::new(
                    log,
                    &file
                        .authorities
                        .into_iter()
                        .map(|a| AuthorityEndpoint {
                            name: a.name,
                            url: a.url,
                        })
                        .collect::<Vec<_>>(),
                    token,
                    options,
                )
            });
            let config = match config {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("configuration: {e}");
                    return ExitCode::from(1);
                }
            };
            // The root must exist (a mistyped path is not a new mirror); `checkpoints/` is
            // created on the first run.
            let mirror = match DirMirror::open(&mirror_dir) {
                Ok(m) => m,
                Err(e) => return mirror_failure(&e),
            };
            let result = match state {
                Some(path) => {
                    let store = FileScanState::new(path, report_state);
                    seal_once_with_state(&config, &http, &mirror, &store, &TokioClock, &OsEntropy)
                        .await
                }
                None => seal_once(&config, &http, &mirror, &TokioClock, &OsEntropy).await,
            };
            match result {
                Ok(outcome) => {
                    report(&outcome);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        Command::BootstrapWorkerState(b) => bootstrap(&log, &options, &http, &mirror_dir, &b).await,
        Command::CheckMirror => {
            // Reads only: creates nothing, and a missing mirror is an error, never "0 entries".
            let mirror = match DirMirror::open_existing(&mirror_dir) {
                Ok(m) => m,
                Err(e) => return mirror_failure(&e),
            };
            match check_mirror(&log, &options, &http, &mirror, &TokioClock).await {
                Ok(r) => {
                    println!(
                        "mirror ok: {} checkpoint(s), head size {}, log size {}, {} counted seal(s)",
                        r.mirrored.len(),
                        r.mirrored
                            .last()
                            .map_or_else(|| "-".into(), |c| c.size.to_string()),
                        r.log.size,
                        r.seals.len()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
    }
}

/// `git -C <dir> <args>`'s standard output, trimmed, or why it failed.
fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| format!("running git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Writes `bytes` to the new file `path` (never overwriting one), mode 0600 where there are
/// modes.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The Worker's state key: from `key_file` if given, else from the environment variable
/// [`STATE_KEY_ENV`]; one trailing line ending dropped ([`StateKey::from_secret`]), as the
/// Worker drops it. Every buffer holding it is wiped on drop.
fn state_key(key_file: Option<&Path>) -> Result<StateKey, String> {
    use std::io::Read as _;
    let Some(path) = key_file else {
        let raw = Zeroizing::new(std::env::var(STATE_KEY_ENV).map_err(|_| {
            format!("no --state-key-file, and the environment variable {STATE_KEY_ENV} is not set")
        })?);
        return StateKey::from_secret(raw.as_bytes()).map_err(|e| format!("{STATE_KEY_ENV}: {e}"));
    };
    let what = |e: &dyn std::fmt::Display| format!("--state-key-file {}: {e}", path.display());
    let file = std::fs::File::open(path).map_err(|e| what(&e))?;
    // Allocated once, never grown (the read is bounded below it): no copy is left unwiped.
    let mut raw = Zeroizing::new(Vec::with_capacity(MAX_STATE_KEY_FILE + 1));
    file.take(MAX_STATE_KEY_FILE as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| what(&e))?;
    if raw.len() > MAX_STATE_KEY_FILE {
        return Err(what(&format!("longer than {MAX_STATE_KEY_FILE} bytes")));
    }
    StateKey::from_secret(&raw).map_err(|e| what(&e))
}

/// `bootstrap-worker-state` (see the module documentation).
async fn bootstrap(
    log: &LogConfig,
    options: &Options,
    http: &ReqwestHttp,
    clone: &Path,
    args: &Bootstrap,
) -> ExitCode {
    let (prefix, out) = (args.prefix.as_str(), args.out.as_path());
    let usage = |e: String| {
        eprintln!("{e}");
        ExitCode::from(1)
    };
    let key = match state_key(args.key_file.as_deref()) {
        Ok(k) => k,
        Err(e) => return usage(e),
    };
    // The commit the Worker will verify the branch's history from: the clone's HEAD, which the
    // check below reads only if the working tree is exactly that commit.
    let commit = match git(clone, &["rev-parse", "--verify", "HEAD^{commit}"]) {
        Ok(c) if is_object_name(&c) => c,
        Ok(c) => return usage(format!("git rev-parse: not a commit name: {c:?}")),
        Err(e) => return usage(e),
    };
    // Untracked and ignored files too: `DirMirror` would read a stray file in checkpoints/ that
    // a `.gitignore` hides from a plain `git status`.
    match git(
        clone,
        &[
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--ignored",
        ],
    ) {
        Ok(s) if s.is_empty() => {}
        Ok(s) => {
            return usage(format!(
                "{} isn't a clean checkout of {commit} (git status: {}): use a fresh clone",
                clone.display(),
                s.lines().next().unwrap_or_default()
            ));
        }
        Err(e) => return usage(e),
    }
    let mirror = match DirMirror::open_existing(clone) {
        Ok(m) => m,
        Err(e) => return mirror_failure(&e),
    };
    let (report, state) =
        match check_mirror_with_state(log, options, http, &mirror, &TokioClock).await {
            Ok(r) => r,
            Err(e) => return fail(&e),
        };
    let tip = MirrorTip {
        commit: commit.clone(),
        head_size: report.mirrored.last().map(|c| c.size),
    };
    let tip_key = format!("{prefix}{}", worker_state::MIRROR_TIP);
    let state_key = format!("{prefix}{}", worker_state::SCAN_STATE);
    let mut files = vec![(
        worker_state::MIRROR_TIP,
        tip_key,
        seal_object(
            &key,
            &format!("{prefix}{}", worker_state::MIRROR_TIP),
            &tip.to_bytes(),
        ),
    )];
    if let Some(s) = &state {
        files.push((
            worker_state::SCAN_STATE,
            state_key.clone(),
            seal_object(&key, &state_key, &s.to_bytes()),
        ));
    }
    for (name, _, bytes) in &files {
        if let Err(e) = write_new(&out.join(name), bytes) {
            return usage(e);
        }
    }
    println!(
        "mirror ok at {commit}: {} checkpoint(s), head size {}, log size {}, {} counted seal(s)",
        report.mirrored.len(),
        tip.head_size.map_or_else(|| "-".into(), |s| s.to_string()),
        report.log.size,
        report.seals.len()
    );
    println!("wrote, for the Worker's state bucket (upload them, then delete the latch if set):");
    for (name, key, _) in &files {
        println!(
            "  wrangler r2 object put <bucket>/{key} --file {} --remote",
            out.join(name).display()
        );
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, path) = match parse_args(&args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(1);
        }
    };
    let loaded = match load(&path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("configuration: {e}");
            return ExitCode::from(1);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("runtime: {e}");
            return ExitCode::from(1);
        }
    };
    runtime.block_on(run(cmd, loaded))
}

#[cfg(test)]
mod tests {
    use rpl_publisher::{AuthorityFailure, HttpError};

    use super::*;

    fn args(a: &[&str]) -> Result<(Command, PathBuf), String> {
        parse_args(&a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn arguments() {
        let (cmd, config) = args(&["seal-once", "--config", "c.toml"]).unwrap();
        assert!(matches!(cmd, Command::SealOnce(None)));
        assert_eq!(config, PathBuf::from("c.toml"));
        for a in [
            &["seal-once", "--config", "c.toml", "--state", "s"][..],
            &["seal-once", "--state", "s", "--config", "c.toml"][..],
        ] {
            let (cmd, config) = args(a).unwrap();
            assert!(matches!(cmd, Command::SealOnce(Some(p)) if p == Path::new("s")));
            assert_eq!(config, PathBuf::from("c.toml"));
        }
        assert!(matches!(
            args(&["check-mirror", "--config", "c.toml"]).unwrap().0,
            Command::CheckMirror
        ));
        // check-mirror never reads a saved state.
        assert!(args(&["check-mirror", "--config", "c.toml", "--state", "s"]).is_err());
        assert!(args(&["seal-once"]).is_err());
        assert!(args(&["seal-once", "--state", "s"]).is_err());
        assert!(args(&["seal-once", "--config"]).is_err());
        assert!(args(&["seal-once", "--config", "a", "--config", "b"]).is_err());
        assert!(args(&["seal-once", "--config", "a", "--state", "s", "--state", "t"]).is_err());
        assert!(args(&["seal-once", "--config", "a", "--bogus", "x"]).is_err());
        assert!(args(&["seal-once", "--config", "a", "extra"]).is_err());
        assert!(args(&["frobnicate", "--config", "a"]).is_err());
        assert!(args(&[]).is_err());
    }

    #[test]
    fn bootstrap_arguments() {
        // bootstrap-worker-state: a config, a valid prefix and an output directory, and
        // optionally a key file.
        let (cmd, _) = args(&[
            "bootstrap-worker-state",
            "--config",
            "c.toml",
            "--state-prefix",
            "rpl-publisher/",
            "--out",
            "o",
        ])
        .unwrap();
        assert!(matches!(
            cmd,
            Command::BootstrapWorkerState(Bootstrap { prefix, out, key_file: None }) if prefix == "rpl-publisher/" && out == Path::new("o")
        ));
        let (cmd, _) = args(&[
            "bootstrap-worker-state",
            "--config",
            "c.toml",
            "--state-key-file",
            "k",
            "--state-prefix",
            "p/",
            "--out",
            "o",
        ])
        .unwrap();
        assert!(matches!(
            cmd,
            Command::BootstrapWorkerState(Bootstrap { key_file: Some(k), .. }) if k == Path::new("k")
        ));
        let (cmd, _) = args(&[
            "bootstrap-worker-state",
            "--config",
            "c.toml",
            "--state-prefix",
            "",
            "--out",
            "o",
        ])
        .unwrap();
        assert!(
            matches!(cmd, Command::BootstrapWorkerState(Bootstrap { prefix, .. }) if prefix.is_empty())
        );
        for bad in [
            &["bootstrap-worker-state", "--config", "c", "--out", "o"][..],
            &[
                "bootstrap-worker-state",
                "--config",
                "c",
                "--state-prefix",
                "p/",
            ][..],
            &[
                "bootstrap-worker-state",
                "--config",
                "c",
                "--state-prefix",
                "P/",
                "--out",
                "o",
            ][..],
            &[
                "bootstrap-worker-state",
                "--config",
                "c",
                "--state-prefix",
                "p/",
                "--out",
                "o",
                "--state",
                "s",
            ][..],
            &["check-mirror", "--config", "c", "--out", "o"][..],
            &["seal-once", "--config", "c", "--state-key-file", "k"][..],
            &[
                "bootstrap-worker-state",
                "--config",
                "c",
                "--state-prefix",
                "p/",
                "--out",
                "o",
                "--state-key-file",
                "k",
                "--state-key-file",
                "k",
            ][..],
            &["seal-once", "--config", "c", "--state-prefix", "p/"][..],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
    }

    /// m2: every failing authority and its reason is printed.
    #[test]
    fn insufficient_tokens_list_each_authority() {
        let e = PublishError::Tokens(TokenError::Insufficient {
            have: 1,
            need: 3,
            failures: vec![
                ("tsa-a".into(), AuthorityFailure::Timeout),
                (
                    "tsa-b".into(),
                    AuthorityFailure::Http(HttpError::Transport("refused".into())),
                ),
                ("tsa-c".into(), AuthorityFailure::Status(500)),
            ],
        });
        let lines = failure_lines(&e);
        assert_eq!(lines.len(), 4);
        assert!(
            lines[0].starts_with("error (Transient): tokens: 1 of the 3"),
            "{lines:?}"
        );
        assert_eq!(lines[1], "authority tsa-a: no token: timed out");
        assert_eq!(
            lines[2],
            "authority tsa-b: no token: http: transport: refused"
        );
        assert_eq!(lines[3], "authority tsa-c: no token: http status 500");
        assert_eq!(
            failure_lines(&PublishError::MirrorCorrupt("x".into())).len(),
            1
        );
    }
}
