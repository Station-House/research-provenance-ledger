//! `rpl-publisher`: the seal publisher's native CLI (the `native` feature).
//!
//! ```text
//! rpl-publisher seal-once --config <file.toml> [--state <file>]
//! rpl-publisher check-mirror --config <file.toml>
//! ```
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
    TokenError, check_mirror,
    native::{ReqwestHttp, TokioClock},
    seal_once, seal_once_with_state,
};
use serde::Deserialize;

const USAGE: &str = "usage:
  rpl-publisher seal-once --config <file.toml> [--state <file>]
  rpl-publisher check-mirror --config <file.toml>";

/// The configuration file (TOML). Relative paths are relative to the file's directory.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    /// The log's base URL (`https://`, or `http://` to a loopback host).
    log_url: String,
    /// The log's origin; must be the genesis's.
    origin: String,
    /// The genesis entry's bytes (format 2).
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
}

fn parse_args(args: &[String]) -> Result<(Command, PathBuf), String> {
    let (cmd, mut rest) = args.split_first().ok_or("no command")?;
    let seal_once = match cmd.as_str() {
        "seal-once" => true,
        "check-mirror" => false,
        other => return Err(format!("unknown command {other:?}")),
    };
    let (mut config, mut state) = (None, None);
    while let [flag, value, more @ ..] = rest {
        let slot = match flag.as_str() {
            "--config" => &mut config,
            "--state" if seal_once => &mut state,
            other => return Err(format!("unexpected argument {other:?}")),
        };
        if slot.replace(PathBuf::from(value)).is_some() {
            return Err(format!("{flag} given twice"));
        }
        rest = more;
    }
    if !rest.is_empty() {
        return Err(format!("{} needs a value", rest[0]));
    }
    let config = config.ok_or("expected --config <file.toml>")?;
    let cmd = if seal_once {
        Command::SealOnce(state)
    } else {
        Command::CheckMirror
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
