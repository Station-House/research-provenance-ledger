//! `rpl-verify`: the relying party's verifier CLI.
//!
//! ```text
//! rpl-verify assessments --config <file.toml> --assessments <file.json> [--assessments <file.json> ...]
//!     [--context <context>] [--writer <writer>]
//!     [--revealed-at <time> | --revealed-at <incident>=<time> ...]
//!     [--clock-skew-ms <ms>] [--p-mmd-ms <ms>] [--reveal-margin-ms <ms>] [--json]
//! ```
//!
//! The configuration file is `rpl-publisher check-mirror`'s (`rpl_publisher::file_config`), with
//! `mirror_dir` a clean clone of the checkpoint mirror. Exit codes: 0 every check passed; 1 usage,
//! configuration or input error; 2 transient (the network, a tile that doesn't authenticate); 3 a
//! check failed, a malformed record is in the log, or the log and mirror didn't verify (a scan
//! alarm, a fork, a mirror that doesn't verify: no verdict is given); 4 nothing failed, but
//! something is pending or not proven, or the log holds a record this build can't read. See the
//! crate's README.

use std::{collections::BTreeMap, path::PathBuf, process::ExitCode, time::Duration};

use rpl_publisher::{
    DirMirror, ErrorClass,
    file_config::{Loaded, load},
    native::{ReqwestHttp, TokioClock},
};
use rpl_tlog::record::{valid_context, valid_incident, valid_writer};
use rpl_verify::{
    input::{group, parse},
    text::render,
    time::{UnixMillis, parse_rfc3339},
    verify::{
        DEFAULT_CLOCK_SKEW_MS, DEFAULT_CONTEXT, DEFAULT_P_MMD_MS, DEFAULT_REVEAL_MARGIN_MS,
        DEFAULT_WRITER, Params, VerifyError, verify,
    },
};

const USAGE: &str = "usage:
  rpl-verify assessments --config <file.toml> --assessments <file.json> [--assessments <file.json> ...]
      [--context <context>] [--writer <writer>]
      [--revealed-at <time> | --revealed-at <incident>=<time> ...]
      [--clock-skew-ms <ms>] [--p-mmd-ms <ms>] [--reveal-margin-ms <ms>] [--json]";

/// The arguments of `assessments`.
#[derive(Debug, PartialEq, Eq)]
struct Args {
    config: PathBuf,
    inputs: Vec<PathBuf>,
    context: String,
    writer: String,
    revealed_at: Option<UnixMillis>,
    revealed_at_by_incident: BTreeMap<String, UnixMillis>,
    clock_skew_ms: u64,
    p_mmd_ms: u64,
    reveal_margin_ms: u64,
    json: bool,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let (cmd, mut rest) = args.split_first().ok_or("no command")?;
    if cmd != "assessments" {
        return Err(format!("unknown command {cmd:?}"));
    }
    let (mut config, mut context, mut writer) = (None, None, None);
    let (mut skew, mut p_mmd, mut margin) = (None, None, None);
    let mut inputs = Vec::new();
    let mut revealed_at = None;
    let mut by_incident = BTreeMap::new();
    let mut json = false;
    while let [flag, more @ ..] = rest {
        if flag == "--json" {
            if json {
                return Err("--json given twice".into());
            }
            json = true;
            rest = more;
            continue;
        }
        let [value, more @ ..] = more else {
            return Err(format!("{flag} needs a value"));
        };
        let once = |slot: &mut Option<String>| {
            if slot.replace(value.clone()).is_some() {
                Err(format!("{flag} given twice"))
            } else {
                Ok(())
            }
        };
        match flag.as_str() {
            "--config" => once(&mut config)?,
            "--context" => once(&mut context)?,
            "--writer" => once(&mut writer)?,
            "--clock-skew-ms" => once(&mut skew)?,
            "--p-mmd-ms" => once(&mut p_mmd)?,
            "--reveal-margin-ms" => once(&mut margin)?,
            "--assessments" => inputs.push(PathBuf::from(value)),
            "--revealed-at" => {
                if let Some((incident, time)) = value.split_once('=') {
                    if !valid_incident(incident) {
                        return Err(format!("--revealed-at: {incident:?} isn't an incident id"));
                    }
                    let t = parse_rfc3339(time)
                        .ok_or_else(|| format!("--revealed-at: {time:?} isn't an RFC 3339 time"))?;
                    if by_incident.insert(incident.to_owned(), t).is_some() {
                        return Err(format!("--revealed-at given twice for {incident}"));
                    }
                } else {
                    let t = parse_rfc3339(value).ok_or_else(|| {
                        format!("--revealed-at: {value:?} isn't an RFC 3339 time")
                    })?;
                    if revealed_at.replace(t).is_some() {
                        return Err("--revealed-at <time> given twice".into());
                    }
                }
            }
            other => return Err(format!("unexpected argument {other:?}")),
        }
        rest = more;
    }
    let context = context.unwrap_or_else(|| DEFAULT_CONTEXT.into());
    if !valid_context(&context) {
        return Err(format!(
            "--context: {context:?} isn't a valid record context"
        ));
    }
    let writer = writer.unwrap_or_else(|| DEFAULT_WRITER.into());
    if !valid_writer(&writer) {
        return Err(format!("--writer: {writer:?} isn't a valid record writer"));
    }
    let ms = |flag: &str, v: Option<String>, default: u64| -> Result<u64, String> {
        v.map_or(Ok(default), |s| {
            s.parse()
                .map_err(|_| format!("{flag}: {s:?} isn't a whole number of ms"))
        })
    };
    let clock_skew_ms = ms("--clock-skew-ms", skew, DEFAULT_CLOCK_SKEW_MS)?;
    let p_mmd_ms = ms("--p-mmd-ms", p_mmd, DEFAULT_P_MMD_MS)?;
    let reveal_margin_ms = ms("--reveal-margin-ms", margin, DEFAULT_REVEAL_MARGIN_MS)?;
    if inputs.is_empty() {
        return Err("expected --assessments <file.json>".into());
    }
    Ok(Args {
        config: PathBuf::from(config.ok_or("expected --config <file.toml>")?),
        inputs,
        context,
        writer,
        revealed_at,
        revealed_at_by_incident: by_incident,
        clock_skew_ms,
        p_mmd_ms,
        reveal_margin_ms,
        json,
    })
}

fn usage_error(e: &str) -> ExitCode {
    eprintln!("{e}");
    ExitCode::from(1)
}

/// The exit code for an error reading or verifying the log and the mirror: 1 configuration, 2
/// transient, 3 anything else (no verdict on a log or mirror that doesn't verify).
fn log_exit(class: ErrorClass) -> u8 {
    match class {
        ErrorClass::Config => 1,
        ErrorClass::Transient => 2,
        _ => 3,
    }
}

async fn run(args: Args, loaded: Loaded) -> ExitCode {
    let mut parsed = Vec::with_capacity(args.inputs.len());
    for path in &args.inputs {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => return usage_error(&format!("{}: {e}", path.display())),
        };
        match parse(&bytes, &path.display().to_string()) {
            Ok(p) => parsed.push(p),
            Err(e) => return usage_error(&e.to_string()),
        }
    }
    let incidents = match group(parsed) {
        Ok(i) if i.is_empty() => return usage_error("no revealed assessments in the input"),
        Ok(i) => i,
        Err(e) => return usage_error(&e.to_string()),
    };
    for incident in args.revealed_at_by_incident.keys() {
        if !incidents.iter().any(|i| &i.incident == incident) {
            return usage_error(&format!(
                "--revealed-at: no incident {incident} in the input"
            ));
        }
    }
    let Loaded {
        log,
        options,
        mirror_dir,
        ..
    } = loaded;
    let http = match ReqwestHttp::new(Duration::from_millis(options.http_timeout_ms)) {
        Ok(h) => h,
        Err(e) => return usage_error(&format!("http client: {e}")),
    };
    // Reads only: a missing mirror is an error, never "0 entries".
    let mirror = match DirMirror::open_existing(&mirror_dir) {
        Ok(m) => m,
        Err(e) => return usage_error(&format!("mirror: {e}")),
    };
    let params = Params {
        context: args.context,
        writer: args.writer,
        clock_skew_ms: args.clock_skew_ms,
        revealed_at: args.revealed_at,
        revealed_at_by_incident: args.revealed_at_by_incident,
        p_mmd_ms: args.p_mmd_ms,
        reveal_margin_ms: args.reveal_margin_ms,
    };
    match verify(
        &log,
        &options,
        &http,
        &mirror,
        &TokioClock,
        &incidents,
        &params,
    )
    .await
    {
        Ok(report) => {
            if args.json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => return usage_error(&format!("report: {e}")),
                }
            } else {
                print!("{}", render(&report));
            }
            ExitCode::from(report.exit_code)
        }
        Err(VerifyError::Input(e)) => usage_error(&e),
        Err(VerifyError::Log(e)) => {
            eprintln!(
                "no verdict: the log and the mirror didn't verify ({:?}): {e}",
                e.class()
            );
            ExitCode::from(log_exit(e.class()))
        }
    }
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&raw) {
        Ok(a) => a,
        Err(e) => return usage_error(&format!("{e}\n{USAGE}")),
    };
    let loaded = match load(&args.config) {
        Ok(l) => l,
        Err(e) => return usage_error(&format!("configuration: {e}")),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return usage_error(&format!("runtime: {e}")),
    };
    runtime.block_on(run(args, loaded))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Result<Args, String> {
        parse_args(&a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "one table of cases")]
    fn arguments() {
        let a = args(&[
            "assessments",
            "--config",
            "c.toml",
            "--assessments",
            "a.json",
        ])
        .unwrap();
        assert_eq!(a.config, PathBuf::from("c.toml"));
        assert_eq!(a.inputs, vec![PathBuf::from("a.json")]);
        assert_eq!(a.context, DEFAULT_CONTEXT);
        assert_eq!(a.writer, DEFAULT_WRITER);
        assert_eq!(a.clock_skew_ms, 2000);
        assert_eq!(a.p_mmd_ms, 3_600_000);
        assert_eq!(a.reveal_margin_ms, 300_000);
        assert_eq!(a.revealed_at, None);
        assert!(!a.json);
        let a = args(&[
            "assessments",
            "--json",
            "--assessments",
            "a.json",
            "--assessments",
            "b.json",
            "--config",
            "c.toml",
            "--context",
            "example/ctx",
            "--writer",
            "w",
            "--clock-skew-ms",
            "0",
            "--p-mmd-ms",
            "60000",
            "--reveal-margin-ms",
            "1",
            "--revealed-at",
            "2026-12-10T00:00:00Z",
            "--revealed-at",
            "example-incident=2026-12-10T00:00:01.5Z",
        ])
        .unwrap();
        assert!(a.json);
        assert_eq!(a.inputs.len(), 2);
        assert_eq!(a.context, "example/ctx");
        assert_eq!(a.writer, "w");
        assert_eq!(a.clock_skew_ms, 0);
        assert_eq!((a.p_mmd_ms, a.reveal_margin_ms), (60_000, 1));
        assert_eq!(a.revealed_at, Some(1_796_860_800_000));
        assert_eq!(
            a.revealed_at_by_incident.get("example-incident"),
            Some(&1_796_860_801_500)
        );
        for bad in [
            &[][..],
            &["verify"][..],
            &["assessments", "--config", "c"][..],
            &["assessments", "--assessments", "a"][..],
            &["assessments", "--config", "c", "--assessments"][..],
            &[
                "assessments",
                "--config",
                "c",
                "--config",
                "d",
                "--assessments",
                "a",
            ][..],
            &[
                "assessments",
                "--config",
                "c",
                "--assessments",
                "a",
                "--json",
                "--json",
            ][..],
            &[
                "assessments",
                "--config",
                "c",
                "--assessments",
                "a",
                "--bogus",
                "x",
            ][..],
            &[
                "assessments",
                "--config",
                "c",
                "--assessments",
                "a",
                "--context",
                "Bad",
            ][..],
            &[
                "assessments",
                "--config",
                "c",
                "--assessments",
                "a",
                "--writer",
                "-w",
            ][..],
            &[
                "assessments",
                "--config",
                "c",
                "--assessments",
                "a",
                "--clock-skew-ms",
                "-1",
            ][..],
            &[
                "assessments",
                "--config",
                "c",
                "--assessments",
                "a",
                "--p-mmd-ms",
                "1h",
            ][..],
            &[
                "assessments",
                "--config",
                "c",
                "--assessments",
                "a",
                "--reveal-margin-ms",
                "1",
                "--reveal-margin-ms",
                "2",
            ][..],
            &[
                "assessments",
                "--config",
                "c",
                "--assessments",
                "a",
                "--revealed-at",
                "yesterday",
            ][..],
            &[
                "assessments",
                "--config",
                "c",
                "--assessments",
                "a",
                "--revealed-at",
                "Bad=2026-12-10T00:00:00Z",
            ][..],
            &[
                "assessments",
                "--config",
                "c",
                "--assessments",
                "a",
                "--revealed-at",
                "x=2026-12-10T00:00:00Z",
                "--revealed-at",
                "x=2026-12-10T00:00:00Z",
            ][..],
            &[
                "assessments",
                "--config",
                "c",
                "--assessments",
                "a",
                "--revealed-at",
                "2026-12-10T00:00:00Z",
                "--revealed-at",
                "2026-12-10T00:00:00Z",
            ][..],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn log_errors_map_to_exit_codes() {
        assert_eq!(log_exit(ErrorClass::Config), 1);
        assert_eq!(log_exit(ErrorClass::Transient), 2);
        assert_eq!(log_exit(ErrorClass::Safety), 3);
        assert_eq!(log_exit(ErrorClass::Mirror), 3);
        assert_eq!(log_exit(ErrorClass::Refused), 3);
    }
}
