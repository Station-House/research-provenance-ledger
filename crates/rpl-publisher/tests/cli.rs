//! The CLI's exit codes before any network request (M4, M5): a missing mirror directory is a
//! mirror error (exit 5) that creates nothing, for `check-mirror` and `seal-once`; options out of
//! range are a configuration error (exit 1), never a panic. The log URL points at a loopback
//! port nobody listens on, and no test here gets as far as using it.

#![cfg(feature = "native")]

mod common;

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    process::Output,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rpl-publisher-cli-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Writes a configuration with `mirror_dir` and `options` (TOML lines) into `dir`.
fn write_config(dir: &Path, mirror_dir: &str, options: &str) -> PathBuf {
    std::fs::write(dir.join("genesis.bin"), common::genesis().as_bytes()).unwrap();
    let mut toml = format!(
        "log_url = \"http://127.0.0.1:9\"\norigin = \"{}\"\ngenesis_file = \"genesis.bin\"\n\
         mirror_dir = \"{mirror_dir}\"\n\n[options]\n{options}\n",
        common::ORIGIN
    );
    for c in ["a", "b", "c", "d"] {
        write!(
            toml,
            "\n[[authority]]\nname = \"tsa-{c}\"\nurl = \"http://127.0.0.1:9/{c}\"\n"
        )
        .unwrap();
    }
    let path = dir.join("publisher.toml");
    std::fs::write(&path, toml).unwrap();
    path
}

fn cli(args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_rpl-publisher"))
        .args(args)
        .env("SEAL_TOKEN", "test-seal-token")
        .output()
        .unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn a_missing_mirror_directory_is_exit_5_and_creates_nothing() {
    let tmp = TempDir::new("missing");
    let config = write_config(&tmp.0, "no-such-mirror", "");
    for cmd in ["check-mirror", "seal-once"] {
        let out = cli(&[cmd, "--config", config.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(5), "{cmd}: {}", stderr(&out));
        assert!(stderr(&out).contains("mirror"), "{cmd}: {}", stderr(&out));
        assert!(!tmp.0.join("no-such-mirror").exists(), "{cmd} created it");
    }
    // An existing root without checkpoints/: check-mirror still refuses and creates nothing.
    std::fs::create_dir(tmp.0.join("empty")).unwrap();
    let config = write_config(&tmp.0, "empty", "");
    let out = cli(&["check-mirror", "--config", config.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(5), "{}", stderr(&out));
    assert!(!tmp.0.join("empty").join("checkpoints").exists());
}

#[test]
fn options_out_of_range_are_exit_1() {
    let tmp = TempDir::new("options");
    std::fs::create_dir(tmp.0.join("mirror")).unwrap();
    for options in [
        "tile_concurrency = 0",
        "tile_concurrency = 257",
        "http_timeout_ms = 0",
        "tsa_timeout_ms = 0",
        "poll_attempts = 0",
        "max_entry_size = 0",
        "max_entry_size = 65536",
    ] {
        let config = write_config(&tmp.0, "mirror", options);
        for cmd in ["check-mirror", "seal-once"] {
            let out = cli(&[cmd, "--config", config.to_str().unwrap()]);
            assert_eq!(
                out.status.code(),
                Some(1),
                "{cmd} {options}: {}",
                stderr(&out)
            );
            assert!(
                stderr(&out).contains("out of range"),
                "{cmd} {options}: {}",
                stderr(&out)
            );
        }
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=TEST-ONLY",
            "-c",
            "user.email=test-only@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", stderr(&out));
}

fn bootstrap(config: &Path, out: &Path, key: Option<&str>) -> Output {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_rpl-publisher"));
    cmd.args([
        "bootstrap-worker-state",
        "--config",
        config.to_str().unwrap(),
        "--state-prefix",
        "rpl-publisher/",
        "--out",
        out.to_str().unwrap(),
    ])
    .env_remove("STATE_HMAC_KEY");
    if let Some(k) = key {
        cmd.env("STATE_HMAC_KEY", k);
    }
    cmd.output().unwrap()
}

/// `bootstrap-worker-state` refuses, writing nothing, without a key, with a short one, and on a
/// clone that isn't clean; on a clean clone it checks the mirror against the log (unreachable
/// here: exit 2, nothing written).
#[test]
fn bootstrap_worker_state_needs_a_key_and_a_clean_clone() {
    let tmp = TempDir::new("bootstrap");
    let clone = tmp.0.join("clone");
    std::fs::create_dir_all(clone.join("checkpoints")).unwrap();
    let world = common::World::new();
    world.add_entries(3);
    let note = world.note_at(4);
    std::fs::write(clone.join("checkpoints").join(format!("{:020}", 4)), &note).unwrap();
    std::fs::write(clone.join("checkpoint"), &note).unwrap();
    git(&clone, &["init", "-q"]);
    git(&clone, &["add", "."]);
    git(&clone, &["commit", "-q", "-m", "TEST-ONLY mirror"]);
    let config = write_config(&tmp.0, "clone", "");
    let out = tmp.0.join("out");
    std::fs::create_dir(&out).unwrap();
    let key = "TEST-ONLY-state-key-0123456789abcdef";

    let r = bootstrap(&config, &out, None);
    assert_eq!(r.status.code(), Some(1), "{}", stderr(&r));
    assert!(stderr(&r).contains("STATE_HMAC_KEY"), "{}", stderr(&r));
    let r = bootstrap(&config, &out, Some("short"));
    assert_eq!(r.status.code(), Some(1), "{}", stderr(&r));

    std::fs::write(clone.join("stray"), b"x").unwrap();
    let r = bootstrap(&config, &out, Some(key));
    assert_eq!(r.status.code(), Some(1), "{}", stderr(&r));
    assert!(
        stderr(&r).contains("isn't a clean checkout"),
        "{}",
        stderr(&r)
    );
    std::fs::remove_file(clone.join("stray")).unwrap();

    let r = bootstrap(&config, &out, Some(key));
    assert_eq!(r.status.code(), Some(2), "{}", stderr(&r));
    assert_eq!(
        std::fs::read_dir(&out).unwrap().count(),
        0,
        "nothing written"
    );

    // A prefix the Worker would refuse.
    let r = cli(&[
        "bootstrap-worker-state",
        "--config",
        config.to_str().unwrap(),
        "--state-prefix",
        "Upper/",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(r.status.code(), Some(1), "{}", stderr(&r));
}
