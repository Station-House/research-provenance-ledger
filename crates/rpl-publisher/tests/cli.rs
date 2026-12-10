//! The CLI's exit codes before any network request (M4, M5): a missing mirror directory is a
//! mirror error (exit 5) that creates nothing, for `check-mirror` and `seal-once`; options out of
//! range are a configuration error (exit 1), never a panic. The log URL points at a loopback
//! port nobody listens on, and those tests never get as far as using it. One test (N4) runs a
//! whole `bootstrap-worker-state` against the offline test log served on loopback.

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
    write_config_at(dir, mirror_dir, options, "http://127.0.0.1:9")
}

/// [`write_config`] with the log at `log_url`.
fn write_config_at(dir: &Path, mirror_dir: &str, options: &str, log_url: &str) -> PathBuf {
    std::fs::write(dir.join("genesis.bin"), common::genesis().as_bytes()).unwrap();
    let mut toml = format!(
        "log_url = \"{log_url}\"\norigin = \"{}\"\ngenesis_file = \"genesis.bin\"\n\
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
    bootstrap_with(config, out, key, None)
}

/// `bootstrap-worker-state`, with `key` in the environment and `key_file` as
/// `--state-key-file`.
fn bootstrap_with(config: &Path, out: &Path, key: Option<&str>, key_file: Option<&Path>) -> Output {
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
    if let Some(f) = key_file {
        cmd.arg("--state-key-file").arg(f);
    }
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

/// The offline test log (`common::World`), sealed once into a `DirMirror` at `clone` (then made
/// a Git repository with one commit), served on loopback: `GET` only, one request per
/// connection, from its own thread (the world isn't `Send`). Stops when dropped.
struct LogServer {
    port: u16,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LogServer {
    fn start(clone: PathBuf) -> Self {
        use std::{
            io::{BufRead as _, BufReader, Write as _},
            sync::{Arc, atomic::AtomicBool, atomic::Ordering},
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let world = common::World::new();
            world.add_entries(3);
            {
                let mirror = rpl_publisher::DirMirror::open(&clone).unwrap();
                rt.block_on(common::run(&world, &common::config(&world), &mirror))
                    .unwrap();
            }
            let _ = std::fs::remove_file(clone.join(rpl_publisher::dir_mirror::LOCK_FILE));
            git(&clone, &["init", "-q"]);
            git(&clone, &["add", "."]);
            git(&clone, &["commit", "-q", "-m", "TEST-ONLY mirror"]);
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            tx.send(listener.local_addr().unwrap().port()).unwrap();
            for stream in listener.incoming() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                if reader.read_line(&mut first).is_err() {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) if line == "\r\n" => break,
                        Ok(_) => {}
                    }
                }
                let path = first.split(' ').nth(1).unwrap_or("/").to_owned();
                let resp = if first.starts_with("GET ") {
                    rt.block_on(rpl_publisher::Http::get(
                        &common::MockHttp(&world),
                        &format!("{}{path}", common::LOG_URL),
                        usize::MAX,
                    ))
                    .unwrap()
                } else {
                    common::status(405)
                };
                let head = format!(
                    "HTTP/1.1 {} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    resp.status,
                    resp.body.len()
                );
                let _ = stream
                    .write_all(head.as_bytes())
                    .and_then(|()| stream.write_all(&resp.body));
            }
        });
        Self {
            port: rx.recv().unwrap(),
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for LogServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// N4, F2, N2: a whole `bootstrap-worker-state` against a sealed mirror's clone writes the two
/// objects, which open under the Worker's key for their keys: the clone's `HEAD` with the head's
/// size, and the scan's state at the mirror's head. The key from `--state-key-file` (with a
/// trailing newline, as `openssl rand -hex 32 > file` writes it) and from the environment
/// (without) gives byte-identical objects. An ignored stray file in the clone is refused.
#[test]
fn bootstrap_worker_state_writes_objects_the_worker_opens() {
    use rpl_publisher::worker_state::{MIRROR_TIP, MirrorTip, SCAN_STATE, StateKey, open_object};
    let tmp = TempDir::new("bootstrap-ok");
    let clone = tmp.0.join("clone");
    std::fs::create_dir(&clone).unwrap();
    let server = LogServer::start(clone.clone());
    let config = write_config_at(
        &tmp.0,
        "clone",
        "",
        &format!("http://127.0.0.1:{}", server.port),
    );
    let key = "TEST-ONLY-state-key-0123456789abcdef";
    let key_file = tmp.0.join("state.key");
    std::fs::write(&key_file, format!("{key}\n")).unwrap();

    // An ignored stray file in checkpoints/: not a clean checkout.
    std::fs::write(clone.join(".gitignore"), "*.tmp\n").unwrap();
    git(&clone, &["add", ".gitignore"]);
    git(&clone, &["commit", "-q", "-m", "TEST-ONLY ignore"]);
    std::fs::write(clone.join("checkpoints").join("stray.tmp"), b"x").unwrap();
    let out_a = tmp.0.join("out-a");
    std::fs::create_dir(&out_a).unwrap();
    let r = bootstrap_with(&config, &out_a, Some(key), Some(&key_file));
    assert_eq!(r.status.code(), Some(1), "{}", stderr(&r));
    assert!(
        stderr(&r).contains("isn't a clean checkout"),
        "{}",
        stderr(&r)
    );
    std::fs::remove_file(clone.join("checkpoints").join("stray.tmp")).unwrap();

    // The file wins over the environment (here a wrong key there).
    let r = bootstrap_with(
        &config,
        &out_a,
        Some("TEST-ONLY-a-different-key-0123456789ab"),
        Some(&key_file),
    );
    assert_eq!(r.status.code(), Some(0), "{}", stderr(&r));
    let out_b = tmp.0.join("out-b");
    std::fs::create_dir(&out_b).unwrap();
    let r = bootstrap_with(&config, &out_b, Some(key), None);
    assert_eq!(r.status.code(), Some(0), "{}", stderr(&r));
    for name in [MIRROR_TIP, SCAN_STATE] {
        assert_eq!(
            std::fs::read(out_a.join(name)).unwrap(),
            std::fs::read(out_b.join(name)).unwrap(),
            "{name}: the same key either way"
        );
    }

    let state_key = StateKey::new(key.as_bytes()).unwrap();
    let head = std::process::Command::new("git")
        .arg("-C")
        .arg(&clone)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let head = String::from_utf8(head.stdout).unwrap().trim().to_owned();
    let tip = MirrorTip::from_bytes(
        open_object(
            &state_key,
            &format!("rpl-publisher/{MIRROR_TIP}"),
            &std::fs::read(out_a.join(MIRROR_TIP)).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let mirrored = std::fs::read(clone.join("checkpoint")).unwrap();
    let head_size = rpl_publisher::mirror::note_checkpoint(&mirrored)
        .unwrap()
        .size;
    assert_eq!(
        tip,
        MirrorTip {
            commit: head,
            head_size: Some(head_size)
        }
    );
    let scan = rpl_tlog::SealScanState::from_bytes(
        open_object(
            &state_key,
            &format!("rpl-publisher/{SCAN_STATE}"),
            &std::fs::read(out_a.join(SCAN_STATE)).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(scan.head().size, head_size);
    assert_eq!(scan.counted_at().len(), 1, "the one seal");
    // Under another prefix, the objects don't open.
    assert!(
        open_object(
            &state_key,
            &format!("other/{MIRROR_TIP}"),
            &std::fs::read(out_a.join(MIRROR_TIP)).unwrap()
        )
        .is_err()
    );
    drop(server);
}

/// F2: a key file over 4096 bytes is the wrong file, and a missing one is an error; neither
/// falls back to the environment. Exit 1 before any request.
#[test]
fn a_bad_key_file_is_exit_1() {
    let tmp = TempDir::new("key-file");
    std::fs::create_dir(tmp.0.join("clone")).unwrap();
    let config = write_config(&tmp.0, "clone", "");
    let out = tmp.0.join("out");
    std::fs::create_dir(&out).unwrap();
    let key = "TEST-ONLY-state-key-0123456789abcdef";
    let big = tmp.0.join("big.key");
    std::fs::write(&big, vec![b'k'; 4097]).unwrap();
    let r = bootstrap_with(&config, &out, Some(key), Some(&big));
    assert_eq!(r.status.code(), Some(1), "{}", stderr(&r));
    assert!(stderr(&r).contains("longer than 4096"), "{}", stderr(&r));
    let r = bootstrap_with(&config, &out, Some(key), Some(&tmp.0.join("missing.key")));
    assert_eq!(r.status.code(), Some(1), "{}", stderr(&r));
    assert!(stderr(&r).contains("--state-key-file"), "{}", stderr(&r));
    // A file whose key is short once its newline is dropped.
    let short = tmp.0.join("short.key");
    std::fs::write(&short, format!("{}\n", "k".repeat(31))).unwrap();
    let r = bootstrap_with(&config, &out, Some(key), Some(&short));
    assert_eq!(r.status.code(), Some(1), "{}", stderr(&r));
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
}
