//! Times key generation, loading a key from its bytes, signing and verification for each
//! composite code: the median (and the minimum and maximum) of `N` runs, after `N / 5 + 1` warm-up
//! runs. Build it with `--release`; it runs natively and on `wasm32-wasip1`.
//!
//! ```text
//! cargo run --release -p rpl-sig --example bench [N]
//! ```
//!
//! - `generate`: both key generations from fresh seeds.
//! - `from_bytes`: loading a secret key, which rederives both halves and checks `PK.root`.
//! - `sign`: hedged signing, including the verify-after-sign fault check.
//! - `verify`: over `N` distinct messages and signatures, so no one signature stays hot.

use std::hint::black_box;
use std::time::{Duration, Instant};

use rand::{SeedableRng, rngs::StdRng};
use rpl_sig::{Algorithm, SigningKey, verify};

/// A 1 KiB message. ML-DSA hashes the message once and SLH-DSA twice (`PRF_msg`, `H_msg`), so at
/// this size the message length barely matters; multi-MiB messages would add hashing time.
const MSG_LEN: usize = 1024;
const CTX: &[u8] = b"bench";

type Stats = (Duration, Duration, Duration);

/// Runs `f(i)` for `i` in `0..n / 5 + 1` untimed (warm-up), then for `i` in `0..n` timed.
fn time<T>(n: usize, mut f: impl FnMut(usize) -> T) -> Stats {
    for i in 0..=n / 5 {
        black_box(f(i));
    }
    let mut runs: Vec<Duration> = (0..n)
        .map(|i| {
            let start = Instant::now();
            black_box(f(black_box(i)));
            start.elapsed()
        })
        .collect();
    runs.sort();
    (runs[0], runs[n / 2], runs[n - 1])
}

fn cell((lo, mid, hi): Stats) -> String {
    let ms = |d: Duration| format!("{:.2}", d.as_secs_f64() * 1e3);
    format!("{} ({}-{})", ms(mid), ms(lo), ms(hi))
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .map_or(25, |s| s.parse().expect("N must be a positive integer"));
    assert!(n > 0, "N must be a positive integer");
    let mut rng = StdRng::seed_from_u64(1);

    println!("median (min-max) of {n} runs after warm-up, ms; 1 KiB messages");
    println!();
    println!("| Code | Composite | generate | from_bytes | sign (hedged, checked) | verify |");
    println!("|---|---|---|---|---|---|");
    for alg in Algorithm::ALL {
        let mut seeds = StdRng::seed_from_u64(2);
        let generate = time(n, |_| SigningKey::generate(alg, &mut seeds));
        let key = SigningKey::generate(alg, &mut rng);
        let sk = key.to_bytes();
        let load = time(n, |_| SigningKey::from_bytes(alg, black_box(&sk)).unwrap());

        let msgs: Vec<Vec<u8>> = (0..n)
            .map(|i| {
                let mut m = vec![0x42; MSG_LEN];
                m[..8].copy_from_slice(&(i as u64).to_le_bytes());
                m
            })
            .collect();
        let signing = time(n, |i| key.sign(&msgs[i % n], CTX, &mut rng).unwrap());
        let sigs: Vec<Vec<u8>> = msgs
            .iter()
            .map(|m| key.sign(m, CTX, &mut rng).unwrap())
            .collect();
        let pk = key.public_key().as_bytes().to_vec();
        let check = time(n, |i| {
            let i = i % n;
            verify(
                alg,
                black_box(&pk),
                black_box(&msgs[i]),
                CTX,
                black_box(&sigs[i]),
            )
            .unwrap();
        });

        let name = match alg {
            Algorithm::MlDsa87SlhDsaSha2_128s => "ML-DSA-87 + SLH-DSA-SHA2-128s",
            Algorithm::MlDsa87SlhDsaSha2_192s => "ML-DSA-87 + SLH-DSA-SHA2-192s",
            Algorithm::MlDsa87SlhDsaSha2_128f => "ML-DSA-87 + SLH-DSA-SHA2-128f",
        };
        println!(
            "| {} | {name} | {} | {} | {} | {} |",
            alg.code(),
            cell(generate),
            cell(load),
            cell(signing),
            cell(check)
        );
    }
}
