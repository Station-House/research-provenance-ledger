//! Times key generation, signing and verification for each composite code: the median (and the
//! minimum and maximum) of `N` runs. Build it with `--release`; it runs natively and on
//! `wasm32-wasip1`.
//!
//! ```text
//! cargo run --release -p rpl-sig --example bench [N]
//! ```

use std::time::{Duration, Instant};

use rand::{SeedableRng, rngs::StdRng};
use rpl_sig::{Algorithm, SigningKey, verify};

/// A 1 KiB message and a short context; neither changes the timings much, as both schemes hash
/// the message once.
const MSG: [u8; 1024] = [0x42; 1024];
const CTX: &[u8] = b"bench";

fn time<T>(n: usize, mut f: impl FnMut() -> T) -> (Duration, Duration, Duration) {
    let mut runs: Vec<Duration> = (0..n)
        .map(|_| {
            let start = Instant::now();
            std::hint::black_box(f());
            start.elapsed()
        })
        .collect();
    runs.sort();
    (runs[0], runs[n / 2], runs[n - 1])
}

fn ms(d: Duration) -> String {
    format!("{:.2}", d.as_secs_f64() * 1e3)
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .map_or(25, |s| s.parse().expect("N must be a positive integer"));
    assert!(n > 0, "N must be a positive integer");
    let mut rng = StdRng::seed_from_u64(1);

    println!("median (min-max) of {n} runs, ms; 1 KiB message");
    println!();
    println!("| Code | Composite | keygen | sign (hedged) | verify |");
    println!("|---|---|---|---|---|");
    for alg in Algorithm::ALL {
        let mut seeds = StdRng::seed_from_u64(2);
        let keygen = time(n, || SigningKey::generate(alg, &mut seeds));
        let key = SigningKey::generate(alg, &mut rng);
        let sign = time(n, || key.sign(&MSG, CTX, &mut rng).unwrap());
        let sig = key.sign(&MSG, CTX, &mut rng).unwrap();
        let pk = key.public_key().as_bytes().to_vec();
        let check = time(n, || verify(alg, &pk, &MSG, CTX, &sig).unwrap());
        let name = match alg {
            Algorithm::MlDsa87SlhDsaSha2_128s => "ML-DSA-87 + SLH-DSA-SHA2-128s",
            Algorithm::MlDsa87SlhDsaSha2_192s => "ML-DSA-87 + SLH-DSA-SHA2-192s",
            Algorithm::MlDsa87SlhDsaSha2_128f => "ML-DSA-87 + SLH-DSA-SHA2-128f",
        };
        let cell = |(lo, mid, hi): (Duration, Duration, Duration)| {
            format!("{} ({}-{})", ms(mid), ms(lo), ms(hi))
        };
        println!(
            "| {} | {name} | {} | {} | {} |",
            alg.code(),
            cell(keygen),
            cell(sign),
            cell(check)
        );
    }
}
