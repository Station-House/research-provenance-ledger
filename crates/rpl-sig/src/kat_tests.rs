//! Known-answer tests against NIST ACVP vectors (`kat/*.txt`, extracted by `kat/extract.py` from
//! the ACVP-Server JSON files; each file names its source). They run against the backend traits,
//! so any backend is held to the same vectors, plus one composite key-generation check.

extern crate std;

use alloc::{string::String, vec::Vec};
use core::convert::Infallible;
use std::collections::BTreeMap;

use rand_core::{TryCryptoRng, TryRng};

use crate::backend::{
    ML_PK_LEN, ML_SIG_LEN, Ml, MlDsa87, Sha2_128f, Sha2_128s, Sha2_192s, Slh, SlhDsa, SlhParams,
};
use crate::{Algorithm, SigningKey};

type Record = BTreeMap<String, String>;

/// The `key = value` records of a vector file, one per test case.
fn records(text: &str) -> Vec<Record> {
    let mut out = Vec::new();
    let mut cur = Record::new();
    for line in text.lines().chain(core::iter::once("")) {
        if line.starts_with('#') {
            continue;
        }
        if line.trim().is_empty() {
            if !cur.is_empty() {
                out.push(core::mem::take(&mut cur));
            }
            continue;
        }
        let (k, v) = line.split_once('=').expect("key = value");
        cur.insert(k.trim().into(), v.trim().into());
    }
    assert!(!out.is_empty(), "no records");
    out
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn field(r: &Record, k: &str) -> Vec<u8> {
    hex(r.get(k).unwrap_or_else(|| panic!("missing {k}")))
}

fn id(r: &Record) -> String {
    std::format!("tgId {} tcId {}", r["tgId"], r["tcId"])
}

/// Hands out exactly the given bytes, then nothing: replays ACVP's `rnd` / `additionalRandomness`.
struct ReplayRng(Vec<u8>);

impl TryRng for ReplayRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unimplemented!("the backends only fill bytes")
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unimplemented!("the backends only fill bytes")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        assert!(
            dst.len() <= self.0.len(),
            "drew more randomness than replayed"
        );
        let rest = self.0.split_off(dst.len());
        dst.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}
impl TryCryptoRng for ReplayRng {}

#[test]
fn ml_dsa_87_keygen() {
    for r in records(include_str!("../kat/ml-dsa-87-keygen.txt")) {
        assert_eq!(r["parameterSet"], "ML-DSA-87");
        let seed: [u8; 32] = field(&r, "seed").try_into().unwrap();
        let (_, pk) = Ml::keygen(&seed);
        assert_eq!(pk.to_vec(), field(&r, "pk"), "{}", id(&r));
    }
}

#[test]
fn ml_dsa_87_siggen() {
    for r in records(include_str!("../kat/ml-dsa-87-siggen.txt")) {
        assert_eq!(r["parameterSet"], "ML-DSA-87");
        assert_eq!(
            (&*r["signatureInterface"], &*r["preHash"]),
            ("external", "pure")
        );
        let sk = field(&r, "sk");
        let (msg, ctx) = (field(&r, "message"), field(&r, "context"));
        let mut sig = [0u8; ML_SIG_LEN];
        if r["deterministic"] == "true" {
            Ml::kat_sign_expanded::<ReplayRng>(&sk, &msg, &ctx, None, &mut sig).unwrap();
        } else {
            let mut rng = ReplayRng(field(&r, "rnd"));
            Ml::kat_sign_expanded(&sk, &msg, &ctx, Some(&mut rng), &mut sig).unwrap();
            assert!(rng.0.is_empty(), "rnd not fully used");
        }
        assert_eq!(sig.to_vec(), field(&r, "signature"), "{}", id(&r));
        let pk: [u8; ML_PK_LEN] = field(&r, "pk").try_into().unwrap();
        assert!(Ml::verify(&pk, &msg, &ctx, &sig), "{}", id(&r));
    }
}

#[test]
fn ml_dsa_87_sigver() {
    let mut seen = (0, 0);
    for r in records(include_str!("../kat/ml-dsa-87-sigver.txt")) {
        assert_eq!(r["parameterSet"], "ML-DSA-87");
        assert_eq!(
            (&*r["signatureInterface"], &*r["preHash"]),
            ("external", "pure")
        );
        let pk: [u8; ML_PK_LEN] = field(&r, "pk").try_into().unwrap();
        let sig: [u8; ML_SIG_LEN] = field(&r, "signature").try_into().unwrap();
        let ok = Ml::verify(&pk, &field(&r, "message"), &field(&r, "context"), &sig);
        let expected = r["testPassed"] == "true";
        assert_eq!(ok, expected, "{} ({})", id(&r), r["reason"]);
        if expected {
            seen.0 += 1;
        } else {
            seen.1 += 1;
        }
    }
    assert!(seen.0 > 0 && seen.1 > 0);
}

fn slh_keygen<P: SlhParams>(r: &Record)
where
    Slh: SlhDsa<P>,
{
    let sk =
        <Slh as SlhDsa<P>>::keygen(&field(r, "skSeed"), &field(r, "skPrf"), &field(r, "pkSeed"))
            .unwrap();
    assert_eq!(
        <Slh as SlhDsa<P>>::secret_key(&sk).to_vec(),
        field(r, "sk"),
        "{}",
        id(r)
    );
    assert_eq!(
        <Slh as SlhDsa<P>>::public_key(&sk),
        field(r, "pk"),
        "{}",
        id(r)
    );
}

fn slh_siggen<P: SlhParams>(r: &Record)
where
    Slh: SlhDsa<P>,
{
    assert_eq!(
        (&*r["signatureInterface"], &*r["preHash"]),
        ("external", "pure")
    );
    let sk_bytes = field(r, "sk");
    let n = P::N;
    let sk =
        <Slh as SlhDsa<P>>::keygen(&sk_bytes[..n], &sk_bytes[n..2 * n], &sk_bytes[2 * n..3 * n])
            .unwrap();
    assert_eq!(
        <Slh as SlhDsa<P>>::secret_key(&sk).to_vec(),
        sk_bytes,
        "{}",
        id(r)
    );
    let (msg, ctx) = (field(r, "message"), field(r, "context"));
    let mut sig = alloc::vec![0u8; P::SIG_LEN];
    if r["deterministic"] == "true" {
        <Slh as SlhDsa<P>>::sign_deterministic(&sk, &msg, &ctx, &mut sig).unwrap();
    } else {
        let mut rng = ReplayRng(field(r, "additionalRandomness"));
        <Slh as SlhDsa<P>>::sign_hedged(&sk, &msg, &ctx, &mut rng, &mut sig).unwrap();
        assert!(rng.0.is_empty(), "additionalRandomness not fully used");
    }
    assert_eq!(sig, field(r, "signature"), "{}", id(r));
    assert!(
        <Slh as SlhDsa<P>>::verify(&field(r, "pk"), &msg, &ctx, &sig),
        "{}",
        id(r)
    );
}

fn slh_sigver<P: SlhParams>(r: &Record) -> bool
where
    Slh: SlhDsa<P>,
{
    assert_eq!(
        (&*r["signatureInterface"], &*r["preHash"]),
        ("external", "pure")
    );
    let ok = <Slh as SlhDsa<P>>::verify(
        &field(r, "pk"),
        &field(r, "message"),
        &field(r, "context"),
        &field(r, "signature"),
    );
    let expected = r["testPassed"] == "true";
    assert_eq!(ok, expected, "{} ({})", id(r), r["reason"]);
    expected
}

/// Runs `$f::<P>(record)` for the record's SLH-DSA parameter set.
macro_rules! by_set {
    ($f:ident, $r:expr) => {
        match &*$r["parameterSet"] {
            "SLH-DSA-SHA2-128s" => $f::<Sha2_128s>($r),
            "SLH-DSA-SHA2-192s" => $f::<Sha2_192s>($r),
            "SLH-DSA-SHA2-128f" => $f::<Sha2_128f>($r),
            other => panic!("unexpected parameter set {other}"),
        }
    };
}

const SETS: [&str; 3] = [
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-128f",
];

/// Counts the records per `(parameter set, tag)`, then checks that every set has every tag.
fn assert_coverage(seen: &[(String, &str)], tags: &[&str]) {
    for set in SETS {
        for tag in tags {
            assert!(
                seen.iter().any(|(s, t)| s == set && t == tag),
                "no {tag} vector for {set}"
            );
        }
    }
}

#[test]
fn slh_dsa_keygen() {
    let mut seen = Vec::new();
    for r in records(include_str!("../kat/slh-dsa-keygen.txt")) {
        by_set!(slh_keygen, &r);
        seen.push((r["parameterSet"].clone(), "keygen"));
    }
    for set in SETS {
        assert!(seen.iter().filter(|(s, _)| s == set).count() >= 2, "{set}");
    }
}

#[test]
fn slh_dsa_siggen() {
    let mut seen = Vec::new();
    for r in records(include_str!("../kat/slh-dsa-siggen.txt")) {
        by_set!(slh_siggen, &r);
        let set = r["parameterSet"].clone();
        let mode = if r["deterministic"] == "true" {
            "deterministic"
        } else {
            "hedged"
        };
        seen.push((set.clone(), mode));
        if r["context"].is_empty() {
            seen.push((set, "empty context"));
        }
    }
    assert_coverage(&seen, &["deterministic", "hedged", "empty context"]);
}

#[test]
fn slh_dsa_sigver() {
    let mut seen = Vec::new();
    for r in records(include_str!("../kat/slh-dsa-sigver.txt")) {
        let valid = by_set!(slh_sigver, &r);
        seen.push((
            r["parameterSet"].clone(),
            if valid { "valid" } else { "invalid" },
        ));
    }
    assert_coverage(&seen, &["valid", "invalid"]);
}

/// The composite public key from ACVP key-generation seeds is the concatenation of the two ACVP
/// public keys, and the secret key is `ξ ‖ sk_slh`.
#[test]
fn composite_keygen_from_acvp_seeds() {
    let ml = records(include_str!("../kat/ml-dsa-87-keygen.txt"));
    let slh = records(include_str!("../kat/slh-dsa-keygen.txt"));
    for alg in Algorithm::ALL {
        let set = match alg {
            Algorithm::MlDsa87SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Algorithm::MlDsa87SlhDsaSha2_192s => "SLH-DSA-SHA2-192s",
            Algorithm::MlDsa87SlhDsaSha2_128f => "SLH-DSA-SHA2-128f",
        };
        let s = slh.iter().find(|r| r["parameterSet"] == set).unwrap();
        let m = &ml[0];
        let xi: [u8; 32] = field(m, "seed").try_into().unwrap();
        let key = SigningKey::from_seeds(
            alg,
            &xi,
            &field(s, "skSeed"),
            &field(s, "skPrf"),
            &field(s, "pkSeed"),
        )
        .unwrap();
        let mut pk = field(m, "pk");
        pk.extend(field(s, "pk"));
        assert_eq!(key.public_key().as_bytes(), pk.as_slice(), "{alg:?}");
        let mut sk = xi.to_vec();
        sk.extend(field(s, "sk"));
        assert_eq!(key.to_bytes().as_slice(), sk.as_slice(), "{alg:?}");
    }
}
