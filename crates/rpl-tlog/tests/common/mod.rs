//! Shared test fixture: a log with a composite key bound to a genesis, and `subtree/v1` (ML-DSA-44)
//! witnesses, all from fixed seeds.
//!
//! Every log signature binds its genesis's pin, and the pin covers `k`, so the fixture keeps one
//! genesis (and one signer) per `k`: `k = 0` is a genesis with no witnesses, any other `k` lists
//! all `n` witnesses.

#![allow(dead_code)]

pub mod tsa;

use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use ml_dsa::{B32, ExpandedSigningKey, MlDsa44};
use rand::{SeedableRng, rngs::StdRng};
use rpl_tlog::{
    BootstrapPhase, Checkpoint, CosignedCheckpoint, Genesis, GenesisParams, GenesisWitness,
    KeyName, LogSigner, SignatureKind, TimestampAuthority, WitnessAlg, WitnessPolicy,
    memlog::MemLog,
    rpl_sig::{Algorithm, SigningKey},
};
use signed_note::{Note, NoteSignature};
use tlog_checkpoint::{CheckpointSigner, CheckpointText};
use tlog_cosignature::SubtreeV1CheckpointSigner;

pub const ORIGIN: &str = "example.org/rpl-test-log";
pub const OTHER_ORIGIN: &str = "other.example/log";

/// Code 1, the log's production algorithm (about 65 to 80 ms per signature).
pub const CODE1: Algorithm = Algorithm::MlDsa87SlhDsaSha2_128s;
/// Code 3, fast signing for bulk tests (about 4 ms per signature).
pub const CODE3: Algorithm = Algorithm::MlDsa87SlhDsaSha2_128f;

/// A composite signing key from fixed seeds derived from `seed`.
pub fn composite_key(alg: Algorithm, seed: u8) -> SigningKey {
    let n = alg.slh_dsa_n();
    SigningKey::from_seeds(
        alg,
        &[seed; 32],
        &vec![seed ^ 0x11; n],
        &vec![seed ^ 0x22; n],
        &vec![seed ^ 0x33; n],
    )
    .unwrap()
}

/// An ML-DSA-44 key from a fixed seed.
pub fn mldsa44_key(seed: u8) -> ExpandedSigningKey<MlDsa44> {
    ExpandedSigningKey::<MlDsa44>::from_seed(&B32::from([seed; 32]))
}

/// The raw encoded ML-DSA-44 public key.
pub fn mldsa44_public(key: &ExpandedSigningKey<MlDsa44>) -> Vec<u8> {
    key.verifying_key().encode().as_slice().to_vec()
}

pub fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

pub fn log_of(origin: &str, entries: &[u8]) -> MemLog {
    let mut log = MemLog::new(origin);
    for e in entries {
        log.append(&[*e]);
    }
    log
}

pub fn text_of(cp: &Checkpoint) -> CheckpointText {
    CheckpointText::new(&cp.origin, cp.size, cp.root, &[]).unwrap()
}

/// Three timestamp authorities, `k_tsa = 3` (the SPEC minimum).
pub fn tsas() -> Vec<TimestampAuthority> {
    (0..3u8)
        .map(|i| TimestampAuthority {
            name: format!("tsa-{i}.example"),
            pins: vec![[0x70 + i; 32]],
        })
        .collect()
}

pub struct Bound {
    pub genesis: Genesis,
    pub signer: LogSigner<StdRng>,
}

pub struct TestKeys {
    pub origin: String,
    pub alg: Algorithm,
    seed: u8,
    pub witnesses: Vec<SubtreeV1CheckpointSigner>,
    pub witness_keys: Vec<ExpandedSigningKey<MlDsa44>>,
    pub witness_names: Vec<KeyName>,
    bound: RefCell<BTreeMap<usize, Rc<Bound>>>,
}

impl TestKeys {
    /// A log keyed with code 3 (bulk tests) and `n` witnesses.
    pub fn new(origin: &str, n: usize, seed_base: u8) -> Self {
        Self::with_alg(origin, n, seed_base, CODE3)
    }

    /// A log keyed with `alg` and `n` witnesses.
    pub fn with_alg(origin: &str, n: usize, seed_base: u8, alg: Algorithm) -> Self {
        let mut witnesses = Vec::with_capacity(n);
        let mut witness_keys = Vec::with_capacity(n);
        let mut witness_names = Vec::with_capacity(n);
        for i in 0..n {
            let name = KeyName::new(format!("w{i}.example")).unwrap();
            let sk = mldsa44_key(seed_base.wrapping_add(10 + u8::try_from(i).unwrap()));
            witnesses.push(SubtreeV1CheckpointSigner::new(name.clone(), sk.clone()));
            witness_keys.push(sk);
            witness_names.push(name);
        }
        Self {
            origin: origin.to_owned(),
            alg,
            seed: seed_base,
            witnesses,
            witness_keys,
            witness_names,
            bound: RefCell::new(BTreeMap::new()),
        }
    }

    pub fn log_key(&self) -> SigningKey {
        composite_key(self.alg, self.seed)
    }

    /// The genesis parameters for `k`: `k = 0` is the timestamp-authority phase with three
    /// authorities and no witnesses; any other `k` is the witnessed phase with all `n` witnesses.
    pub fn params(&self, k: usize) -> GenesisParams {
        let witnesses = if k == 0 {
            Vec::new()
        } else {
            self.witness_names
                .iter()
                .zip(&self.witness_keys)
                .map(|(name, sk)| GenesisWitness {
                    name: name.as_str().to_owned(),
                    alg: WitnessAlg::SubtreeV1MlDsa44,
                    key: mldsa44_public(sk),
                })
                .collect()
        };
        GenesisParams {
            origin: self.origin.clone(),
            log_keys: vec![self.log_key().public_key().clone()],
            witnesses,
            k: u16::try_from(k).unwrap(),
            timestamp_authorities: if k == 0 { tsas() } else { Vec::new() },
            k_tsa: if k == 0 { 3 } else { 0 },
            bootstrap: if k == 0 {
                BootstrapPhase::TimestampAuthority
            } else {
                BootstrapPhase::Witnessed
            },
        }
    }

    pub fn bound(&self, k: usize) -> Rc<Bound> {
        self.bound
            .borrow_mut()
            .entry(k)
            .or_insert_with(|| {
                let genesis = Genesis::new(self.params(k)).unwrap();
                let signer =
                    LogSigner::new(&genesis, self.log_key(), rng(u64::from(self.seed))).unwrap();
                Rc::new(Bound { genesis, signer })
            })
            .clone()
    }

    pub fn genesis(&self, k: usize) -> Genesis {
        self.bound(k).genesis.clone()
    }

    pub fn policy(&self, k: usize) -> WitnessPolicy {
        WitnessPolicy::from_genesis(&self.bound(k).genesis).unwrap()
    }

    pub fn policy_v1(&self) -> WitnessPolicy {
        self.policy(0)
    }

    /// The log's kind-1 signature line over `text`, under the genesis for `k`.
    pub fn log_sig(&self, k: usize, text: &CheckpointText) -> NoteSignature {
        self.bound(k)
            .signer
            .sign_line(SignatureKind::Checkpoint, &text.to_bytes())
            .unwrap()
    }

    /// The note for `cp` under the genesis for `k`, signed by the log and cosigned by
    /// `cosigners` at `time_ms`.
    pub fn note(&self, k: usize, cp: &Checkpoint, cosigners: &[usize], time_ms: u64) -> Vec<u8> {
        let text = text_of(cp);
        let mut sigs = vec![self.log_sig(k, &text)];
        for &i in cosigners {
            sigs.push(self.witnesses[i].sign(time_ms, &text).unwrap());
        }
        Note::new(&text.to_bytes(), &sigs).unwrap().to_bytes()
    }

    /// `cp` signed by the log alone, opened under the `k = 0` genesis.
    pub fn issued(&self, cp: &Checkpoint) -> CosignedCheckpoint {
        self.policy_v1().open(&self.note(0, cp, &[], 0)).unwrap()
    }

    /// `cp` cosigned by `cosigners` at `time_ms`, opened under the genesis with
    /// `k = cosigners.len()`.
    pub fn cosigned(
        &self,
        cp: &Checkpoint,
        cosigners: &[usize],
        time_ms: u64,
    ) -> CosignedCheckpoint {
        let k = cosigners.len();
        self.policy(k)
            .open(&self.note(k, cp, cosigners, time_ms))
            .unwrap()
    }
}

/// Compares `got` with the vector file `tests/vectors/<name>`, or rewrites it when
/// `RPL_REGEN_VECTORS=1`.
pub fn check_vector(name: &str, got: &str) {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name);
    if std::env::var("RPL_REGEN_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        got, want,
        "{name} differs; regenerate with RPL_REGEN_VECTORS=1 if intended"
    );
}
