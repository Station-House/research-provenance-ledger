//! Conformance of `tlog_core`'s Merkle proofs to the Lean model (`lean/ProvenanceLedger/Merkle.lean`).
//!
//! `tests/vectors/merkle.txt` is written by `lake exe merkle-vectors` from the Lean port of
//! `verify_consistency_proof`, `verify_inclusion_proof` and RFC 6962's proof builders, on the free
//! hash model; CI checks it is up to date with the model (`lake exe merkle-vectors --check <file>`). This
//! test computes every case with SHA-256 and checks that `tlog_core` gives the model's verdict, and
//! builds the model's proof. The format is in `lean/MerkleVectors.lean`.

use std::collections::HashMap;

use rpl_tlog::{Checkpoint, EMPTY_HASH, Hash, checkpoint::verify_extends, record_hash};
use tlog_core::{
    HashReader, TlogError, consistency_proof, inclusion_proof, node_hash, stored_hashes, tree_hash,
    verify_consistency_proof, verify_inclusion_proof,
};

const VECTORS: &str = include_str!("vectors/merkle.txt");

/// A tree's stored hashes, in `tlog_core`'s storage order.
struct Store(Vec<Hash>);

impl HashReader for Store {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        indexes
            .iter()
            .map(|&i| {
                usize::try_from(i)
                    .ok()
                    .and_then(|i| self.0.get(i).copied())
                    .ok_or(TlogError::InvalidProof)
            })
            .collect()
    }
}

/// The entries of a history: `-` is empty, otherwise one digit per entry.
fn entries(history: &str) -> Vec<u8> {
    if history == "-" {
        return Vec::new();
    }
    history
        .bytes()
        .map(|b| {
            assert!(b.is_ascii_digit(), "bad history {history}");
            b - b'0'
        })
        .collect()
}

/// Stores, and the tree heads of every prefix, per history.
#[derive(Default)]
struct Trees(HashMap<String, Store>);

impl Trees {
    fn store(&mut self, history: &str) -> &Store {
        self.0.entry(history.to_owned()).or_insert_with(|| {
            let mut store = Store(Vec::new());
            for (i, e) in entries(history).into_iter().enumerate() {
                let hashes = stored_hashes(i as u64, &[e], &store).expect("stored hashes");
                store.0.extend(hashes);
            }
            store
        })
    }

    /// `MTH` of the first `m` entries of `history`.
    fn root(&mut self, history: &str, m: u64) -> Hash {
        tree_hash(m, self.store(history)).expect("tree hash")
    }
}

/// A hash in prefix notation: `E`, `L<d>`, `N <left> <right>`.
fn term<'a>(tokens: &mut impl Iterator<Item = &'a str>) -> Hash {
    let t = tokens.next().expect("a term");
    if t == "E" {
        EMPTY_HASH
    } else if let Some(d) = t.strip_prefix('L') {
        record_hash(&[d.parse::<u8>().expect("a leaf entry")])
    } else {
        assert_eq!(t, "N", "bad term token {t}");
        let left = term(tokens);
        let right = term(tokens);
        node_hash(left, right)
    }
}

fn proof<'a>(tokens: &mut impl Iterator<Item = &'a str>) -> Vec<Hash> {
    let k: usize = tokens.next().expect("a length").parse().expect("a length");
    (0..k).map(|_| term(tokens)).collect()
}

fn mutate(p: &[Hash], code: &str) -> Vec<Hash> {
    let mut q = p.to_vec();
    match code {
        "id" => {}
        "dl" => {
            q.pop();
        }
        "df" => {
            if !q.is_empty() {
                q.remove(0);
            }
        }
        "ap" => q.push(record_hash(&[7])),
        "pp" => q.insert(0, record_hash(&[7])),
        "rv" => q.reverse(),
        "sw" => q.swap(0, 1),
        "nil" => q.clear(),
        _ => {
            let (kind, k) = code.split_at(1);
            let k: usize = k.parse().expect("an element index");
            q[k] = match kind {
                "l" => record_hash(&[9]),
                "e" => EMPTY_HASH,
                _ => panic!("bad mutation {code}"),
            };
        }
    }
    q
}

fn checkpoint(origin: &str, size: u64, root: Hash) -> Checkpoint {
    Checkpoint {
        origin: origin.to_owned(),
        size,
        root,
    }
}

fn num(tokens: &mut std::str::Split<'_, char>) -> u64 {
    tokens.next().expect("a number").parse().expect("a number")
}

#[test]
fn tlog_core_matches_the_lean_model() {
    let mut trees = Trees::default();
    let (mut counts, mut accepted) = (HashMap::<&str, usize>::new(), 0usize);
    for line in VECTORS.lines() {
        let mut tokens = line.split(' ');
        let kind = tokens.next().expect("a kind");
        *counts.entry(kind).or_default() += 1;
        match kind {
            "GC" | "GI" => {
                let size = num(&mut tokens);
                let index = num(&mut tokens);
                let history = tokens.next().expect("a history").to_owned();
                let expected = proof(&mut tokens);
                let store = trees.store(&history);
                let built = if kind == "GC" {
                    consistency_proof(size, index, store)
                } else {
                    inclusion_proof(size, index, store)
                }
                .expect("a proof");
                assert_eq!(built, expected, "{line}");
            }
            "C" => {
                let size = num(&mut tokens);
                let old_size = num(&mut tokens);
                let (history, root_history, old_history) = (
                    tokens.next().expect("D").to_owned(),
                    tokens.next().expect("Dr").to_owned(),
                    tokens.next().expect("Do").to_owned(),
                );
                let code = tokens.next().expect("a mutation");
                let verdict = tokens.next().expect("a verdict") == "1";
                let built = consistency_proof(
                    entries(&history).len() as u64,
                    old_size,
                    trees.store(&history),
                )
                .expect("a proof");
                let tested = mutate(&built, code);
                let root = trees.root(&root_history, entries(&root_history).len() as u64);
                let old_root = trees.root(&old_history, old_size);
                assert_eq!(
                    verify_consistency_proof(&tested, size, root, old_size, old_root).is_ok(),
                    verdict,
                    "{line}"
                );
                // `rpl-tlog`'s check adds the origin and `old.size <= new.size`.
                let old = checkpoint("o", old_size, old_root);
                assert_eq!(
                    verify_extends(&old, &checkpoint("o", size, root), &tested),
                    verdict,
                    "{line}"
                );
                assert!(
                    !verify_extends(&old, &checkpoint("o'", size, root), &tested),
                    "{line}"
                );
                accepted += usize::from(verdict);
            }
            "I" => {
                let size = num(&mut tokens);
                let index = num(&mut tokens);
                let proof_index = num(&mut tokens);
                let (history, root_history) = (
                    tokens.next().expect("D").to_owned(),
                    tokens.next().expect("Dr").to_owned(),
                );
                let leaf = match tokens.next().expect("a leaf") {
                    "E" => EMPTY_HASH,
                    entry => record_hash(&[entry.parse::<u8>().expect("a leaf entry")]),
                };
                let code = tokens.next().expect("a mutation");
                let verdict = tokens.next().expect("a verdict") == "1";
                let built = inclusion_proof(
                    entries(&history).len() as u64,
                    proof_index,
                    trees.store(&history),
                )
                .expect("a proof");
                let tested = mutate(&built, code);
                let root = trees.root(&root_history, entries(&root_history).len() as u64);
                assert_eq!(
                    verify_inclusion_proof(&tested, size, root, index, leaf).is_ok(),
                    verdict,
                    "{line}"
                );
                accepted += usize::from(verdict);
            }
            _ => panic!("bad line {line}"),
        }
    }
    // Every kind is present, and both verdicts occur.
    for kind in ["GC", "GI", "C", "I"] {
        assert!(
            counts.get(kind).copied().unwrap_or(0) > 100,
            "too few {kind} vectors"
        );
    }
    assert!(accepted > 1000, "too few accepted vectors");
}
