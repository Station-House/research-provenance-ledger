//! `rpl-ops resign-checkpoint`: the tool of the sequencer's failover runbook
//! (`crates/rpl-log-worker/README.md`, "Recovering from a crash in the first round after a
//! failover").
//!
//! It re-signs a checkpoint the log has **already published** with another genesis log key: it
//! opens the note under the genesis's [`WitnessPolicy`] (so the text already carries a valid
//! kind-1 signature of a genesis log key), signs that exact checkpoint text with the given key,
//! under kind 1 and the RPL binding of the genesis (`LogBinding::rpl(origin, pin)`), and
//! returns a note that carries **only** the new key's signature line.
//!
//! **Why this can't equivocate.** The output states the same tree head (origin, size, root)
//! that a genesis key already signed, byte for byte: it adds no new tree state, so no verifier
//! can ever see two different trees of one size from it. It only changes which genesis key
//! vouches for a head the log already committed to.
//!
//! It refuses, and writes nothing, if:
//!
//! - the note doesn't open under the genesis policy (not a note, another origin, no valid
//!   kind-1 signature of a genesis log key, or, in the witnessed phase, fewer than `k`
//!   cosignatures: the sequencer's own checkpoint carries none, so this command refuses in that
//!   phase);
//! - the key isn't code 1 ([`crate::LOG_KEY_ALG`], the only code the sequencer signs with), or
//!   isn't one of the genesis's log keys;
//! - re-signing would change the text in any way (for example, a text with extension lines,
//!   which the sequencer never writes), or the result doesn't open under the policy as the same
//!   checkpoint with the new key's line alone (checked on the output, defensively).

use getrandom::{SysRng, rand_core::UnwrapErr};
use rpl_tlog::{
    CompositeNoteVerifier, Genesis, LogBinding, LogSigner, Note, NoteVerifier, SignatureKind,
    WitnessPolicy, rpl_sig::SigningKey,
};
use zeroize::Zeroizing;

use crate::LOG_KEY_ALG;

/// A re-signed checkpoint note, and what the command reports about it.
#[derive(Debug)]
pub struct Resigned {
    /// The new note: the input's text, byte for byte, with the new key's signature line only.
    pub note: Vec<u8>,
    /// The checkpoint's size.
    pub size: u64,
    /// The positions in the genesis's key list of the log keys with a valid kind-1 line on the
    /// input.
    pub input_signers: Vec<usize>,
    /// The position in the genesis's key list of the key that signed the output.
    pub signer: usize,
}

/// The positions in `genesis`'s key list of the log keys with a valid kind-1 signature line on
/// `note` (under the genesis binding).
fn genesis_signers(genesis: &Genesis, note: &Note) -> Result<Vec<usize>, String> {
    let binding = LogBinding::rpl(genesis.origin(), genesis.pin()).map_err(|e| e.to_string())?;
    let name = binding.key_name();
    Ok(genesis
        .log_keys()
        .iter()
        .enumerate()
        .filter(|(_, key)| {
            let v = CompositeNoteVerifier::new(
                name.clone(),
                (*key).clone(),
                SignatureKind::Checkpoint,
                &binding,
            );
            note.signatures().iter().any(|sig| {
                sig.name() == v.name()
                    && sig.id() == v.key_id()
                    && v.verify(note.text(), sig.signature())
            })
        })
        .map(|(i, _)| i)
        .collect())
}

/// Re-signs the checkpoint `note` with `key` under `genesis` (see the [module](self) docs).
///
/// # Errors
///
/// A message saying why it refuses. It never contains the key.
pub fn resign(genesis: &Genesis, note: &[u8], key: SigningKey) -> Result<Resigned, String> {
    let policy = WitnessPolicy::from_genesis(genesis).map_err(|e| format!("the genesis: {e}"))?;
    let opened = policy.open(note).map_err(|e| {
        format!("the checkpoint doesn't open under the genesis policy, so it isn't re-signed: {e}")
    })?;
    let input = Note::from_bytes(note).map_err(|e| format!("the checkpoint note: {e}"))?;
    let input_signers = genesis_signers(genesis, &input)?;

    if key.algorithm() != LOG_KEY_ALG {
        return Err(format!(
            "the key is of algorithm code {}, but the sequencer signs with code-{} keys only",
            key.algorithm().code(),
            LOG_KEY_ALG.code()
        ));
    }
    let signer_index = genesis
        .log_keys()
        .iter()
        .position(|k| k == key.public_key())
        .ok_or("the key is not one of the genesis's log keys")?;
    let signer =
        LogSigner::new(genesis, key, UnwrapErr(SysRng)).map_err(|e| format!("the key: {e}"))?;

    // `sign_checkpoint` writes the canonical text of (origin, size, root) and the log's line
    // alone. It must be the input's text exactly.
    let out = signer
        .sign_checkpoint(opened.checkpoint())
        .map_err(|e| format!("signing: {e}"))?;
    let resigned = Note::from_bytes(&out).map_err(|e| format!("the re-signed note: {e}"))?;
    if resigned.text() != input.text() {
        return Err(
            "re-signing would change the checkpoint text (the sequencer writes no extension \
             lines, so this isn't its checkpoint); refusing"
                .into(),
        );
    }
    // Defensive checks on the output: it opens under the policy as the same checkpoint, and
    // its one signature line is the new key's.
    let reopened = policy
        .open(&out)
        .map_err(|e| format!("the re-signed note doesn't open under the genesis policy: {e}"))?;
    if reopened.checkpoint() != opened.checkpoint()
        || resigned.signatures().len() != 1
        || resigned.signatures()[0].id() != signer.key_id()
        || resigned.signatures()[0].name() != signer.name()
        || genesis_signers(genesis, &resigned)? != [signer_index]
    {
        return Err("the re-signed note isn't the same checkpoint under the new key alone".into());
    }
    Ok(Resigned {
        note: out,
        size: opened.checkpoint().size,
        input_signers,
        signer: signer_index,
    })
}

/// Reads a log key file as `rpl-ops keygen` writes it: the hex of a code-1 secret key
/// (`rpl_sig::SigningKey::to_bytes`), optionally followed by whitespace. The file's copies are
/// zeroized once the key is built.
///
/// # Errors
///
/// A message if the file can't be read, isn't hex of even length, or isn't a code-1 composite
/// secret key (a key of code 2 has another length; one of code 3 doesn't rederive as code 1).
/// It never contains the key.
pub fn read_key_file(path: &std::path::Path) -> Result<SigningKey, String> {
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(crate::io_err(path))?);
    let hex = text.trim();
    let not_hex = || format!("{}: not a hex string of even length", path.display());
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(not_hex());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
    for i in (0..hex.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| not_hex())?);
    }
    SigningKey::from_bytes(LOG_KEY_ALG, &bytes).map_err(|e| {
        format!(
            "{}: not a code-{} composite secret key (the only code the sequencer signs with): {e}",
            path.display(),
            LOG_KEY_ALG.code()
        )
    })
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use base64::{Engine as _, prelude::BASE64_STANDARD};
    use rpl_tlog::{Checkpoint, KeyName, NoteSignature, rpl_sig::Algorithm};

    use super::*;
    use crate::params::dev_genesis_json_with_keys;

    const ORIGIN: &str = "rpl-dev.example/log";

    /// A deterministic key of `alg` (TEST-ONLY seeds).
    fn key(alg: Algorithm, seed: u8) -> SigningKey {
        let n = alg.slh_dsa_n();
        SigningKey::from_seeds(
            alg,
            &[seed; 32],
            &vec![seed; n],
            &vec![seed; n],
            &vec![seed; n],
        )
        .unwrap()
    }

    fn copy(k: &SigningKey) -> SigningKey {
        SigningKey::from_bytes(k.algorithm(), &k.to_bytes()).unwrap()
    }

    /// A dev genesis (timestamp-authority phase, `k = 0`) pinning `keys`, built without
    /// `rpl-ops genesis`'s code-1 check (so it may pin a key of another code).
    fn genesis_of(keys: &[&SigningKey]) -> Genesis {
        let pks: Vec<_> = keys.iter().map(|k| k.public_key()).collect();
        Genesis::new(
            dev_genesis_json_with_keys(ORIGIN, &pks)
                .to_params()
                .unwrap(),
        )
        .unwrap()
    }

    fn signer(genesis: &Genesis, k: &SigningKey) -> LogSigner<UnwrapErr<SysRng>> {
        LogSigner::new(genesis, copy(k), UnwrapErr(SysRng)).unwrap()
    }

    fn text(size: u64, root: u8) -> Vec<u8> {
        format!("{ORIGIN}\n{size}\n{}\n", BASE64_STANDARD.encode([root; 32])).into_bytes()
    }

    /// Azul's two grease lines (`grease.invalid`, and one under the origin with a key ID that is
    /// no genesis key's).
    fn grease() -> Vec<NoteSignature> {
        vec![
            NoteSignature::new(
                KeyName::new("grease.invalid".into()).unwrap(),
                7,
                vec![1; 20],
            ),
            NoteSignature::new(
                KeyName::new(ORIGIN.into()).unwrap(),
                0x0bad_cafe,
                vec![2; 30],
            ),
        ]
    }

    /// A checkpoint note as the sequencer writes one: `text`, grease, then the signers' kind
    /// `kind` lines.
    fn note_with(
        text: &[u8],
        kind: SignatureKind,
        signers: &[&LogSigner<UnwrapErr<SysRng>>],
    ) -> Vec<u8> {
        let mut lines = grease();
        for s in signers {
            lines.push(s.sign_line(kind, text).unwrap());
        }
        Note::new(text, &lines).unwrap().to_bytes()
    }

    struct Setup {
        genesis: Genesis,
        ka: SigningKey,
        kb: SigningKey,
    }

    fn setup() -> Setup {
        let (ka, kb) = (key(LOG_KEY_ALG, 1), key(LOG_KEY_ALG, 2));
        Setup {
            genesis: genesis_of(&[&ka, &kb]),
            ka,
            kb,
        }
    }

    /// The failover runbook's case: the bucket's checkpoint is A's, and B re-signs it. The
    /// output's text is byte-identical, it carries B's line alone, and it opens under the
    /// policy as the same checkpoint.
    #[test]
    fn a_checkpoint_of_key_a_is_re_signed_by_key_b_alone() {
        let t = setup();
        let a = signer(&t.genesis, &t.ka);
        let input = note_with(&text(42, 7), SignatureKind::Checkpoint, &[&a]);
        let r = resign(&t.genesis, &input, copy(&t.kb)).unwrap();
        assert_eq!(
            (r.size, r.input_signers.as_slice(), r.signer),
            (42, &[0][..], 1)
        );
        let (inp, out) = (
            Note::from_bytes(&input).unwrap(),
            Note::from_bytes(&r.note).unwrap(),
        );
        assert_eq!(out.text(), inp.text(), "the text is byte-identical");
        assert!(r.note.starts_with(&text(42, 7)));
        assert_eq!(
            out.signatures().len(),
            1,
            "B's line alone: no grease, no A line"
        );
        let b = signer(&t.genesis, &t.kb);
        assert_eq!(out.signatures()[0].id(), b.key_id());
        assert_eq!(out.signatures()[0].name(), b.name());
        assert_eq!(genesis_signers(&t.genesis, &out).unwrap(), [1]);
        let policy = WitnessPolicy::from_genesis(&t.genesis).unwrap();
        let opened = policy.open(&r.note).unwrap();
        assert_eq!(
            *opened.checkpoint(),
            Checkpoint {
                origin: ORIGIN.into(),
                size: 42,
                root: rpl_tlog::Hash([7; 32])
            }
        );
        assert_eq!(opened.invalid_signers(), Vec::<String>::new());
        // With a list of B's kind-1 verifier alone, every line that names B verifies.
        let vb = b.verifier(SignatureKind::Checkpoint);
        assert!(vb.verify(out.text(), out.signatures()[0].signature()));
        // The reverse failover (B's checkpoint, re-signed by A) works the same way.
        let back = resign(&t.genesis, &r.note, copy(&t.ka)).unwrap();
        assert_eq!(Note::from_bytes(&back.note).unwrap().text(), inp.text());
        assert_eq!((back.input_signers.as_slice(), back.signer), (&[1][..], 0));
    }

    /// A note that doesn't open under the genesis policy is refused, whatever the key.
    #[test]
    fn a_note_that_does_not_open_is_refused() {
        let t = setup();
        let refused = |note: &[u8]| {
            let e = resign(&t.genesis, note, copy(&t.kb)).unwrap_err();
            assert!(e.contains("doesn't open under the genesis policy"), "{e}");
        };
        refused(b"not a note");
        // Grease alone.
        refused(&Note::new(&text(5, 1), &grease()).unwrap().to_bytes());
        // A key outside the genesis, under the same origin and pin.
        let kc = key(LOG_KEY_ALG, 3);
        let outside = LogSigner::with_binding(
            LogBinding::rpl(ORIGIN, t.genesis.pin()).unwrap(),
            copy(&kc),
            UnwrapErr(SysRng),
        );
        refused(&note_with(
            &text(5, 1),
            SignatureKind::Checkpoint,
            &[&outside],
        ));
        // Genesis key A, under another genesis (another pin).
        let elsewhere = signer(&genesis_of(&[&t.ka]), &t.ka);
        refused(&note_with(
            &text(5, 1),
            SignatureKind::Checkpoint,
            &[&elsewhere],
        ));
        // Genesis key A, but a receipt-batch (kind 2) or seal-record (kind 3) signature.
        let a = signer(&t.genesis, &t.ka);
        for kind in [SignatureKind::ReceiptBatch, SignatureKind::SealRecord] {
            refused(&note_with(&text(5, 1), kind, &[&a]));
        }
        // Another origin.
        let other = text(5, 1)
            .strip_prefix(ORIGIN.as_bytes())
            .map(|rest| [b"other.example/log".as_slice(), rest].concat())
            .unwrap();
        refused(&note_with(&other, SignatureKind::Checkpoint, &[&a]));
    }

    /// The key must be code 1 and one of the genesis's log keys.
    #[test]
    fn a_key_outside_the_genesis_or_not_of_code_1_is_refused() {
        let t = setup();
        let a = signer(&t.genesis, &t.ka);
        let input = note_with(&text(5, 1), SignatureKind::Checkpoint, &[&a]);
        let e = resign(&t.genesis, &input, key(LOG_KEY_ALG, 3)).unwrap_err();
        assert!(e.contains("not one of the genesis's log keys"), "{e}");
        // A genesis pinning a code-3 key beside A (rpl-ops genesis refuses one; rpl-tlog's
        // format allows it): the code-3 key is refused although the genesis pins it.
        let k3 = key(Algorithm::MlDsa87SlhDsaSha2_128f, 4);
        let g3 = genesis_of(&[&t.ka, &k3]);
        let a3 = signer(&g3, &t.ka);
        let input3 = note_with(&text(5, 1), SignatureKind::Checkpoint, &[&a3]);
        let e = resign(&g3, &input3, copy(&k3)).unwrap_err();
        assert!(e.contains("algorithm code 3"), "{e}");
        let e = resign(
            &t.genesis,
            &input,
            key(Algorithm::MlDsa87SlhDsaSha2_192s, 5),
        )
        .unwrap_err();
        assert!(e.contains("algorithm code 2"), "{e}");
    }

    /// A text the re-signing would change (extension lines, which the sequencer never writes) is
    /// refused, although it opens under the policy.
    #[test]
    fn any_text_change_is_refused() {
        let t = setup();
        let a = signer(&t.genesis, &t.ka);
        let mut ext = text(5, 1);
        ext.extend_from_slice(b"an extension line\n");
        let input = note_with(&ext, SignatureKind::Checkpoint, &[&a]);
        WitnessPolicy::from_genesis(&t.genesis)
            .unwrap()
            .open(&input)
            .unwrap();
        let e = resign(&t.genesis, &input, copy(&t.kb)).unwrap_err();
        assert!(e.contains("change the checkpoint text"), "{e}");
    }

    fn hex(bytes: &[u8]) -> String {
        crate::params::encode_hex(bytes)
    }

    /// Key files: `keygen`'s format, code 1 only; errors never echo the key.
    #[test]
    fn key_files_must_hold_a_code_1_secret() {
        let dir =
            std::env::temp_dir().join(format!("rpl-ops-test-resign-keys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, contents: &str| {
            let p = dir.join(name);
            fs::write(&p, contents).unwrap();
            p
        };
        let ka = key(LOG_KEY_ALG, 1);
        let p = file("a.hex", &format!("{}\n", hex(&ka.to_bytes())));
        assert_eq!(read_key_file(&p).unwrap().public_key(), ka.public_key());
        for (name, alg) in [
            ("code2.hex", Algorithm::MlDsa87SlhDsaSha2_192s),
            ("code3.hex", Algorithm::MlDsa87SlhDsaSha2_128f),
        ] {
            let k = key(alg, 6);
            let h = hex(&k.to_bytes());
            let e = read_key_file(&file(name, &h)).unwrap_err();
            assert!(e.contains("not a code-1 composite secret key"), "{e}");
            assert!(!e.contains(&h[..16]), "{e}");
        }
        let e = read_key_file(&file("odd.hex", "abc")).unwrap_err();
        assert!(e.contains("not a hex string"), "{e}");
        assert!(read_key_file(&dir.join("missing.hex")).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The command end to end: files in, the re-signed note out (refusing to overwrite without
    /// `--force`), and nothing written on a refusal.
    #[test]
    fn the_command_writes_the_note_only_when_every_check_passes() {
        let t = setup();
        let dir = std::env::temp_dir().join(format!("rpl-ops-test-resign-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let g = dir.join("genesis.bin");
        fs::write(&g, t.genesis.as_bytes()).unwrap();
        let a = signer(&t.genesis, &t.ka);
        let input = note_with(&text(9, 3), SignatureKind::Checkpoint, &[&a]);
        let cp = dir.join("checkpoint");
        fs::write(&cp, &input).unwrap();
        let kb = dir.join("b.hex");
        fs::write(&kb, format!("{}\n", hex(&t.kb.to_bytes()))).unwrap();
        let kc = dir.join("c.hex");
        fs::write(&kc, hex(&key(LOG_KEY_ALG, 3).to_bytes())).unwrap();
        let out = dir.join("checkpoint.b");
        let args = |key: &Path, force: bool| {
            let mut v: Vec<String> = [
                "resign-checkpoint",
                "--genesis",
                g.to_str().unwrap(),
                "--checkpoint",
                cp.to_str().unwrap(),
                "--key",
                key.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
            if force {
                v.push("--force".into());
            }
            v
        };
        // A key outside the genesis: refused, nothing written.
        assert!(crate::run(&args(&kc, false)).is_err());
        assert!(!out.exists());
        crate::run(&args(&kb, false)).unwrap();
        let written = fs::read(&out).unwrap();
        assert_eq!(
            Note::from_bytes(&written).unwrap().text(),
            Note::from_bytes(&input).unwrap().text()
        );
        WitnessPolicy::from_genesis(&t.genesis)
            .unwrap()
            .open(&written)
            .unwrap();
        // Refuses to overwrite without --force; replaces with it.
        let e = crate::run(&args(&kb, false)).unwrap_err();
        assert!(e.contains("refusing to overwrite"), "{e}");
        assert_eq!(fs::read(&out).unwrap(), written);
        crate::run(&args(&kb, true)).unwrap();
        // Every option is required.
        assert!(crate::run(&args(&kb, true)[..7]).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
