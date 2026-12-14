//! The log's signer: the composite key from the `LOG_SIGNING_KEY` secret, checked against the
//! log's keys (the embedded genesis's in RPL's mode, the configured ones in external-genesis
//! mode, `crate::Log`), and Azul's [`CheckpointSource`] over it, which opens a stored checkpoint
//! signed by any of the log's keys ([`GenesisCheckpointKeys`]).

use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    rc::Rc,
};

use generic_log_worker::CheckpointSource;
use getrandom::{SysRng, rand_core::UnwrapErr};
use rpl_tlog::{
    CompositeNoteVerifier, Genesis, LogBinding, LogSigner, SignatureKind,
    rpl_sig::{Algorithm, SigningKey},
};
use signed_note::{KeyName, Note, NoteSignature, NoteVerifier, VerifierList};
use tlog_checkpoint::{CheckpointText, UnixTimestampMillis};
use worker::Env;
use zeroize::Zeroizing;

/// The Worker secret holding the log's signing key: the hex of
/// `rpl_sig::SigningKey::to_bytes()` for a code-1 key (`rpl-ops keygen` writes one).
pub const SIGNING_KEY_SECRET: &str = "LOG_SIGNING_KEY";

/// The log key's algorithm: code 1, ML-DSA-87 + SLH-DSA-SHA2-128s (SPEC D51).
pub const LOG_KEY_ALG: Algorithm = Algorithm::MlDsa87SlhDsaSha2_128s;

/// The signer's randomness: the Workers runtime's `crypto.getRandomValues` (through `getrandom`).
/// A failure of the random source panics rather than sign without randomness.
pub type Rng = UnwrapErr<SysRng>;

/// The log's signer under the embedded genesis.
pub type RplSigner = LogSigner<Rng>;

/// Decodes a hex secret into zeroizing bytes.
fn decode_hex_secret(hex: &str) -> Option<Zeroizing<Vec<u8>>> {
    let hex = hex.trim();
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
    for i in (0..hex.len()).step_by(2) {
        out.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
    }
    Some(out)
}

/// The signing key from its hex encoding. Errors never include the key.
///
/// # Errors
///
/// A message if the hex or the key bytes are invalid.
pub fn signing_key_from_hex(hex: &str) -> Result<SigningKey, String> {
    let bytes = decode_hex_secret(hex)
        .ok_or_else(|| format!("{SIGNING_KEY_SECRET} is not a hex string of even length"))?;
    SigningKey::from_bytes(LOG_KEY_ALG, &bytes)
        .map_err(|e| format!("{SIGNING_KEY_SECRET} is not a code-1 composite secret key: {e}"))
}

/// Reads the signing key from the `LOG_SIGNING_KEY` secret. The secret's copies are zeroized as
/// soon as the key is built, except the one the runtime keeps in the isolate's JS heap.
///
/// # Errors
///
/// A message if the secret is missing or invalid. It never contains the key.
pub fn load_signing_key(env: &Env) -> Result<SigningKey, String> {
    let secret = env
        .secret(SIGNING_KEY_SECRET)
        .map_err(|_| format!("the secret {SIGNING_KEY_SECRET} is not set"))?;
    let hex = Zeroizing::new(secret.to_string());
    signing_key_from_hex(&hex)
}

/// Checks the configuration and builds the signer once, at startup ([`crate::check_config`],
/// then [`signer_for`]): in RPL's mode the configured origin must be the genesis's and the key
/// one of the genesis's log keys (`LogSigner::new` enforces it); in external-genesis mode leaf
/// 0 must match the configured pin and the key must be one of the configured keys. Building the
/// key runs both key generations, so do this once per Durable Object instance.
///
/// # Errors
///
/// A message describing why the sequencer must refuse to start.
pub fn build_signer(env: &Env) -> Result<Rc<RplSigner>, String> {
    crate::check_config()?;
    let key = load_signing_key(env)?;
    signer_for(crate::log(), key)
}

/// The signer for `log` with `key`: under an RPL genesis, `LogSigner::new` (the key must be one
/// of the genesis's log keys); in external-genesis mode, the key must be one of the configured
/// log keys, and the signer signs under the configured binding.
///
/// # Errors
///
/// A message if the key isn't one of the log's keys.
pub fn signer_for(log: &crate::Log, key: SigningKey) -> Result<Rc<RplSigner>, String> {
    match &log.genesis {
        Some(genesis) => LogSigner::new(genesis, key, UnwrapErr(SysRng))
            .map(Rc::new)
            .map_err(|e| format!("refusing to start: {e}")),
        None if log.keys.contains(key.public_key()) => Ok(Rc::new(LogSigner::with_binding(
            log.binding.clone(),
            key,
            UnwrapErr(SysRng),
        ))),
        None => Err(format!(
            "refusing to start: {SIGNING_KEY_SECRET} is not one of the configured log keys \
             (external_genesis.log_keys)"
        )),
    }
}

/// The genesis's log keys as kind-1 (checkpoint) verifiers, under the genesis binding: every
/// key a stored checkpoint may be signed by, and no other.
///
/// Azul opens a stored checkpoint with `tlog_checkpoint::open_checkpoint`, which requires a
/// valid signature from **every** verifier in the list it is given (and rejects any line from a
/// listed key that doesn't verify). A list of all the genesis keys would therefore open no
/// checkpoint the sequencer writes (each carries one log signature), so
/// [`GenesisCheckpointKeys::verifiers_for`] lists exactly the one genesis key that signed the
/// stored copies Azul is about to open. Azul still verifies that key's signature itself; the
/// selection only decides which genesis key it requires.
pub struct GenesisCheckpointKeys {
    keys: Vec<CompositeNoteVerifier>,
}

impl GenesisCheckpointKeys {
    /// The kind-1 verifiers of `genesis`'s log keys, named by its origin and bound to its origin
    /// and pin ([`LogBinding::rpl`]).
    ///
    /// # Errors
    ///
    /// A message if the origin isn't a key name, the binding can't be built, or two keys share a
    /// signed-note key ID (a valid genesis never has either; checked again here).
    pub fn new(genesis: &Genesis) -> Result<Self, String> {
        let binding =
            LogBinding::rpl(genesis.origin(), genesis.pin()).map_err(|e| e.to_string())?;
        Self::with_binding(&binding, genesis.log_keys())
    }

    /// The kind-1 verifiers of the deployment's log keys under its binding: the genesis's
    /// ([`GenesisCheckpointKeys::new`]) in RPL's own mode, the configured ones in
    /// external-genesis mode.
    ///
    /// # Errors
    ///
    /// As [`GenesisCheckpointKeys::with_binding`].
    pub fn of_log(log: &crate::Log) -> Result<Self, String> {
        match &log.genesis {
            Some(genesis) => Self::new(genesis),
            None => Self::with_binding(&log.binding, &log.keys),
        }
    }

    /// The kind-1 verifiers of `log_keys`, named by `binding`'s origin and bound by `binding`.
    ///
    /// # Errors
    ///
    /// A message if the origin isn't a key name, there is no key, or two keys share a
    /// signed-note key ID.
    pub fn with_binding(
        binding: &LogBinding,
        log_keys: &[rpl_tlog::rpl_sig::PublicKey],
    ) -> Result<Self, String> {
        let name = KeyName::new(binding.origin().to_owned()).map_err(|e| e.to_string())?;
        let keys: Vec<CompositeNoteVerifier> = log_keys
            .iter()
            .map(|key| {
                CompositeNoteVerifier::new(
                    name.clone(),
                    key.clone(),
                    SignatureKind::Checkpoint,
                    binding,
                )
            })
            .collect();
        if keys.is_empty() {
            return Err("the genesis lists no log key".into());
        }
        let ids: BTreeSet<u32> = keys.iter().map(NoteVerifier::key_id).collect();
        if ids.len() != keys.len() {
            return Err("two genesis log keys share a signed-note key ID".into());
        }
        Ok(Self { keys })
    }

    /// The position in the genesis's key list of the one log key that signed the checkpoint
    /// `note`.
    ///
    /// Every signature line naming a genesis key (the origin as key name, and that key's
    /// signed-note key ID) must verify under it, and the lines must name exactly one genesis
    /// key. Other lines (Azul's grease, and any line of a key outside the genesis) are ignored:
    /// they can't make a note acceptable, since a genesis key's valid line is still required.
    ///
    /// # Errors
    ///
    /// A message if the note doesn't parse, carries no line of a genesis key, carries a line of
    /// a genesis key that doesn't verify, or carries lines of two or more genesis keys (fail
    /// closed: the sequencer never writes such a note, so the stored copy isn't its own).
    pub fn signer_of(&self, note: &[u8]) -> Result<usize, String> {
        let note = Note::from_bytes(note).map_err(|e| format!("the checkpoint note: {e}"))?;
        let mut signers = BTreeSet::new();
        for sig in note.signatures() {
            let Some(i) = self
                .keys
                .iter()
                .position(|v| v.name() == sig.name() && v.key_id() == sig.id())
            else {
                continue;
            };
            if !self.keys[i].verify(note.text(), sig.signature()) {
                return Err(format!(
                    "the checkpoint carries a signature line of genesis log key {i} that doesn't \
                     verify"
                ));
            }
            signers.insert(i);
        }
        let mut it = signers.iter();
        match (it.next(), it.next()) {
            (None, _) => Err("the checkpoint is signed by no genesis log key".into()),
            (Some(&i), None) => Ok(i),
            (Some(_), Some(_)) => Err(format!(
                "the checkpoint is signed by more than one genesis log key ({signers:?}); the \
                 sequencer never writes such a note, so it refuses to choose"
            )),
        }
    }

    /// The verifier list Azul opens the stored checkpoint `copies` with: the kind-1 verifier of
    /// the one genesis key that signed all of them ([`GenesisCheckpointKeys::signer_of`]), and
    /// that key's position in the genesis.
    ///
    /// # Errors
    ///
    /// A message if there is no copy, a copy fails [`GenesisCheckpointKeys::signer_of`], or the
    /// copies are signed by different genesis keys. Azul opens every copy with the one list, so
    /// no list would open them all; that state arises from a crash between Azul's two
    /// checkpoint writes in the first round under a new key (see the README's failover
    /// section), or from tampering with storage.
    pub fn verifiers_for(&self, copies: &[Vec<u8>]) -> Result<(VerifierList, usize), String> {
        let mut signer = None;
        for (n, copy) in copies.iter().enumerate() {
            let i = self
                .signer_of(copy)
                .map_err(|e| format!("stored checkpoint copy {n}: {e}"))?;
            match signer {
                None => signer = Some(i),
                Some(j) if j == i => {}
                Some(j) => {
                    return Err(format!(
                        "the stored checkpoint copies are signed by different genesis log keys: \
                         copy 0 by genesis log key {j}, copy {n} by genesis log key {i} (the \
                         Sequencer's copy 0 is its Durable Object's, copy 1 the bucket's); no \
                         verifier list opens both, so the sequencer refuses to load (a crash \
                         between the two checkpoint writes of the first round under a new key; \
                         see the README's failover runbook)"
                    ));
                }
            }
        }
        let i = signer.ok_or("no stored checkpoint to open")?;
        Ok((VerifierList::new(vec![Box::new(self.keys[i].clone())]), i))
    }
}

/// The stored copies of the log's current checkpoint that Azul is about to open: the Sequencer's
/// Durable Object copy and the public bucket's (both are opened when the sequencer loads), or
/// the bucket's alone (the Cleaner). A copy that doesn't exist is left out.
pub trait CheckpointCopies {
    /// Reads the copies.
    fn read(&self) -> impl Future<Output = Result<Vec<Vec<u8>>, String>>;
}

/// Azul's checkpoint source over the composite signer: one kind-1 composite signature per
/// checkpoint, with the active key (`LOG_SIGNING_KEY`); and, to open a stored checkpoint, the
/// verifier of whichever genesis log key signed it ([`GenesisCheckpointKeys`]), so that after a
/// failover to another genesis key the sequencer still loads the checkpoint the previous key
/// signed, and the next checkpoint, signed by the new key, extends it.
///
/// It caches the last checkpoint text it signed and its signature line. Azul closes a round on
/// every alarm, and an idle round asks to sign byte-identical text again (same origin, size and
/// root; RPL checkpoints carry no timestamp or extension line), so the cached line is returned
/// without signing: an idle round costs no ML-DSA or SLH-DSA time, and the log's signature line
/// is the same on every idle checkpoint. (The note as a whole still differs: Azul adds fresh
/// random grease lines each round.) The cache is in memory only; after an eviction the first
/// idle round signs once more.
pub struct RplCheckpointSource<C> {
    signer: Rc<RplSigner>,
    keys: Rc<GenesisCheckpointKeys>,
    copies: C,
    last: RefCell<Option<(Vec<u8>, Vec<NoteSignature>)>>,
    signings: Cell<u64>,
}

impl<C: CheckpointCopies> RplCheckpointSource<C> {
    /// A checkpoint source over `signer`, opening the stored `copies` under `keys`, with an
    /// empty cache.
    #[must_use]
    pub fn new(signer: Rc<RplSigner>, keys: Rc<GenesisCheckpointKeys>, copies: C) -> Self {
        Self {
            signer,
            keys,
            copies,
            last: RefCell::new(None),
            signings: Cell::new(0),
        }
    }

    /// How many checkpoints this source has actually signed (cache misses).
    #[cfg(test)]
    #[must_use]
    pub fn signings(&self) -> u64 {
        self.signings.get()
    }

    fn sign_now(&self, checkpoint: &CheckpointText) -> Result<Vec<NoteSignature>, String> {
        if checkpoint.origin() != self.signer.name().as_str() {
            return Err("checkpoint origin is not the log's".into());
        }
        let text = checkpoint.to_bytes();
        if let Some((cached, lines)) = &*self.last.borrow()
            && *cached == text
        {
            return Ok(lines.clone());
        }
        let line = self
            .signer
            .sign_line(SignatureKind::Checkpoint, &text)
            .map_err(|e| format!("signing the checkpoint: {e}"))?;
        self.signings.set(self.signings.get() + 1);
        let lines = vec![line];
        *self.last.borrow_mut() = Some((text, lines.clone()));
        Ok(lines)
    }

    async fn verifiers_now(&self) -> Result<VerifierList, String> {
        let copies = self.copies.read().await?;
        let (list, i) = self.keys.verifiers_for(&copies)?;
        if self.keys.keys[i].key_id() != self.signer.key_id() {
            log::warn!(
                "the stored checkpoint is signed by genesis log key {i}, not the active key \
                 ({SIGNING_KEY_SECRET}): a failover; the next checkpoint is signed by the active \
                 key"
            );
        }
        Ok(list)
    }
}

impl<C: CheckpointCopies> CheckpointSource for RplCheckpointSource<C> {
    fn sign<'a>(
        &'a self,
        _timestamp: UnixTimestampMillis,
        checkpoint: &'a CheckpointText,
    ) -> impl Future<Output = Result<Vec<NoteSignature>, String>> + 'a {
        std::future::ready(self.sign_now(checkpoint))
    }

    fn verifiers(&self) -> impl Future<Output = Result<VerifierList, String>> + '_ {
        self.verifiers_now()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::batch_writer::tests::{fast_key, genesis_with, genesis_with_keys};
    use futures_util::FutureExt as _;
    use tlog_checkpoint::{CheckpointError, open_checkpoint};

    /// Fixed checkpoint copies.
    pub(crate) struct Fixed(pub(crate) Vec<Vec<u8>>);

    impl CheckpointCopies for Fixed {
        fn read(&self) -> impl Future<Output = Result<Vec<Vec<u8>>, String>> {
            std::future::ready(Ok(self.0.clone()))
        }
    }

    /// A signer for `key` under `genesis`.
    pub(crate) fn signer(genesis: &Genesis, key: &SigningKey) -> RplSigner {
        let key = SigningKey::from_bytes(key.public_key().algorithm(), &key.to_bytes()).unwrap();
        LogSigner::new(genesis, key, UnwrapErr(SysRng)).unwrap()
    }

    /// A checkpoint note as Azul writes one: two grease lines (one under the origin, with a key
    /// ID that is no genesis key's), then the `signers`' lines.
    pub(crate) fn azul_note(origin: &str, size: u64, root: u8, signers: &[&RplSigner]) -> Vec<u8> {
        let text = CheckpointText::new(origin, size, rpl_tlog::Hash([root; 32]), &[])
            .unwrap()
            .to_bytes();
        let grease_id = 0x0bad_cafe;
        assert!(signers.iter().all(|s| s.key_id() != grease_id));
        let mut lines = vec![
            NoteSignature::new(
                KeyName::new("grease.invalid".into()).unwrap(),
                7,
                vec![1; 20],
            ),
            NoteSignature::new(KeyName::new(origin.into()).unwrap(), grease_id, vec![2; 30]),
        ];
        for s in signers {
            lines.push(s.sign_line(SignatureKind::Checkpoint, &text).unwrap());
        }
        Note::new(&text, &lines).unwrap().to_bytes()
    }

    /// Azul's own open of `note` with `list` (the Sequencer's load and the Cleaner both use it).
    fn azul_open(origin: &str, list: &VerifierList, note: &[u8]) -> Result<u64, CheckpointError> {
        open_checkpoint(origin, list, u64::MAX, note).map(|(cp, _)| cp.size())
    }

    struct TwoKeys {
        genesis: Genesis,
        a: RplSigner,
        b: RplSigner,
        keys: GenesisCheckpointKeys,
    }

    fn two_keys() -> TwoKeys {
        let (ka, kb) = (fast_key(11), fast_key(12));
        let genesis = genesis_with_keys(&[&ka, &kb]);
        TwoKeys {
            a: signer(&genesis, &ka),
            b: signer(&genesis, &kb),
            keys: GenesisCheckpointKeys::new(&genesis).unwrap(),
            genesis,
        }
    }

    /// A signer with a key outside `t`'s genesis, under the same origin and pin (the genesis
    /// binding).
    fn outside_signer(t: &TwoKeys) -> RplSigner {
        LogSigner::with_binding(
            LogBinding::rpl(t.genesis.origin(), t.genesis.pin()).unwrap(),
            fast_key(13),
            UnwrapErr(SysRng),
        )
    }

    /// Azul's `open_checkpoint` needs a valid signature from **every** listed verifier: a list
    /// of all the genesis keys opens no checkpoint the sequencer writes. This is why the
    /// verifier list names only the key that signed.
    #[test]
    fn azul_needs_every_listed_key() {
        let t = two_keys();
        let origin = t.genesis.origin();
        let note = azul_note(origin, 5, 1, &[&t.a]);
        let all = VerifierList::new(vec![
            Box::new(t.a.verifier(SignatureKind::Checkpoint)),
            Box::new(t.b.verifier(SignatureKind::Checkpoint)),
        ]);
        assert!(matches!(
            azul_open(origin, &all, &note),
            Err(CheckpointError::MissingVerifierSignature)
        ));
        // The active signer's verifier alone (v0.3.0's list) doesn't open the other key's.
        let only_b = VerifierList::new(vec![Box::new(t.b.verifier(SignatureKind::Checkpoint))]);
        assert!(azul_open(origin, &only_b, &note).is_err());
    }

    #[test]
    fn a_checkpoint_signed_by_either_genesis_key_opens() {
        let t = two_keys();
        let origin = t.genesis.origin();
        for (i, s) in [&t.a, &t.b].into_iter().enumerate() {
            let note = azul_note(origin, 5, 1, &[s]);
            assert_eq!(t.keys.signer_of(&note), Ok(i));
            // Both of the Sequencer's copies, as after any round.
            let (list, j) = t.keys.verifiers_for(&[note.clone(), note.clone()]).unwrap();
            assert_eq!(j, i);
            assert_eq!(azul_open(origin, &list, &note).unwrap(), 5);
            // The list holds that key only: the other key's checkpoint doesn't open with it.
            let other = azul_note(origin, 5, 1, &[if i == 0 { &t.b } else { &t.a }]);
            assert!(azul_open(origin, &list, &other).is_err());
        }
    }

    #[test]
    fn a_checkpoint_of_a_key_outside_the_genesis_is_refused() {
        let t = two_keys();
        let origin = t.genesis.origin();
        // A key outside the genesis, signing under the same origin and pin: its line names no
        // genesis key, so the note has no genesis signature.
        let outside = outside_signer(&t);
        assert_eq!(outside.genesis_pin(), t.genesis.pin());
        let note = azul_note(origin, 5, 1, &[&outside]);
        let e = t.keys.signer_of(&note).unwrap_err();
        assert!(e.contains("no genesis log key"), "{e}");
        assert!(t.keys.verifiers_for(&[note]).is_err());
        // Genesis key A, but under another genesis (another pin): same signed-note key ID as
        // A's, but the signature doesn't verify under this genesis's binding.
        let ka = fast_key(11);
        let elsewhere = signer(&genesis_with_keys(&[&ka]), &ka);
        assert_eq!(elsewhere.key_id(), t.a.key_id());
        let note = azul_note(origin, 5, 1, &[&elsewhere]);
        let e = t.keys.signer_of(&note).unwrap_err();
        assert!(e.contains("doesn't verify"), "{e}");
        // Grease alone, or a note that doesn't parse.
        let text = CheckpointText::new(origin, 5, rpl_tlog::Hash([1; 32]), &[])
            .unwrap()
            .to_bytes();
        let grease = NoteSignature::new(KeyName::new(origin.into()).unwrap(), 1, vec![1; 8]);
        let note = Note::new(&text, &[grease]).unwrap().to_bytes();
        assert!(t.keys.signer_of(&note).is_err());
        assert!(t.keys.signer_of(b"not a note").is_err());
        assert!(t.keys.verifiers_for(&[]).is_err());
    }

    #[test]
    fn a_note_with_lines_of_two_genesis_keys_is_refused() {
        let t = two_keys();
        let origin = t.genesis.origin();
        // Both valid: the sequencer never writes one, so it refuses to choose.
        let both = azul_note(origin, 5, 1, &[&t.a, &t.b]);
        let e = t.keys.signer_of(&both).unwrap_err();
        assert!(e.contains("more than one genesis log key"), "{e}");
        assert!(t.keys.verifiers_for(&[both]).is_err());
        // They disagree: A's line is valid, B's is over other text (it doesn't verify here).
        let text = CheckpointText::new(origin, 5, rpl_tlog::Hash([1; 32]), &[])
            .unwrap()
            .to_bytes();
        let other_text = CheckpointText::new(origin, 6, rpl_tlog::Hash([1; 32]), &[])
            .unwrap()
            .to_bytes();
        let a_line = t.a.sign_line(SignatureKind::Checkpoint, &text).unwrap();
        let b_line =
            t.b.sign_line(SignatureKind::Checkpoint, &other_text)
                .unwrap();
        for lines in [[a_line.clone(), b_line.clone()], [b_line, a_line.clone()]] {
            let note = Note::new(&text, &lines).unwrap().to_bytes();
            let e = t.keys.signer_of(&note).unwrap_err();
            assert!(e.contains("doesn't verify"), "{e}");
        }
        // A valid line of A beside an invalid line of A, in either order: also refused (Azul
        // would verify only the first).
        let bad_a = NoteSignature::new(a_line.name().clone(), a_line.id(), vec![0; 40]);
        for lines in [[a_line.clone(), bad_a.clone()], [bad_a, a_line]] {
            let note = Note::new(&text, &lines).unwrap().to_bytes();
            let e = t.keys.signer_of(&note).unwrap_err();
            assert!(e.contains("genesis log key 0 that doesn't verify"), "{e}");
            assert!(t.keys.verifiers_for(&[note]).is_err());
        }
    }

    /// Domain separation: a genesis key's receipt-batch (kind 2) or seal-record (kind 3)
    /// signature over the checkpoint text is not a checkpoint signature, so the note is refused
    /// (its line names genesis key A and doesn't verify as kind 1), alone or beside B's valid
    /// kind-1 line.
    #[test]
    fn a_genesis_keys_signature_of_another_kind_is_refused() {
        let t = two_keys();
        let origin = t.genesis.origin();
        let text = CheckpointText::new(origin, 5, rpl_tlog::Hash([1; 32]), &[])
            .unwrap()
            .to_bytes();
        let b_line = t.b.sign_line(SignatureKind::Checkpoint, &text).unwrap();
        for kind in [SignatureKind::ReceiptBatch, SignatureKind::SealRecord] {
            let line = t.a.sign_line(kind, &text).unwrap();
            // The line verifies as `kind`: only the kind is wrong.
            assert!(t.a.verifier(kind).verify_body(&text, line.signature()));
            let note = Note::new(&text, std::slice::from_ref(&line))
                .unwrap()
                .to_bytes();
            let e = t.keys.signer_of(&note).unwrap_err();
            assert!(e.contains("doesn't verify"), "{e}");
            assert!(t.keys.verifiers_for(&[note]).is_err());
            let note = Note::new(&text, &[line, b_line.clone()])
                .unwrap()
                .to_bytes();
            let e = t.keys.signer_of(&note).unwrap_err();
            assert!(e.contains("doesn't verify"), "{e}");
        }
    }

    /// The Sequencer's two copies, one valid (A's) and the other signed by a key outside the
    /// genesis (a tampered bucket copy, say), in either order: refused.
    #[test]
    fn a_valid_copy_beside_a_tampered_one_is_refused() {
        let t = two_keys();
        let origin = t.genesis.origin();
        let valid = azul_note(origin, 5, 1, &[&t.a]);
        let tampered = azul_note(origin, 5, 1, &[&outside_signer(&t)]);
        for copies in [
            [valid.clone(), tampered.clone()],
            [tampered.clone(), valid.clone()],
        ] {
            let Err(e) = t.keys.verifiers_for(&copies) else {
                panic!("a tampered copy opened");
            };
            assert!(e.contains("no genesis log key"), "{e}");
        }
        // A copy of A's whose root was changed (its line no longer verifies), beside a valid one.
        let mut changed = Note::from_bytes(&valid).unwrap();
        let other_text = CheckpointText::new(origin, 5, rpl_tlog::Hash([9; 32]), &[])
            .unwrap()
            .to_bytes();
        changed = Note::new(&other_text, changed.signatures()).unwrap();
        let changed = changed.to_bytes();
        for copies in [[valid.clone(), changed.clone()], [changed, valid]] {
            let Err(e) = t.keys.verifiers_for(&copies) else {
                panic!("a tampered copy opened");
            };
            assert!(e.contains("doesn't verify"), "{e}");
        }
    }

    /// A line under another key name whose key ID is a genesis key's is not that key's line:
    /// it is ignored. Alone, the note has no genesis signature; beside B's valid line, B is the
    /// signer (not "two genesis keys").
    #[test]
    fn another_name_with_a_genesis_key_id_is_ignored() {
        let t = two_keys();
        let origin = t.genesis.origin();
        let text = CheckpointText::new(origin, 5, rpl_tlog::Hash([1; 32]), &[])
            .unwrap()
            .to_bytes();
        let a_line = t.a.sign_line(SignatureKind::Checkpoint, &text).unwrap();
        let renamed = NoteSignature::new(
            KeyName::new("other.example/log".into()).unwrap(),
            t.a.key_id(),
            a_line.signature().to_vec(),
        );
        let note = Note::new(&text, std::slice::from_ref(&renamed))
            .unwrap()
            .to_bytes();
        let e = t.keys.signer_of(&note).unwrap_err();
        assert!(e.contains("no genesis log key"), "{e}");
        let b_line = t.b.sign_line(SignatureKind::Checkpoint, &text).unwrap();
        for lines in [[renamed.clone(), b_line.clone()], [b_line, renamed]] {
            let note = Note::new(&text, &lines).unwrap().to_bytes();
            assert_eq!(t.keys.signer_of(&note), Ok(1));
        }
    }

    /// The Sequencer opens two copies with one list: copies signed by different genesis keys
    /// (a crash between the two writes of the first round after a failover) fail closed.
    #[test]
    fn copies_signed_by_different_genesis_keys_are_refused() {
        let t = two_keys();
        let origin = t.genesis.origin();
        let a = azul_note(origin, 5, 1, &[&t.a]);
        let b = azul_note(origin, 5, 1, &[&t.b]);
        let Err(e) = t.keys.verifiers_for(&[b, a]) else {
            panic!("copies signed by two keys opened");
        };
        assert!(e.contains("different genesis log keys"), "{e}");
        // The message names which copy each key signed (the runbook's first check).
        assert!(
            e.contains("copy 0 by genesis log key 1, copy 1 by genesis log key 0"),
            "{e}"
        );
    }

    /// The failover, at the checkpoint source: the stored checkpoint is A's, the secret is
    /// B; the source opens A's checkpoint, signs the next one with B, and then opens B's.
    #[test]
    fn the_source_opens_the_previous_keys_checkpoint_and_signs_with_the_active_key() {
        let t = two_keys();
        let origin = t.genesis.origin().to_owned();
        let b = Rc::new(t.b);
        let keys = Rc::new(t.keys);
        let a_note = azul_note(&origin, 5, 1, &[&t.a]);
        let source = RplCheckpointSource::new(
            Rc::clone(&b),
            Rc::clone(&keys),
            Fixed(vec![a_note.clone(), a_note.clone()]),
        );
        let list = source.verifiers().now_or_never().unwrap().unwrap();
        assert_eq!(azul_open(&origin, &list, &a_note).unwrap(), 5);
        let next = CheckpointText::new(&origin, 7, rpl_tlog::Hash([2; 32]), &[]).unwrap();
        let lines = source.sign(0, &next).now_or_never().unwrap().unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].id(), b.key_id(), "signed by the active key");
        let b_note = Note::new(&next.to_bytes(), &lines).unwrap().to_bytes();
        let source = RplCheckpointSource::new(
            Rc::clone(&b),
            keys,
            Fixed(vec![b_note.clone(), b_note.clone()]),
        );
        let list = source.verifiers().now_or_never().unwrap().unwrap();
        assert_eq!(azul_open(&origin, &list, &b_note).unwrap(), 7);
        // A one-key genesis still works as before.
        let k = fast_key(14);
        let one = genesis_with(&k);
        let s = Rc::new(signer(&one, &k));
        let note = azul_note(one.origin(), 3, 1, &[&s]);
        let source = RplCheckpointSource::new(
            s,
            Rc::new(GenesisCheckpointKeys::new(&one).unwrap()),
            Fixed(vec![note.clone(), note.clone()]),
        );
        let list = source.verifiers().now_or_never().unwrap().unwrap();
        assert_eq!(azul_open(one.origin(), &list, &note).unwrap(), 3);
    }

    #[test]
    fn idle_checkpoints_reuse_the_cached_signature() {
        let key = fast_key(3);
        let genesis = genesis_with(&key);
        let signer = Rc::new(LogSigner::new(&genesis, key, UnwrapErr(SysRng)).unwrap());
        let source = RplCheckpointSource::new(
            Rc::clone(&signer),
            Rc::new(GenesisCheckpointKeys::new(&genesis).unwrap()),
            Fixed(vec![]),
        );
        let sign = |size: u64, root: u8| {
            let text = CheckpointText::new(genesis.origin(), size, rpl_tlog::Hash([root; 32]), &[])
                .unwrap();
            source.sign(0, &text).now_or_never().unwrap().unwrap()
        };
        let a = sign(5, 1);
        let b = sign(5, 1);
        assert_eq!(a, b, "the same text: byte-identical lines");
        assert_eq!(source.signings(), 1, "signed once");
        // The cached line still verifies.
        let text = CheckpointText::new(genesis.origin(), 5, rpl_tlog::Hash([1; 32]), &[])
            .unwrap()
            .to_bytes();
        let verifier = signer.verifier(SignatureKind::Checkpoint);
        assert!(verifier.verify_body(&text, a[0].signature()));
        // Another size, or another root: signed anew.
        let c = sign(6, 1);
        assert_ne!(a, c);
        assert_eq!(source.signings(), 2);
        sign(6, 2);
        assert_eq!(source.signings(), 3);
        // A foreign origin is refused, and doesn't touch the cache.
        let other =
            CheckpointText::new("other.example/log", 6, rpl_tlog::Hash([2; 32]), &[]).unwrap();
        assert!(source.sign(0, &other).now_or_never().unwrap().is_err());
        sign(6, 2);
        assert_eq!(source.signings(), 3);
    }

    #[test]
    fn hex_secrets_decode_strictly_and_errors_never_echo_the_key() {
        let key =
            SigningKey::from_seeds(LOG_KEY_ALG, &[1; 32], &[2; 16], &[3; 16], &[4; 16]).unwrap();
        let hex = key.to_bytes().iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            write!(s, "{b:02x}").unwrap();
            s
        });
        let back = signing_key_from_hex(&format!("{hex}\n")).unwrap();
        assert_eq!(back.public_key(), key.public_key());
        for bad in [&hex[..hex.len() - 1], "zz", &hex[2..]] {
            let err = signing_key_from_hex(bad).unwrap_err();
            assert!(!err.contains(&hex[..16]), "{err}");
        }
    }

    /// An external-genesis log (no RPL genesis) under a tenant's binding, with `keys`.
    pub(crate) fn external_log(keys: &[&SigningKey]) -> crate::Log {
        let pin = rpl_tlog::record_hash(b"an opaque leaf 0");
        crate::Log {
            binding: LogBinding::new(
                b"example/tenant-tlog/1/",
                b"example/key/1",
                "log.example/external",
                pin,
            )
            .unwrap(),
            keys: keys.iter().map(|k| k.public_key().clone()).collect(),
            genesis: None,
        }
    }

    fn copy(key: &SigningKey) -> SigningKey {
        SigningKey::from_bytes(key.public_key().algorithm(), &key.to_bytes()).unwrap()
    }

    /// External-genesis mode: the Worker's key must be one of the configured keys, and the
    /// signer signs under the configured binding. Its checkpoints open with the reader's
    /// independently built binding and policy (`LogBinding::new` + `WitnessPolicy::from_parts`)
    /// and with the Worker's own checkpoint keys, but never under RPL's binding with the same
    /// origin, pin and keys.
    #[test]
    fn external_mode_signs_under_the_configured_binding_only() {
        let (a, b, outside) = (fast_key(31), fast_key(32), fast_key(33));
        let log = external_log(&[&a, &b]);
        let e = signer_for(&log, copy(&outside)).unwrap_err();
        assert!(e.contains("is not one of the configured log keys"), "{e}");
        let sb = signer_for(&log, copy(&b)).unwrap();
        assert_eq!(sb.binding(), &log.binding);

        let origin = log.origin();
        let note = azul_note(origin, 42, 9, &[&sb]);
        // The reader's shape, built independently of the Worker's `Log`.
        let reader_binding = LogBinding::new(
            b"example/tenant-tlog/1/",
            b"example/key/1",
            origin,
            rpl_tlog::record_hash(b"an opaque leaf 0"),
        )
        .unwrap();
        let reader = rpl_tlog::WitnessPolicy::from_parts(
            reader_binding,
            &[a.public_key().clone(), b.public_key().clone()],
            &[],
            0,
            &[],
            0,
            rpl_tlog::BootstrapPhase::Unattested,
        )
        .unwrap();
        let opened = reader.open(&note).expect("the reader opens the checkpoint");
        assert_eq!(opened.checkpoint().size, 42);
        assert_eq!(
            log.policy().unwrap().open(&note).unwrap().checkpoint().size,
            42
        );
        // The Worker's own checkpoint keys (Azul's sequencer and the Cleaner) find key 1.
        let keys = GenesisCheckpointKeys::of_log(&log).unwrap();
        assert_eq!(keys.signer_of(&note).unwrap(), 1);
        let (list, i) = keys.verifiers_for(std::slice::from_ref(&note)).unwrap();
        assert_eq!(i, 1);
        open_checkpoint(origin, &list, u64::MAX, &note).unwrap();

        // RPL's binding, same origin, pin and keys: the signature doesn't verify.
        let rpl = rpl_tlog::WitnessPolicy::from_parts(
            LogBinding::rpl(origin, log.binding.genesis_pin()).unwrap(),
            &[a.public_key().clone(), b.public_key().clone()],
            &[],
            0,
            &[],
            0,
            rpl_tlog::BootstrapPhase::Unattested,
        )
        .unwrap();
        assert!(rpl.open(&note).is_err());
        let rpl_keys = GenesisCheckpointKeys::with_binding(
            &LogBinding::rpl(origin, log.binding.genesis_pin()).unwrap(),
            &log.keys,
        )
        .unwrap();
        assert!(rpl_keys.signer_of(&note).is_err());
        // And an RPL signer's checkpoint doesn't open in the external log.
        let rpl_signer = LogSigner::with_binding(
            LogBinding::rpl(origin, log.binding.genesis_pin()).unwrap(),
            copy(&a),
            UnwrapErr(SysRng),
        );
        let rpl_note = azul_note(origin, 42, 9, &[&rpl_signer]);
        assert!(reader.open(&rpl_note).is_err());
        assert!(keys.signer_of(&rpl_note).is_err());
    }

    /// RPL's own mode through `signer_for` is `LogSigner::new` under the genesis, as before.
    #[test]
    fn rpl_mode_signer_is_the_genesis_signer() {
        let (a, outside) = (fast_key(34), fast_key(35));
        let genesis = genesis_with(&a);
        let log = crate::Log::from_genesis(genesis.clone()).unwrap();
        let s = signer_for(&log, copy(&a)).unwrap();
        assert_eq!(
            s.binding(),
            &LogBinding::rpl(genesis.origin(), genesis.pin()).unwrap()
        );
        let e = signer_for(&log, copy(&outside)).unwrap_err();
        assert!(e.starts_with("refusing to start: "), "{e}");
        assert_eq!(log.bootstrap(), genesis.bootstrap());
        assert!(log.policy().is_ok());
        assert_eq!(
            external_log(&[&a]).bootstrap(),
            rpl_tlog::BootstrapPhase::Unattested
        );
    }
}
