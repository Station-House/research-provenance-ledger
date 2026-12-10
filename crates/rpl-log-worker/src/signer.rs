//! The log's signer: the composite key from the `LOG_SIGNING_KEY` secret, checked against the
//! embedded genesis, and Azul's [`CheckpointSource`] over it.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use generic_log_worker::CheckpointSource;
use getrandom::{SysRng, rand_core::UnwrapErr};
use rpl_tlog::{
    LogSigner, SignatureKind,
    rpl_sig::{Algorithm, SigningKey},
};
use signed_note::{NoteSignature, VerifierList};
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

/// Checks the configuration and builds the signer once, at startup: the configured origin must
/// be the genesis's, and the key must be one of the genesis's log keys (`LogSigner::new`
/// enforces it). Building the key runs both key generations, so do this once per Durable Object
/// instance.
///
/// # Errors
///
/// A message describing why the sequencer must refuse to start.
pub fn build_signer(env: &Env) -> Result<Rc<RplSigner>, String> {
    crate::check_config()?;
    let key = load_signing_key(env)?;
    LogSigner::new(&crate::GENESIS, key, UnwrapErr(SysRng))
        .map(Rc::new)
        .map_err(|e| format!("refusing to start: {e}"))
}

/// Azul's checkpoint source over the composite signer: one kind-1 composite signature per
/// checkpoint.
///
/// It caches the last checkpoint text it signed and its signature line. Azul closes a round on
/// every alarm, and an idle round asks to sign byte-identical text again (same origin, size and
/// root; RPL checkpoints carry no timestamp or extension line), so the cached line is returned
/// without signing: an idle round costs no ML-DSA or SLH-DSA time, and the log's signature line
/// is the same on every idle checkpoint. (The note as a whole still differs: Azul adds fresh
/// random grease lines each round.) The cache is in memory only; after an eviction the first
/// idle round signs once more.
pub struct RplCheckpointSource {
    signer: Rc<RplSigner>,
    last: RefCell<Option<(Vec<u8>, Vec<NoteSignature>)>>,
    signings: Cell<u64>,
}

impl RplCheckpointSource {
    /// A checkpoint source over `signer`, with an empty cache.
    #[must_use]
    pub fn new(signer: Rc<RplSigner>) -> Self {
        Self {
            signer,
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
}

impl CheckpointSource for RplCheckpointSource {
    fn sign<'a>(
        &'a self,
        _timestamp: UnixTimestampMillis,
        checkpoint: &'a CheckpointText,
    ) -> impl Future<Output = Result<Vec<NoteSignature>, String>> + 'a {
        std::future::ready(self.sign_now(checkpoint))
    }

    fn verifiers(&self) -> impl Future<Output = Result<VerifierList, String>> + '_ {
        std::future::ready(Ok(VerifierList::new(vec![Box::new(
            self.signer.verifier(SignatureKind::Checkpoint),
        )])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_checkpoints_reuse_the_cached_signature() {
        use futures_util::FutureExt as _;
        let key = crate::batch_writer::tests::fast_key(3);
        let genesis = crate::batch_writer::tests::genesis_with(&key);
        let signer = Rc::new(LogSigner::new(&genesis, key, UnwrapErr(SysRng)).unwrap());
        let source = RplCheckpointSource::new(Rc::clone(&signer));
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
}
