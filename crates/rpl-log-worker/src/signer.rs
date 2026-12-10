//! The log's signer: the composite key from the `LOG_SIGNING_KEY` secret, checked against the
//! embedded genesis, and Azul's [`CheckpointSource`] over it.

use std::rc::Rc;

use generic_log_worker::CheckpointSource;
use getrandom::{SysRng, rand_core::UnwrapErr};
use rpl_tlog::{
    LogSigner, SignatureKind,
    rpl_sig::{Algorithm, PublicKey, SigningKey},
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

/// The public half of the signing key, checked against the genesis, without keeping the secret
/// key (for the Cleaner, which only verifies checkpoints).
///
/// # Errors
///
/// As [`build_signer`].
pub fn load_log_public_key(env: &Env) -> Result<PublicKey, String> {
    crate::check_config()?;
    let key = load_signing_key(env)?;
    let pk = key.public_key().clone();
    drop(key);
    if crate::GENESIS.log_keys().contains(&pk) {
        Ok(pk)
    } else {
        Err("refusing to start: the signing key is not one of the genesis's log keys".into())
    }
}

/// Azul's checkpoint source over the composite signer: one kind-1 composite signature per
/// checkpoint.
pub struct RplCheckpointSource(pub Rc<RplSigner>);

impl RplCheckpointSource {
    fn sign_now(&self, checkpoint: &CheckpointText) -> Result<Vec<NoteSignature>, String> {
        if checkpoint.origin() != self.0.name().as_str() {
            return Err("checkpoint origin is not the log's".into());
        }
        let line = self
            .0
            .sign_line(SignatureKind::Checkpoint, &checkpoint.to_bytes())
            .map_err(|e| format!("signing the checkpoint: {e}"))?;
        Ok(vec![line])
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
            self.0.verifier(SignatureKind::Checkpoint),
        )])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
