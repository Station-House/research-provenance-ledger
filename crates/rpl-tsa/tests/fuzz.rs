//! Fuzz-style robustness: truncations and bit flips of valid tokens and responses never panic,
//! and a mutated token either fails or (when the flip lands somewhere unsigned and unchecked,
//! such as another certificate in the chain) yields exactly the original attestation.

mod common;

use common::{fixture, imprint, local, local_token, pin};
use rpl_tsa::{TimeAttestation, TsaError, token_from_response, verify_response, verify_token};

fn local_pins() -> Vec<(String, [u8; 32])> {
    ["rsa3072", "p384"].into_iter().map(pin).collect()
}

fn check_mutants(token: &[u8], pins: &[(String, [u8; 32])], step: usize) {
    let original: TimeAttestation = verify_token(token, &imprint(), pins, None).unwrap();
    for len in 0..token.len() {
        assert!(
            verify_token(&token[..len], &imprint(), pins, None).is_err(),
            "truncation to {len} verified"
        );
    }
    for at in (0..token.len()).step_by(step) {
        let mut t = token.to_vec();
        t[at] ^= 1 << (at % 8);
        if let Ok(a) = verify_token(&t, &imprint(), pins, None) {
            assert_eq!(a, original, "flip at byte {at} changed the attestation");
        }
    }
}

#[test]
fn local_tokens_every_byte() {
    let pins = local_pins();
    for name in ["rsa3072", "p384"] {
        check_mutants(&local_token(name), &pins, 1);
    }
    check_mutants(&common::p384_token("20261210120000.999Z"), &pins, 1);
}

#[test]
fn public_tokens_sampled() {
    for name in ["globalsign", "microsoft", "quovadis"] {
        let token = token_from_response(&fixture(&format!("public/{name}.tsr"))).unwrap();
        // Pin the signer's certificate, as the unpinned error reports it.
        let probe = [(name.to_owned(), [0u8; 32])];
        let Err(TsaError::UnpinnedCertificate { cert_sha256 }) =
            verify_token(&token, &imprint(), &probe, None)
        else {
            panic!("{name}: expected an unpinned-certificate error");
        };
        check_mutants(&token, &[(name.to_owned(), cert_sha256)], 7);
    }
}

#[test]
fn responses_truncated_and_flipped() {
    let pins = local_pins();
    let resp = local("rsa3072.tsr");
    for len in 0..resp.len() {
        assert!(verify_response(&resp[..len], &imprint(), &pins, None).is_err());
    }
    for at in 0..resp.len() {
        let mut r = resp.clone();
        r[at] ^= 0x80;
        let _ = token_from_response(&r);
        let _ = verify_response(&r, &imprint(), &pins, None);
    }
    for garbage in [
        &[][..],
        &[0x30],
        &[0x30, 0x80],
        &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        &[0xff; 64],
    ] {
        assert!(token_from_response(garbage).is_err());
        assert!(verify_token(garbage, &imprint(), &pins, None).is_err());
    }
}
