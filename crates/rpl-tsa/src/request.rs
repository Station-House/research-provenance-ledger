//! The checkpoint preimage and the `TimeStampReq` sent to an authority.

use base64::Engine as _;
use sha2::{Digest, Sha256};

/// The canonical checkpoint text a token attests (SPEC §7.2): the first three lines of the
/// checkpoint note, `<origin>\n<size>\n<base64(root)>\n`, without extension lines or signatures.
#[must_use]
pub fn checkpoint_text(origin: &str, size: u64, root: &[u8; 32]) -> String {
    let root = base64::engine::general_purpose::STANDARD.encode(root);
    format!("{origin}\n{size}\n{root}\n")
}

/// SHA-256 of [`checkpoint_text`]: the `messageImprint` a token over this checkpoint carries.
#[must_use]
pub fn checkpoint_imprint(origin: &str, size: u64, root: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(checkpoint_text(origin, size, root).as_bytes()).into()
}

/// An RFC 3161 `TimeStampReq` (version 1, SHA-256 `messageImprint`, `certReq = true`, no policy
/// and no extensions).
///
/// The request is built byte by byte: every length fits the short DER form, so it can't fail.
/// The SHA-256 `AlgorithmIdentifier` carries NULL parameters, as OpenSSL's `ts -query` sends
/// them (RFC 5754 §2 has verifiers accept either form).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeStampRequest {
    imprint: [u8; 32],
    nonce: Option<[u8; 16]>,
}

impl TimeStampRequest {
    /// A request over a checkpoint's [`checkpoint_imprint`], DER-encoded.
    ///
    /// `nonce` is sent as a positive INTEGER with the 16 bytes as its big-endian value; pass the
    /// same bytes to [`crate::verify_token`] to check the reply.
    #[must_use]
    pub fn for_checkpoint(
        origin: &str,
        size: u64,
        root: &[u8; 32],
        nonce: Option<[u8; 16]>,
    ) -> Vec<u8> {
        Self::new(checkpoint_imprint(origin, size, root), nonce).to_der()
    }

    /// A request over a given SHA-256 imprint.
    #[must_use]
    pub const fn new(imprint: [u8; 32], nonce: Option<[u8; 16]>) -> Self {
        Self { imprint, nonce }
    }

    /// The DER encoding.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        // AlgorithmIdentifier { id-sha256, NULL }.
        const SHA256_ALG: [u8; 15] = [
            0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
            0x00,
        ];
        let mut body = vec![0x02, 0x01, 0x01]; // version v1
        // MessageImprint.
        body.extend_from_slice(&[0x30, 0x31]);
        body.extend_from_slice(&SHA256_ALG);
        body.extend_from_slice(&[0x04, 0x20]);
        body.extend_from_slice(&self.imprint);
        if let Some(nonce) = &self.nonce {
            let start = nonce
                .iter()
                .position(|&b| b != 0)
                .unwrap_or(nonce.len() - 1);
            let value = &nonce[start..];
            let pad = value[0] & 0x80 != 0;
            // At most 17 content bytes: the short form.
            body.push(0x02);
            #[allow(clippy::cast_possible_truncation)]
            body.push((value.len() + usize::from(pad)) as u8);
            if pad {
                body.push(0x00);
            }
            body.extend_from_slice(value);
        }
        body.extend_from_slice(&[0x01, 0x01, 0xff]); // certReq TRUE
        let mut out = vec![0x30];
        // At most 3 + 51 + 19 + 3 = 76 bytes: the short form.
        #[allow(clippy::cast_possible_truncation)]
        out.push(body.len() as u8);
        out.extend_from_slice(&body);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::TimeStampReq;
    use der::{Decode, Encode};

    #[test]
    fn round_trips_through_der() {
        for nonce in [
            None,
            Some([0u8; 16]),
            Some([0xffu8; 16]),
            Some([0x7f; 16]),
            Some([0, 0, 0, 0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
            Some([0, 0, 0, 0x01, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
        ] {
            let der = TimeStampRequest::new([7; 32], nonce).to_der();
            let req = TimeStampReq::from_der(&der).expect("decodes");
            assert_eq!(req.to_der().unwrap(), der, "canonical");
            assert_eq!(req.version, 1);
            assert!(req.cert_req);
            assert!(req.req_policy.is_none());
            assert_eq!(req.message_imprint.hashed_message.as_bytes(), [7; 32]);
            match (nonce, req.nonce) {
                (None, None) => {}
                (Some(n), Some(got)) => {
                    let got = got.as_bytes();
                    assert_eq!(got[0] & 0x80, 0, "positive");
                    let strip = |b: &[u8]| {
                        b.iter()
                            .skip_while(|&&x| x == 0)
                            .copied()
                            .collect::<Vec<_>>()
                    };
                    assert_eq!(strip(got), strip(&n));
                }
                _ => panic!("nonce presence"),
            }
        }
    }

    #[test]
    fn matches_openssl_ts_query() {
        // `openssl ts -query -data <checkpoint text> -sha256 -cert -no_nonce`, for the public
        // test checkpoint `example.org/rpl-test`, size 1, root of 32 zero bytes.
        let expected: &[u8] = &[
            0x30, 0x39, 0x02, 0x01, 0x01, 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48,
            0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20, 0x51, 0x02, 0x08, 0x04,
            0xd7, 0x11, 0x7b, 0xcc, 0x02, 0xdf, 0xcd, 0xa0, 0x96, 0x55, 0xb8, 0xf5, 0x95, 0x9c,
            0x9d, 0xd9, 0x06, 0xbd, 0x7b, 0x3d, 0x30, 0x4f, 0xff, 0x2a, 0xf9, 0x1a, 0x57, 0x87,
            0x01, 0x01, 0xff,
        ];
        assert_eq!(
            TimeStampRequest::for_checkpoint("example.org/rpl-test", 1, &[0; 32], None),
            expected
        );
        assert_eq!(
            checkpoint_text("example.org/rpl-test", 1, &[0; 32]),
            "example.org/rpl-test\n1\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        );
    }
}
