//! TEST-ONLY RFC 3161 tokens: a minimal hand-written DER builder that signs `TSTInfo`s over a
//! chosen imprint and `genTime` with the TEST-ONLY P-384 fixture keys in `tests/fixtures/tsa`
//! (SHA-384, `signingCertificateV2`, the certificate in the token).
//!
//! [`authorities`] pins each fixture authority by its issuing CA (genesis format 3, what
//! `Genesis::new` encodes), and [`token`] carries the signing certificate and its CA.
//! [`legacy_authorities`] pins them by signing certificate (format 2), and [`legacy_token`]
//! carries only that certificate, as before `rpl-tlog` 0.6.0.
//!
//! The fixtures are embedded with `include_bytes!` relative to this file, so the same module
//! serves `rpl-tlog`'s tests, its TEST-ONLY example `test_only_seal_request`, and the sequencer
//! Worker's end-to-end test. None of these authorities is, or may become, a real one.

#![allow(dead_code)]

use der::{Decode, Encode, asn1::ObjectIdentifier};
use p384::{ecdsa::signature::hazmat::PrehashSigner, pkcs8::DecodePrivateKey};
use rpl_tlog::{Genesis, GenesisParams, TimestampAuthority};
use sha2::{Digest, Sha256, Sha384};

/// A TEST-ONLY fixture file by name (`a.cer`, `a.pk8`, … `d2.pk8`; `ca/a.cer` … `ca/d2.cer`;
/// `legacy/a.cer` … `legacy/d2.cer`).
pub fn fixture(name: &str) -> Vec<u8> {
    let bytes: &[u8] = match name {
        "ca/a.cer" => include_bytes!("../fixtures/tsa/ca/a.cer"),
        "ca/b.cer" => include_bytes!("../fixtures/tsa/ca/b.cer"),
        "ca/c.cer" => include_bytes!("../fixtures/tsa/ca/c.cer"),
        "ca/d.cer" => include_bytes!("../fixtures/tsa/ca/d.cer"),
        "ca/d2.cer" => include_bytes!("../fixtures/tsa/ca/d2.cer"),
        "legacy/a.cer" => include_bytes!("../fixtures/tsa/legacy/a.cer"),
        "legacy/b.cer" => include_bytes!("../fixtures/tsa/legacy/b.cer"),
        "legacy/c.cer" => include_bytes!("../fixtures/tsa/legacy/c.cer"),
        "legacy/d.cer" => include_bytes!("../fixtures/tsa/legacy/d.cer"),
        "legacy/d2.cer" => include_bytes!("../fixtures/tsa/legacy/d2.cer"),
        "a.cer" => include_bytes!("../fixtures/tsa/a.cer"),
        "a.pk8" => include_bytes!("../fixtures/tsa/a.pk8"),
        "b.cer" => include_bytes!("../fixtures/tsa/b.cer"),
        "b.pk8" => include_bytes!("../fixtures/tsa/b.pk8"),
        "c.cer" => include_bytes!("../fixtures/tsa/c.cer"),
        "c.pk8" => include_bytes!("../fixtures/tsa/c.pk8"),
        "d.cer" => include_bytes!("../fixtures/tsa/d.cer"),
        "d.pk8" => include_bytes!("../fixtures/tsa/d.pk8"),
        "d2.cer" => include_bytes!("../fixtures/tsa/d2.cer"),
        "d2.pk8" => include_bytes!("../fixtures/tsa/d2.pk8"),
        _ => panic!("unknown TEST-ONLY fixture name"),
    };
    bytes.to_vec()
}

/// The issuing-CA pin (format 3) of a fixture certificate (`a` … `d2`): SHA-256 of `ca/<cert>.cer`.
pub fn pin(cert: &str) -> [u8; 32] {
    Sha256::digest(fixture(&format!("ca/{cert}.cer"))).into()
}

/// The signing-certificate pin (format 2) of a fixture certificate: SHA-256 of
/// `legacy/<cert>.cer`.
pub fn legacy_pin(cert: &str) -> [u8; 32] {
    Sha256::digest(fixture(&format!("legacy/{cert}.cer"))).into()
}

fn fixture_authorities(pin: fn(&str) -> [u8; 32]) -> Vec<TimestampAuthority> {
    vec![
        TimestampAuthority::single("tsa-a", pin("a")),
        TimestampAuthority::single("tsa-b", pin("b")),
        TimestampAuthority::single("tsa-c", pin("c")),
        TimestampAuthority {
            name: "tsa-d".into(),
            pins: vec![pin("d"), pin("d2")],
        },
    ]
}

/// The fixture authorities `tsa-a` to `tsa-d` (`tsa-d` with two pins: `d` and `d2`), pinned by
/// issuing CA (genesis format 3); [`token`] makes their tokens.
pub fn authorities() -> Vec<TimestampAuthority> {
    fixture_authorities(pin)
}

/// The same authorities pinned by signing certificate (genesis format 2); [`legacy_token`] makes
/// their tokens.
pub fn legacy_authorities() -> Vec<TimestampAuthority> {
    fixture_authorities(legacy_pin)
}

/// A **format-2** genesis (timestamp authorities pinned by signing certificate, as before
/// `rpl-tlog` 0.6.0) for `params`: `Genesis::new` encodes format 3, and the two formats differ
/// only in the format byte, so this decodes format 3's bytes with the byte set to 2.
pub fn legacy_genesis(params: GenesisParams) -> Genesis {
    let mut bytes = Genesis::new(params).unwrap().to_bytes();
    bytes[0] = rpl_tlog::genesis::GENESIS_FORMAT;
    Genesis::from_bytes(&bytes).unwrap()
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap());
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap());
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut v = parts.to_vec();
    v.sort();
    tlv(0x31, &v.concat())
}

fn oid(s: &str) -> Vec<u8> {
    ObjectIdentifier::new_unwrap(s).to_der().unwrap()
}

fn octets(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

fn uint(b: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = b.iter().copied().skip_while(|&x| x == 0).collect();
    if v.is_empty() || v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    tlv(0x02, &v)
}

const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const SHA384: &str = "2.16.840.1.101.3.4.2.2";

/// `genTime` for Unix seconds, as `YYYYMMDDhhmmssZ`.
pub fn generalized_time(unix_secs: u64) -> String {
    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    // Civil from days (Howard Hinnant's algorithm).
    let z = i64::try_from(days).unwrap() + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// A token by the fixture authority whose certificate is `cert` (`a`, `b`, `c`, `d` or `d2`), over
/// `imprint`, with `genTime` at `unix_secs` (whole seconds), carrying the signing certificate
/// and its issuing CA (for [`authorities`], format 3).
pub fn token(cert: &str, imprint: &[u8; 32], unix_secs: u64) -> Vec<u8> {
    token_with(cert, imprint, unix_secs, &TokenOptions::default())
}

/// A token as before format 3: signed as `legacy/<cert>.cer` and carrying only it (for
/// [`legacy_authorities`], format 2).
pub fn legacy_token(cert: &str, imprint: &[u8; 32], unix_secs: u64) -> Vec<u8> {
    build_token(
        &fixture(&format!("legacy/{cert}.cer")),
        None,
        cert,
        imprint,
        unix_secs,
        &TokenOptions::default(),
    )
}

/// Optional `TSTInfo` fields for [`token_with`].
#[derive(Clone, Copy, Debug, Default)]
pub struct TokenOptions<'a> {
    /// The `nonce` (big-endian unsigned, as a request sends it); none if `None`.
    pub nonce: Option<&'a [u8]>,
    /// The `serialNumber` (big-endian unsigned); `unix_secs` if `None`. A longer serial makes a
    /// longer token.
    pub serial: Option<&'a [u8]>,
}

/// [`token`], with a nonce and serial number of the caller's choice.
pub fn token_with(cert: &str, imprint: &[u8; 32], unix_secs: u64, opts: &TokenOptions) -> Vec<u8> {
    build_token(
        &fixture(&format!("{cert}.cer")),
        Some(&fixture(&format!("ca/{cert}.cer"))),
        cert,
        imprint,
        unix_secs,
        opts,
    )
}

/// A token signed with `key`'s fixture key as `cert_der`, carrying it and `ca_der` (if any).
fn build_token(
    cert_der: &[u8],
    ca_der: Option<&[u8]>,
    key: &str,
    imprint: &[u8; 32],
    unix_secs: u64,
    opts: &TokenOptions,
) -> Vec<u8> {
    let key = p384::ecdsa::SigningKey::from_pkcs8_der(&fixture(&format!("{key}.pk8"))).unwrap();
    let mut fields = vec![
        uint(&[1]),
        oid("1.2.3.4.1"),
        seq(&[seq(&[oid(SHA256), vec![0x05, 0x00]]), octets(imprint)]),
        uint(opts.serial.unwrap_or(&unix_secs.to_be_bytes())),
        tlv(0x18, generalized_time(unix_secs).as_bytes()),
    ];
    if let Some(nonce) = opts.nonce {
        fields.push(uint(nonce));
    }
    let tst = seq(&fields);
    let parsed = x509_cert::Certificate::from_der(cert_der).unwrap();
    let tbs = parsed.tbs_certificate();
    let issuer = tbs.issuer().to_der().unwrap();
    let serial = tbs.serial_number().to_der().unwrap();
    let attrs = set(&[
        seq(&[
            oid("1.2.840.113549.1.9.3"),
            set(&[oid("1.2.840.113549.1.9.16.1.4")]),
        ]),
        seq(&[
            oid("1.2.840.113549.1.9.4"),
            set(&[octets(&Sha384::digest(&tst))]),
        ]),
        seq(&[
            oid("1.2.840.113549.1.9.16.2.47"),
            set(&[seq(&[seq(&[seq(&[octets(&Sha256::digest(cert_der))])])])]),
        ]),
    ]);
    let sig: p384::ecdsa::Signature = key.sign_prehash(&Sha384::digest(&attrs)).unwrap();
    let (r, s) = sig.split_bytes();
    let mut implicit = attrs.clone();
    implicit[0] = 0xa0;
    let signer_info = seq(&[
        uint(&[1]),
        seq(&[issuer, serial]),
        seq(&[oid(SHA384)]),
        implicit,
        seq(&[oid("1.2.840.10045.4.3.3")]),
        octets(&seq(&[uint(&r), uint(&s)])),
    ]);
    let signed_data = seq(&[
        uint(&[3]),
        set(&[seq(&[oid(SHA384)])]),
        seq(&[oid("1.2.840.113549.1.9.16.1.4"), tlv(0xa0, &octets(&tst))]),
        tlv(0xa0, &[cert_der, ca_der.unwrap_or_default()].concat()),
        set(&[signer_info]),
    ]);
    seq(&[oid("1.2.840.113549.1.7.2"), tlv(0xa0, &signed_data)])
}
