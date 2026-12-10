# rpl-tsa test fixtures

Every token here attests the same public test checkpoint: origin `example.org/rpl-test`, size 1,
root = 32 zero bytes. Its canonical text is

```text
example.org/rpl-test
1
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
```

(each line ends in `\n`), and its SHA-256, the `messageImprint`, is
`51020804d7117bcc02dfcda09655b8f5959c9dd906bd7b3d304fff2af91a5787`.

## `local/`: TEST-ONLY authorities made with OpenSSL

**Every key and certificate in `local/` is a throwaway test fixture.** The private keys are
committed on purpose, so the tests can build tokens OpenSSL won't produce. None of these is, or
may ever become, a real timestamp authority, and every certificate's subject says `TEST-ONLY`.

Regenerate everything with OpenSSL 3.4 or later and `xxd` (which writes the nonce request):

```sh
crates/rpl-tsa/tests/fixtures/local/gen.sh
```

[`local/gen.sh`](local/gen.sh) holds the exact commands, and [`local/tsa.cnf`](local/tsa.cnf)
the `openssl ts -reply` sections and certificate extensions. Keys, certificates and tokens change
on every run; the tests hash the committed certificates, so nothing else needs updating.

| Files | What |
| --- | --- |
| `checkpoint.txt` | The checkpoint text above |
| `request.tsq` | `TimeStampReq`: SHA-256, `certReq`, no nonce (`openssl ts -query -no_nonce`, byte-identical to `TimeStampRequest::for_checkpoint`) |
| `request-nonce.tsq` | The same with nonce `0x0102…10`, as `TimeStampRequest` encodes it |
| `request-sha1.tsq` | A SHA-1 request, which the authorities refuse |
| `ca.cer` | Test root CA (P-384); not a trust anchor, only an issuer |
| `rsa3072.{cer,pk8,tsr}` | Valid: RSA-3072, PKCS#1 v1.5 with SHA-256, `signingCertificate` (SHA-1), nonce, accuracy, `tsa` name, `ordering`, fractional `genTime` |
| `p384.{cer,pk8,tsr}` | Valid: ECDSA P-384 with SHA-384, `signingCertificateV2` |
| `p384-sha256.tsr` | Rejected: ECDSA P-384 with SHA-256 |
| `rsa2048.{cer,tsr}` | Rejected: RSA-2048 |
| `p256.{cer,tsr}` | Rejected: P-256 |
| `expired.{cer,pk8,tsr}` | Rejected: certificate valid only in 2020; `genTime` is after `notAfter` |
| `rejection.tsr` | `TimeStampResp` with status 2 (rejection), `badAlg` |
| `eku-noncritical.{cer,pk8}` | Rejected: `id-kp-timeStamping` not marked critical |
| `eku-extra.{cer,pk8}` | Rejected: extended key usage adds `codeSigning` |
| `ku-bad.{cer,pk8}` | Rejected: key usage is `keyAgreement` only |

OpenSSL refuses to issue tokens from the last three certificates, so `tests/common/mod.rs` builds
those tokens (and the PSS, subject-key-identifier, two-signer, missing-attribute, chosen
`genTime`, and every other negative case in `tests/negative.rs`) itself, writing the DER by hand
and signing with the `.pk8` keys.

## `chain/`: TEST-ONLY issuing-CA chains

**Every certificate and key in `chain/` is a throwaway test fixture**, made with OpenSSL by
[`chain/gen.sh`](chain/gen.sh) (extensions in [`chain/chain.cnf`](chain/chain.cnf)); every
subject says `TEST-ONLY`. Only the three leaf keys the tests sign tokens with are kept
(`leaf-p384.pk8`, `leaf-rsa3072.pk8`, `leaf-rsa2048.pk8`); the CA keys are deleted. All are valid
2026-01-01 to 2036-01-01 unless noted. The tests build every token themselves
(`tests/common/mod.rs`) and hash the committed certificates, so regenerating needs no other
change:

```sh
crates/rpl-tsa/tests/fixtures/chain/gen.sh
```

| File | What |
| --- | --- |
| `root.cer` | P-384 root; issues the CAs below |
| `ca-p384.cer` | Pinned issuing CA, P-384 (`ecdsa-with-SHA384`) |
| `ca-rsa3072.cer` | Pinned issuing CA, RSA-3072 |
| `ca-p384-reissued.cer` | `ca-p384`'s subject and key in another certificate (a token matching two authorities) |
| `ca-p384-reissued-expired.cer` | The same, valid only in 2020 (two authorities are refused before the validity filter) |
| `ca-sibling.cer` | `ca-p384`'s subject with another key (the pinned CA's sibling) |
| `ca-other.cer` | Another CA, never pinned |
| `ca-expired.cer` | A CA valid only in 2020 |
| `ca-rsa2048.cer` | A CA with an RSA-2048 key |
| `not-ca.cer` | `basicConstraints` `cA` false (with `keyCertSign`) |
| `ca-no-bc.cer` | No `basicConstraints` |
| `ca-no-certsign.cer` | `cA` true, key usage without `keyCertSign` |
| `ca-eku-server.cer` | A CA whose extended key usage is `serverAuth` only (not a timestamping CA) |
| `ca-eku-any.cer` | A CA whose extended key usage is `anyExtendedKeyUsage` (non-critical) |
| `ca-eku-tsa.cer` | A CA whose extended key usage is `serverAuth` and `timeStamping` (critical) |
| `subca.cer` | A CA issued by `ca-p384` (a two-level chain) |
| `leaf-p384.{cer,pk8}` | Valid: P-384 leaf, critical `timeStamping` EKU, by `ca-p384` |
| `leaf-rsa3072.{cer,pk8}` | Valid: RSA-3072 leaf by `ca-rsa3072` (`sha256WithRSAEncryption`) |
| `leaf-sha512.cer` | Valid: `leaf-p384`'s key, by `ca-rsa3072` with `sha512WithRSAEncryption` |
| `leaf-no-bc.cer` | Valid: no `basicConstraints` |
| `leaf-ecdsa-sha256.cer` | Rejected: `ca-p384` signed it with `ecdsa-with-SHA256` |
| `leaf-no-eku.cer`, `leaf-eku-noncritical.cer`, `leaf-eku-extra.cer` | Rejected: no EKU; not critical; adds `codeSigning` |
| `leaf-ca.cer` | Rejected: a CA (`cA` true) with the timestamping EKU |
| `leaf-rsa2048.{cer,pk8}` | Rejected: RSA-2048 |
| `leaf-expired.cer` | Rejected: valid only in 2020 |
| `leaf-sibling.cer`, `leaf-other.cer` | Rejected: issued by `ca-sibling`; by `ca-other` |
| `leaf-under-expired-ca.cer`, `leaf-under-weak-ca.cer`, `leaf-under-not-ca.cer`, `leaf-under-no-bc.cer`, `leaf-under-no-certsign.cer` | Rejected: issued by the CA of that name |
| `leaf-under-eku-server.cer` | Rejected: issued by `ca-eku-server` |
| `leaf-under-eku-any.cer`, `leaf-under-eku-tsa.cer` | Valid: issued by `ca-eku-any`; by `ca-eku-tsa` |
| `leaf-two-level.cer` | Rejected under `ca-p384`: issued by `subca` |

Every P-384 leaf shares `leaf-p384`'s key, and the tests sign with it as whichever certificate
the case needs. A leaf whose signature doesn't verify is `leaf-p384` with one bit flipped, and a
leaf whose outer `signatureAlgorithm` differs from its `tbsCertificate.signature` is `leaf-sha512`
or `leaf-p384` with that field rewritten, both built in `tests/ca_pins.rs`.

## `public/`: real public authorities

One `TimeStampResp` from each public RFC 3161 authority that answered, fetched on 2026-12-10
(UTC) with the request in [`public/request.tsq`](public/request.tsq) (the checkpoint above;
SHA-256, `certReq`, no nonce, no policy). Nothing else was sent: no identifying data and no
headers beyond `curl`'s defaults and the content type.

```sh
curl -sS -H 'Content-Type: application/timestamp-query' \
  --data-binary @crates/rpl-tsa/tests/fixtures/public/request.tsq \
  -o crates/rpl-tsa/tests/fixtures/public/NAME.tsr URL
```

The tests pin each authority by its signing certificate's SHA-256, below. A fresh fetch gives a
new `genTime` and possibly a new certificate, so update `tests/public_tsa.rs` if you replace a
file.

| Name | URL | Signing certificate (subject CN) | Key and SignerInfo algorithm | Meets D51 | Certificate validity (UTC) | Certificate SHA-256 |
| --- | --- | --- | --- | --- | --- | --- |
| `digicert` | `http://timestamp.digicert.com` | DigiCert SHA256 RSA4096 Timestamp Responder 2026 1 | RSA-4096, PKCS#1 v1.5, SHA-256 | yes | 2026-08-05 – 2037-11-04 | `2da09da7f4131f9fe72db6c5e6e9c9656755af043f1ea742cc0d2120e141ebfc` |
| `sectigo` | `http://timestamp.sectigo.com` | Sectigo Public Time Stamping Signer R37 | RSA-4096, PKCS#1 v1.5, SHA-384 | yes | 2026-03-25 – 2037-06-24 | `d14751ba71cd8883e560166406cf62cd229a5fe91e308d301976feb23ea90156` |
| `sectigo-qualified` | `http://timestamp.sectigo.com/qualified` | Sectigo Qualified Time Stamping Signer #3 | RSA-4096, PKCS#1 v1.5, SHA-384 | yes | 2023-05-03 – 2034-08-02 | `4ffc3bcb2da5c1623a5e98714df0c4e9ca622db07cb0eb6b2083388a0602029d` |
| `globalsign` | `http://timestamp.globalsign.com/tsa/r6advanced1` | Globalsign R45 TSA for CodeSign 202610 | RSA-3072, PKCS#1 v1.5, SHA-384 | yes | 2026-10-22 – 2038-01-17 | `a08431efedcf2ff28b30bcbfa35155d84435e3306e34323d168d60aaf3c34214` |
| `entrust` | `http://timestamp.entrust.net/TSS/RFC3161sha2TS` | Sectigo Public Time Stamping Signer R37 (the same certificate as `sectigo`) | RSA-4096, PKCS#1 v1.5, SHA-384 | yes | 2026-03-25 – 2037-06-24 | `d14751ba71cd8883e560166406cf62cd229a5fe91e308d301976feb23ea90156` |
| `microsoft` | `http://timestamp.acs.microsoft.com` | Microsoft Public RSA Time Stamping Authority | RSA-4096, PKCS#1 v1.5, SHA-256 | yes | 2026-09-17 – 2027-09-14 | `6cf6097eab57f480e0d28524f44ab0b7505e6c9c79d6e27f305e52c75b2e25c3` |
| `certum` | `http://time.certum.pl` | Certum Timestamp 2026 | RSA-4096, PKCS#1 v1.5, SHA-384 | yes | 2026-03-11 – 2036-02-27 | `85be90e10ad2438d7cc928b6af48b09ab208177cecf8b0126c58d3910525c43c` |
| `identrust` | `http://timestamp.identrust.com` | TrustID Timestamp Authority | RSA-4096, PKCS#1 v1.5, SHA-256 | yes | 2026-11-17 – 2028-02-16 | `01b9bdfaaf79c158db3b8a6ec4806fd504d552c2062bad21663b9143cb73d119` |
| `quovadis` | `http://ts.quovadisglobal.com/ch` | tsach2025rsa3072-3.digicert.eu (DigiCert Switzerland AG) | RSA-3072, PKCS#1 v1.5, SHA-256 | yes | 2025-11-07 – 2028-11-07 | `e6ff32c83d4ded059d15af72543f47656a13e0fee0cecd714ed1eb17c7cfb71b` |
| `apple` | `http://timestamp.apple.com/ts01` | Timestamp Signer MR02 | RSA-2048, PKCS#1 v1.5, SHA-1 | **no** (RSA-2048) | 2026-11-27 – 2027-01-08 | `e5c45cfb0b0fa0c4b80da6ecf8818b56ab7abfc7143fb667f425714855c8c4fb` |
| `sslcom` | `http://ts.ssl.com` | SSL.com Timestamping Unit 2026 E1 | ECDSA P-256, SHA-256 | **no** (P-256) | 2026-06-12 – 2036-06-09 | `574fea17aafa5e7c6a2b9b08c998b1735e450b3873ca44e6a24ca0930e63f3b0` |

The six D61 authorities' tokens all carry the certificate that issued their signing
certificate, and `tests/public_tsa.rs` also pins them by it (`PinKind::IssuingCa`, genesis
format 3):

| Name | Issuing CA (subject CN) | Key | Issuing CA SHA-256 |
| --- | --- | --- | --- |
| `digicert` | DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1 | RSA-4096 | `ca0b1554ecd901ea19dcad8749e9f2648c8d6dfcea1add9d2c2109415bb82ccd` |
| `sectigo` (and `entrust`) | Sectigo Public Time Stamping CA R41 | RSA-4096 | `38b52fe70bdde4ecf34d77498d7cbfe48efd83294dca04de01868f7735d2db79` |
| `globalsign` | GlobalSign Offline R45 Timestamping CA 2025 | RSA-4096 | `52373a21b95b5e6de12a2bcf0ffb7d6a633b4caad725f64f6236fbe989dbc29e` |
| `microsoft` | Microsoft Public RSA Timestamping CA 2020 | RSA-4096 | `36e731cfa9bfd69dafb643809f6dec500902f7197daeaad86ea0159a2268a2b8` |
| `certum` | Certum Timestamping 2021 CA | RSA-4096 | `f882effc16de28d508c092e35825b00242cf963071c279ef09310d9d95784b35` |
| `identrust` | TrustID Timestamping CA 6 | RSA-4096 | `33543a2cb830cc879ec1fe9270607e329ff9ae120ba9d8fc2cdb5bfafbd641b3` |

Each CA signed its leaf with `sha256WithRSAEncryption` (DigiCert, IdenTrust) or
`sha384WithRSAEncryption` (the others); none uses RSA-PSS.

`http://rfc3161timestamp.globalsign.com/advanced` answered with the same certificate as
`globalsign`, so only one is kept. `https://freetsa.org/tsr` answered HTTP 500 and
`http://tsa.swisssign.net` a redirect, so neither has a fixture. Every committed token also
verifies with `openssl ts -verify -partial_chain`, given its signing certificate as the trust
anchor.

## `samples/`: more real tokens from the six D61 authorities

One response from each of DigiCert, Sectigo, GlobalSign, Microsoft, Certum and IdenTrust (two
from Microsoft, whose responses came from two more per-HSM leaves than `public/microsoft.tsr`),
picked from six requests per authority made later on 2026-12-10 (UTC) with
[`samples/request.tsq`](samples/request.tsq): SHA-256 over 32 random bytes, `certReq`, no nonce.
Every one of the 36 responses carried its issuing CA and verified under the six issuing-CA pins
in `tests/public_tsa.rs`; the committed ones are the first of each authority's six and
Microsoft's third. The tests check their imprint against that request.
