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

`http://rfc3161timestamp.globalsign.com/advanced` answered with the same certificate as
`globalsign`, so only one is kept. `https://freetsa.org/tsr` answered HTTP 500 and
`http://tsa.swisssign.net` a redirect, so neither has a fixture. Every committed token also
verifies with `openssl ts -verify -partial_chain`, given its signing certificate as the trust
anchor.
