#!/bin/sh
# Regenerates the TEST-ONLY local fixtures in this directory with `xxd` and OpenSSL 3.4 or later (for
# `-not_before`/`-not_after`). Every key and certificate here is a throwaway test fixture: none
# is, or may become, a real timestamp authority. See ../README.md.
#
# Keys, certificates and tokens change on every run (fresh keys, current time, random ECDSA
# nonces); the tests read the certificates' hashes from the files, so nothing else needs
# updating.
set -eu
cd "$(dirname "$0")"
rm -f ./*.key ./*.pem ./*.tsr ./*.tsq serial

# The fixed public test checkpoint: origin example.org/rpl-test, size 1, root = 32 zero bytes.
printf 'example.org/rpl-test\n1\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' > checkpoint.txt

# Requests. `request.tsq`: SHA-256, certReq, no nonce (as `openssl ts -query -no_nonce`).
# `request-nonce.tsq`: the same with nonce 0x0102...10, exactly as
# `TimeStampRequest::for_checkpoint("example.org/rpl-test", 1, &[0; 32], Some([1, 2, ..., 16]))`.
openssl ts -query -data checkpoint.txt -sha256 -cert -no_nonce -out request.tsq
printf '%s' 304b0201013031300d06096086480165030402010500042051020804d7117bcc02dfcda09655b8f5959c9dd906bd7b3d304fff2af91a578702100102030405060708090a0b0c0d0e0f100101ff \
  | xxd -r -p > request-nonce.tsq
# A SHA-1 request, which the authorities below refuse (a rejection response).
openssl ts -query -data checkpoint.txt -sha1 -cert -no_nonce -out request-sha1.tsq

# Test CA (P-384), valid 2026-01-01 to 2036-01-01.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out ca.key
openssl req -x509 -new -key ca.key -sha384 -subj "/O=RPL test fixtures/CN=TEST-ONLY TSA root" \
  -not_before 20260101000000Z -not_after 20360101000000Z \
  -config tsa.cnf -extensions ext_ca -out ca.pem

# leaf NAME KEYGEN-ARGS EXTENSION-SECTION NOT-BEFORE NOT-AFTER
leaf() {
  openssl genpkey $2 -out "$1.key"
  openssl req -new -key "$1.key" -subj "/O=RPL test fixtures/CN=TEST-ONLY TSA $1" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -sha384 \
    -not_before "$4" -not_after "$5" -extfile tsa.cnf -extensions "$3" -out "$1.pem"
  rm "$1.csr"
}
RSA3072="-algorithm RSA -pkeyopt rsa_keygen_bits:3072"
RSA2048="-algorithm RSA -pkeyopt rsa_keygen_bits:2048"
P384="-algorithm EC -pkeyopt ec_paramgen_curve:P-384"
P256="-algorithm EC -pkeyopt ec_paramgen_curve:P-256"
NB=20260101000000Z
NA=20360101000000Z
leaf rsa3072         "$RSA3072" ext_tsa             $NB $NA   # valid
leaf p384            "$P384"    ext_tsa             $NB $NA   # valid
leaf rsa2048         "$RSA2048" ext_tsa             $NB $NA   # rejected: RSA-2048
leaf p256            "$P256"    ext_tsa             $NB $NA   # rejected: P-256
leaf eku-noncritical "$P384"    ext_eku_noncritical $NB $NA   # rejected: EKU not critical
leaf eku-extra       "$P384"    ext_eku_extra       $NB $NA   # rejected: EKU has codeSigning
leaf ku-bad          "$P384"    ext_ku_bad          $NB $NA   # rejected: keyAgreement only
leaf expired         "$P384"    ext_tsa 20200101000000Z 20210101000000Z  # rejected: expired

# Tokens (TimeStampResp). OpenSSL refuses to sign with the three bad-EKU/KU certificates, so the
# tests build those tokens themselves (tests/common/mod.rs).
echo 01 > serial
# reply SECTION QUERY OUT SIGNER-DIGEST (`ts -reply` signs with SHA-256 unless told otherwise,
# whatever the section's `signer_digest` says).
reply() { openssl ts -reply -config tsa.cnf -section "$1" -queryfile "$2" -out "$3" "-$4"; }
reply rsa3072     request-nonce.tsq rsa3072.tsr     sha256 # RSA-3072, SHA-256, ESSCertID (SHA-1), nonce, accuracy, tsa name, ordering, fractional genTime
reply p384        request.tsq       p384.tsr        sha384 # P-384, SHA-384, ESSCertIDv2 (SHA-256)
reply p384_sha256 request.tsq       p384-sha256.tsr sha256 # rejected: ECDSA P-384 with SHA-256
reply rsa2048     request.tsq       rsa2048.tsr     sha256 # rejected: RSA-2048
reply p256        request.tsq       p256.tsr        sha256 # rejected: P-256
reply expired     request.tsq       expired.tsr     sha384 # rejected: genTime after notAfter
reply p384        request-sha1.tsq  rejection.tsr   sha384 # status 2 (rejection), badAlg
rm serial

# DER copies of the certificates, for hashing and out-of-band use.
for f in ca rsa3072 p384 rsa2048 p256 eku-noncritical eku-extra ku-bad expired; do
  openssl x509 -in "$f.pem" -outform DER -out "$f.cer"
done
# PKCS#8 DER copies of the keys the tests sign with.
for f in rsa3072 p384 eku-noncritical eku-extra ku-bad expired; do
  openssl pkcs8 -topk8 -nocrypt -in "$f.key" -outform DER -out "$f.pk8"
done
rm -f ./*.key ./*.pem
