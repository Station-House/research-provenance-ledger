#!/bin/sh
# Regenerates the TEST-ONLY timestamp-authority certificates and keys in this directory with
# OpenSSL 3.4 or later (for -not_before/-not_after). None is, or may become, a real authority.
# The tests sign their own RFC 3161 tokens with these keys (tests/common/tsa.rs) and read the
# certificates' hashes from the files, so nothing else needs updating after a regeneration.
set -eu
cd "$(dirname "$0")"
rm -f ./*.cer ./*.pk8

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out ca.key
openssl req -x509 -new -key ca.key -sha384 -subj "/O=RPL test fixtures/CN=TEST-ONLY TSA root" \
  -not_before 20260101000000Z -not_after 20360101000000Z \
  -config ext.cnf -extensions ext_ca -out ca.pem

# Four authorities (a to d); d2 is d's second certificate (two pins, D56).
for name in a b c d d2; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$name.key"
  openssl req -new -key "$name.key" -subj "/O=RPL test fixtures/CN=TEST-ONLY TSA $name" -out "$name.csr"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -sha384 \
    -not_before 20260101000000Z -not_after 20360101000000Z \
    -extfile ext.cnf -extensions ext_tsa -out "$name.pem"
  openssl x509 -in "$name.pem" -outform DER -out "$name.cer"
  openssl pkcs8 -topk8 -nocrypt -in "$name.key" -outform DER -out "$name.pk8"
  rm "$name.csr" "$name.pem" "$name.key"
done
rm -f ca.key ca.pem ca.srl
