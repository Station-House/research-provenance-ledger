#!/bin/sh
# Regenerates the TEST-ONLY timestamp-authority fixtures in this directory with OpenSSL 3.4 or
# later (for -not_before/-not_after). None is, or may become, a real authority or CA. See
# README.md.
#
# - NAME.pk8: the authorities' P-384 signing keys (a to d; d2 is d's second). Kept if present,
#   since the seal-record test vector (tests/vectors/seal-record-v1.txt) signs with them;
#   delete them to rotate (and regenerate that vector).
# - ca/NAME.cer: authority NAME's issuing CA (self-signed P-384, its key deleted): the
#   format-3 (issuing-CA) pins.
# - NAME.cer: NAME's signing certificate, issued by ca/NAME.cer.
# - legacy/NAME.cer: NAME's signing certificate from a throwaway root, never carried with it:
#   the format-2 (signing-certificate) pins the seal-record vector uses. Kept if present (pass
#   --legacy to regenerate them, and then that vector).
#
# The tests sign their own RFC 3161 tokens with the keys (tests/common/tsa.rs) and hash the
# committed certificates, so nothing else needs updating.
set -eu
cd "$(dirname "$0")"
mkdir -p ca legacy
NB=20260101000000Z
NA=20360101000000Z
NAMES="a b c d d2"

for name in $NAMES; do
  if [ ! -f "$name.pk8" ]; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$name.key"
    openssl pkcs8 -topk8 -nocrypt -in "$name.key" -outform DER -out "$name.pk8"
  fi
  openssl pkey -inform DER -in "$name.pk8" -out "$name.key"
done

# issue NAME CA OUT: NAME's signing certificate, issued by CA.pem with CA.key.
issue() {
  openssl req -new -key "$1.key" -subj "/O=RPL test fixtures/CN=TEST-ONLY TSA $1" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -sha384 \
    -not_before $NB -not_after $NA -extfile ext.cnf -extensions ext_tsa -out "$3.pem"
  openssl x509 -in "$3.pem" -outform DER -out "$3.cer"
  rm "$1.csr" "$3.pem"
}

# Format 3: one issuing CA per authority certificate.
for name in $NAMES; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "ca-$name.key"
  openssl req -x509 -new -key "ca-$name.key" -sha384 \
    -subj "/O=RPL test fixtures/CN=TEST-ONLY TSA issuing CA $name" \
    -not_before $NB -not_after $NA -config ext.cnf -extensions ext_ca -out "ca-$name.pem"
  openssl x509 -in "ca-$name.pem" -outform DER -out "ca/$name.cer"
  issue "$name" "ca-$name" "$name"
  rm "ca-$name.key" "ca-$name.pem"
done

# Format 2: signing certificates from one throwaway root.
if [ "${1:-}" = --legacy ] || [ ! -f legacy/a.cer ]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out root.key
  openssl req -x509 -new -key root.key -sha384 -subj "/O=RPL test fixtures/CN=TEST-ONLY TSA root" \
    -not_before $NB -not_after $NA -config ext.cnf -extensions ext_ca -out root.pem
  for name in $NAMES; do
    issue "$name" root "legacy/$name"
  done
  rm root.key root.pem
fi
rm -f ./*.key ./*.srl
