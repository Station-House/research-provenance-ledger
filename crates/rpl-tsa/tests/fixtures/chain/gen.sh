#!/bin/sh
# Regenerates the TEST-ONLY issuing-CA fixtures in this directory with OpenSSL 3.4 or later (for
# -not_before/-not_after). None is, or may become, a real timestamp authority or CA: every
# subject says TEST-ONLY. See ../README.md for what each file is.
#
# Keys and certificates change on every run (fresh keys, random serials and ECDSA nonces); the
# tests read every certificate and hash it, so nothing else needs updating. Only the leaf keys
# the tests sign tokens with are kept (*.pk8); the CA keys are deleted.
set -eu
cd "$(dirname "$0")"
rm -f ./*.cer ./*.pk8 ./*.key ./*.pem ./*.csr ./*.srl

NB=20260101000000Z
NA=20360101000000Z
P384="-algorithm EC -pkeyopt ec_paramgen_curve:P-384"
RSA3072="-algorithm RSA -pkeyopt rsa_keygen_bits:3072"
RSA2048="-algorithm RSA -pkeyopt rsa_keygen_bits:2048"
subj() { echo "/O=RPL test fixtures/CN=TEST-ONLY $1"; }

# The root (not pinned by any test as an issuer of a leaf; it issues the CAs).
openssl genpkey $P384 -out root.key
openssl req -x509 -new -key root.key -sha384 -subj "$(subj 'chain root')" \
  -not_before $NB -not_after $NA -config chain.cnf -extensions ext_root -out root.pem

# cert NAME KEY SUBJECT ISSUER EXTENSIONS DIGEST [NOT-BEFORE NOT-AFTER]: NAME.pem, signed by
# ISSUER.pem with ISSUER.key.
cert() {
  openssl req -new -key "$2.key" -subj "$(subj "$3")" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" -"$6" \
    -not_before "${7:-$NB}" -not_after "${8:-$NA}" \
    -extfile chain.cnf -extensions "$5" -out "$1.pem"
  rm "$1.csr"
}
key() { openssl genpkey $2 -out "$1.key"; }

# The pinned issuing CAs, P-384 and RSA-3072, and the CAs the negative cases need.
key ca-p384 "$P384";        cert ca-p384 ca-p384 'issuing CA P-384' root ext_ca sha384
key ca-rsa3072 "$RSA3072";  cert ca-rsa3072 ca-rsa3072 'issuing CA RSA-3072' root ext_ca sha384
cert ca-p384-reissued ca-p384 'issuing CA P-384' root ext_ca sha384   # ca-p384's subject and key, another certificate
cert ca-p384-reissued-expired ca-p384 'issuing CA P-384' root ext_ca sha384 20200101000000Z 20210101000000Z   # the same, valid only in 2020
key ca-sibling "$P384";     cert ca-sibling ca-sibling 'issuing CA P-384' root ext_ca sha384   # ca-p384's subject, another key
key ca-other "$P384";       cert ca-other ca-other 'issuing CA other' root ext_ca sha384
key ca-expired "$P384";     cert ca-expired ca-expired 'issuing CA expired' root ext_ca sha384 20200101000000Z 20210101000000Z
key ca-rsa2048 "$RSA2048";  cert ca-rsa2048 ca-rsa2048 'issuing CA RSA-2048' root ext_ca sha384
key not-ca "$P384";         cert not-ca not-ca 'not a CA' root ext_not_ca sha384
key ca-no-bc "$P384";       cert ca-no-bc ca-no-bc 'CA without basicConstraints' root ext_ca_no_bc sha384
key ca-no-certsign "$P384"; cert ca-no-certsign ca-no-certsign 'CA without keyCertSign' root ext_ca_no_certsign sha384
key ca-eku-server "$P384";  cert ca-eku-server ca-eku-server 'issuing CA with EKU serverAuth' root ext_ca_eku_server sha384
key ca-eku-any "$P384";     cert ca-eku-any ca-eku-any 'issuing CA with EKU anyExtendedKeyUsage' root ext_ca_eku_any sha384
key ca-eku-tsa "$P384";     cert ca-eku-tsa ca-eku-tsa 'issuing CA with EKU serverAuth and timeStamping' root ext_ca_eku_tsa sha384
key subca "$P384";          cert subca subca 'sub-CA under the P-384 CA' ca-p384 ext_subca sha384

# The leaves. Every P-384 leaf shares the key leaf-p384.key (each certificate has its own
# serial and subject, so a SignerIdentifier names exactly one).
key leaf-p384 "$P384"
key leaf-rsa3072 "$RSA3072"
key leaf-rsa2048 "$RSA2048"
cert leaf-p384              leaf-p384    'TSA P-384'                  ca-p384        ext_tsa             sha384  # valid
cert leaf-rsa3072           leaf-rsa3072 'TSA RSA-3072'               ca-rsa3072     ext_tsa             sha256  # valid
cert leaf-sha512            leaf-p384    'TSA P-384 under RSA SHA-512' ca-rsa3072    ext_tsa             sha512  # valid
cert leaf-no-bc             leaf-p384    'TSA without basicConstraints' ca-p384      ext_tsa_no_bc       sha384  # valid
cert leaf-ecdsa-sha256      leaf-p384    'TSA ECDSA SHA-256'          ca-p384        ext_tsa             sha256  # rejected: ecdsa-with-SHA256
cert leaf-no-eku            leaf-p384    'TSA without EKU'            ca-p384        ext_no_eku          sha384  # rejected
cert leaf-eku-noncritical   leaf-p384    'TSA EKU non-critical'       ca-p384        ext_eku_noncritical sha384  # rejected
cert leaf-eku-extra         leaf-p384    'TSA EKU extra'              ca-p384        ext_eku_extra       sha384  # rejected
cert leaf-ca                leaf-p384    'TSA that is a CA'           ca-p384        ext_leaf_ca         sha384  # rejected
cert leaf-rsa2048           leaf-rsa2048 'TSA RSA-2048'               ca-p384        ext_tsa             sha384  # rejected: weak key
cert leaf-expired           leaf-p384    'TSA expired'                ca-p384        ext_tsa             sha384 20200101000000Z 20210101000000Z
cert leaf-sibling           leaf-p384    'TSA under the sibling CA'   ca-sibling     ext_tsa             sha384  # rejected
cert leaf-other             leaf-p384    'TSA under another CA'       ca-other       ext_tsa             sha384  # rejected
cert leaf-under-expired-ca  leaf-p384    'TSA under the expired CA'   ca-expired     ext_tsa             sha384  # rejected
cert leaf-under-weak-ca     leaf-p384    'TSA under the RSA-2048 CA'  ca-rsa2048     ext_tsa             sha384  # rejected
cert leaf-under-not-ca      leaf-p384    'TSA under a non-CA'         not-ca         ext_tsa             sha384  # rejected
cert leaf-under-no-bc       leaf-p384    'TSA under a CA without basicConstraints' ca-no-bc ext_tsa      sha384  # rejected
cert leaf-under-no-certsign leaf-p384    'TSA under a CA without keyCertSign' ca-no-certsign ext_tsa     sha384  # rejected
cert leaf-under-eku-server  leaf-p384    'TSA under the serverAuth-EKU CA' ca-eku-server ext_tsa    sha384  # rejected
cert leaf-under-eku-any     leaf-p384    'TSA under the anyExtendedKeyUsage CA' ca-eku-any ext_tsa   sha384  # valid
cert leaf-under-eku-tsa     leaf-p384    'TSA under the timeStamping-EKU CA' ca-eku-tsa  ext_tsa     sha384  # valid
cert leaf-two-level         leaf-p384    'TSA two levels down'        subca          ext_tsa             sha384  # rejected

for f in ./*.pem; do
  openssl x509 -in "$f" -outform DER -out "${f%.pem}.cer"
done
for f in leaf-p384 leaf-rsa3072 leaf-rsa2048; do
  openssl pkcs8 -topk8 -nocrypt -in "$f.key" -outform DER -out "$f.pk8"
done
rm -f ./*.key ./*.pem ./*.srl
