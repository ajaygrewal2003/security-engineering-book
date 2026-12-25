#!/usr/bin/env bash
# Generates a tiny PKI for the lab into <outdir>:
#   ca.crt/key            - the mesh CA (trust domain acme.internal)
#   ledger.crt/key        - server   spiffe://acme.internal/ns/payments/sa/ledger  (+ DNS:localhost, IP:127.0.0.1)
#   billing.crt/key       - client   spiffe://acme.internal/ns/payments/sa/billing   (authorized)
#   frontend.crt/key      - client   spiffe://acme.internal/ns/web/sa/frontend       (valid, NOT authorized)
#   rogue-ca.crt/key + rogue-billing.crt/key - attacker's own CA, cert CLAIMING to be billing
# Usage: gen_certs.sh <outdir>
set -eu
out=$1; mkdir -p "$out"; cd "$out"
OSSL="openssl"
mkca() { # name cn
  $OSSL req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -keyout "$1.key" -out "$1.crt" -subj "/O=$2/CN=$2" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" 2>/dev/null
}
leaf() { # name ca san eku
  $OSSL req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" -subj "/O=acme/CN=$1" 2>/dev/null
  # AKI/SKI are required by strict verifiers (Python 3.13+ sets VERIFY_X509_STRICT by default).
  printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n" "$4" "$3" > "$1.ext"
  $OSSL x509 -req -in "$1.csr" -CA "$2.crt" -CAkey "$2.key" -CAcreateserial -days 1 -out "$1.crt" -extfile "$1.ext" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}
mkca ca "acme mesh CA"
leaf ledger   ca "URI:spiffe://acme.internal/ns/payments/sa/ledger,DNS:localhost,IP:127.0.0.1" "serverAuth"
leaf billing  ca "URI:spiffe://acme.internal/ns/payments/sa/billing" "clientAuth"
leaf frontend ca "URI:spiffe://acme.internal/ns/web/sa/frontend" "clientAuth"
mkca rogue-ca "acme mesh CA"     # same name as the real CA - names are not trust
leaf rogue-billing rogue-ca "URI:spiffe://acme.internal/ns/payments/sa/billing" "clientAuth"
chmod 600 *.key
echo "PKI written to $out"
