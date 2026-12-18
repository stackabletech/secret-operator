#!/usr/bin/env bash
# Runs inside a consumer. Usage: check_cas.sh <number of CAs the volumes have to trust>
set -euo pipefail

expected=$1

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

count_certs() {
    grep -c -- '-----BEGIN CERTIFICATE-----' || true
}

pem_cas=$(count_certs < /stackable/pem/ca.crt)
[ "$pem_cas" = "$expected" ] || fail "/stackable/pem/ca.crt holds $pem_cas certificates, expected $expected"

# secret-operator encrypts the truststore with RC2, which OpenSSL 3 reads only with -legacy.
p12_cas=$(openssl pkcs12 -legacy -in /stackable/pkcs12/truststore.p12 -passin pass: -nokeys | count_certs)
[ "$p12_cas" = "$expected" ] || fail "truststore.p12 holds $p12_cas certificates, expected $expected"

openssl pkcs12 -legacy -in /stackable/pkcs12/keystore.p12 -passin pass: -nodes -out /tmp/keystore.pem \
    || fail "keystore.p12 cannot be read"
grep -q -- '-----BEGIN PRIVATE KEY-----' /tmp/keystore.pem || fail "keystore.p12 holds no private key"

# The leaf has to be signed by the CA that expires first, because that is the one every pod issued
# before the rotation trusts.
mkdir -p /tmp/cas
rm -f /tmp/cas/*
awk '/-----BEGIN CERTIFICATE-----/ { n++ } { print > ("/tmp/cas/" n ".pem") }' /stackable/pem/ca.crt
oldest=$(for ca in /tmp/cas/*.pem; do
    echo "$(date -d "$(openssl x509 -in "$ca" -noout -enddate | sed -e 's/^notAfter=//')" +%s) $ca"
done | sort -n | head -n 1 | cut -d ' ' -f 2)
openssl verify -CAfile "$oldest" /stackable/pem/tls.crt >/dev/null \
    || fail "tls.crt is not signed by the CA that expires first: $(openssl x509 -in /stackable/pem/tls.crt -noout -issuer)"
