#!/usr/bin/env bash
# Runs inside truststore-consumer. Both TrustStores have to hold the CA certificates of the class
# they name, and nothing else.
set -euo pipefail

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# One SHA-256 fingerprint per line, for every certificate in a PEM bundle.
fingerprints() {
    while openssl x509 -noout -fingerprint -sha256 2>/dev/null; do :; done | sort
}

# The CA Secret holds every CA the class trusts, as `<n>.ca.crt`.
expected=$(cat /stackable/ca/*.ca.crt | fingerprints)
[ -n "$expected" ] || fail "the CA Secret holds no certificate"

actual=$(fingerprints < /stackable/truststore-pem/ca.crt)
[ "$actual" = "$expected" ] || fail "truststore-pem holds"$'\n'"$actual"$'\n'"expected the class's CAs"$'\n'"$expected"

actual=$(openssl pkcs12 -in /stackable/truststore-pkcs12/truststore.p12 -passin pass: -nokeys -legacy 2>/dev/null | fingerprints)
[ "$actual" = "$expected" ] || fail "truststore-pkcs12 holds"$'\n'"$actual"$'\n'"expected the class's CAs"$'\n'"$expected"

echo "all checks passed"
