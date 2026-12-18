#!/usr/bin/env bash
# Runs inside secret-consumer. Each volume has to hold the CA and nothing else, in its format.
# Hidden files do not count: secret-operator writes an empty marker into every volume it has finished
# publishing (stackabletech/secret-operator#773).
set -euo pipefail

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

files=$(cd /stackable/ca/pem && find . -maxdepth 1 -type f -not -name '.*' -printf '%f\n' | sort | tr '\n' ' ')
[ "$files" = "ca.crt " ] || fail "/stackable/ca/pem holds '$files', expected only ca.crt"
subject=$(openssl x509 -in /stackable/ca/pem/ca.crt -noout -subject | sed -e 's/^subject=//')
[ "$subject" = "CN=non-sensitive-data root" ] || fail "ca.crt is '$subject'"

files=$(cd /stackable/ca/pkcs12 && find . -maxdepth 1 -type f -not -name '.*' -printf '%f\n' | sort | tr '\n' ' ')
[ "$files" = "truststore.p12 " ] || fail "/stackable/ca/pkcs12 holds '$files', expected only truststore.p12"
subject=$(openssl pkcs12 -in /stackable/ca/pkcs12/truststore.p12 -passin pass: -nokeys -legacy 2>/dev/null \
    | openssl x509 -noout -subject | sed -e 's/^subject=//')
[ "$subject" = "CN=non-sensitive-data root" ] || fail "truststore.p12 holds '$subject'"

echo "all checks passed"
