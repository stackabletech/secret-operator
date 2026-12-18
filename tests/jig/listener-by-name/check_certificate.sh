#!/usr/bin/env bash
# Runs inside the consumer. Usage: check_certificate.sh <address the Listener reports>
set -euo pipefail

address=$1

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

sans=$(openssl x509 -in /stackable/tls/tls.crt -noout -ext subjectAltName)
grep -q -F "$address" <<< "$sans" || fail "tls.crt has no SAN for $address: $sans"
openssl verify -CAfile /stackable/tls/ca.crt /stackable/tls/tls.crt >/dev/null \
    || fail "tls.crt does not verify against the ca.crt beside it"
