#!/usr/bin/env bash
# A republish keeps the published secret: tls.crt is still the certificate copied before the
# republish, and it parses, belongs to tls.key and verifies against ca.crt.
set -euo pipefail

dir=/stackable/tls
openssl x509 -in "$dir/tls.crt" -noout
openssl pkey -in "$dir/tls.key" -noout

before=$(openssl x509 -in /tmp/tls-before-republish.crt -noout -fingerprint -sha256)
after=$(openssl x509 -in "$dir/tls.crt" -noout -fingerprint -sha256)
if [ "$before" != "$after" ]; then
    echo "FAIL: the republish replaced tls.crt, so it issued a new secret" >&2
    exit 1
fi

cert_key=$(openssl x509 -in "$dir/tls.crt" -noout -pubkey | openssl sha256)
key=$(openssl pkey -in "$dir/tls.key" -pubout | openssl sha256)
if [ "$cert_key" != "$key" ]; then
    echo "FAIL: tls.key is not the key of tls.crt" >&2
    exit 1
fi
openssl verify -CAfile "$dir/ca.crt" "$dir/tls.crt"
