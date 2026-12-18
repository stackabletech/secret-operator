#!/usr/bin/env bash
# Runs inside the consumer. A republish rewrites the key and certificate in place, and the two have
# to parse and belong together afterwards.
set -euo pipefail

dir=/stackable/tls
openssl x509 -in "$dir/tls.crt" -noout
openssl pkey -in "$dir/tls.key" -noout
cert_key=$(openssl x509 -in "$dir/tls.crt" -noout -pubkey | openssl sha256)
key=$(openssl pkey -in "$dir/tls.key" -pubout | openssl sha256)
if [ "$cert_key" != "$key" ]; then
    echo "FAIL: tls.key is not the key of tls.crt" >&2
    exit 1
fi
openssl verify -CAfile "$dir/ca.crt" "$dir/tls.crt"
