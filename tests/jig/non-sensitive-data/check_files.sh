#!/usr/bin/env bash
# Runs inside secret-consumer. Usage: check_files.sh <directory holding pem/ and pkcs12/>
# Each volume has to hold the CA and nothing else, in its format.
# Hidden files do not count: secret-operator writes an empty marker into every volume it has finished
# publishing (stackabletech/secret-operator#773).
set -euo pipefail

dir=$1

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

files=$(cd "$dir/pem" && find . -maxdepth 1 -type f -not -name '.*' -printf '%f\n' | sort | tr '\n' ' ')
[ "$files" = "ca.crt " ] || fail "$dir/pem holds '$files', expected only ca.crt"
subject=$(openssl x509 -in "$dir/pem/ca.crt" -noout -subject | sed -e 's/^subject=//')
[ "$subject" = "CN=non-sensitive-data root" ] || fail "$dir/pem/ca.crt is '$subject'"

files=$(cd "$dir/pkcs12" && find . -maxdepth 1 -type f -not -name '.*' -printf '%f\n' | sort | tr '\n' ' ')
[ "$files" = "truststore.p12 " ] || fail "$dir/pkcs12 holds '$files', expected only truststore.p12"
subject=$(openssl pkcs12 -in "$dir/pkcs12/truststore.p12" -passin pass: -nokeys -legacy 2>/dev/null \
    | openssl x509 -noout -subject | sed -e 's/^subject=//')
[ "$subject" = "CN=non-sensitive-data root" ] || fail "$dir/pkcs12/truststore.p12 holds '$subject'"

echo "all checks passed"
