#!/usr/bin/env bash
# Runs inside tls-consumer. Usage: check_certificate.sh <namespace>
set -euo pipefail

namespace=$1
cert=/stackable/tls/tls.crt
ca=/stackable/tls/ca.crt

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

san="DNS:my-tls-service.$namespace.svc.cluster.local"
openssl x509 -in "$cert" -noout -ext subjectAltName | grep -q -F "$san" \
    || fail "$cert has no $san: $(openssl x509 -in "$cert" -noout -ext subjectAltName)"

issuer=$(openssl x509 -in "$cert" -noout -issuer -nameopt utf8,sep_comma_plus_space | sed -e 's/^issuer=//')
[ "$issuer" = "CN=Stackable Secret Operator/Cert-Manager Demonstration CA" ] \
    || fail "$cert is issued by '$issuer', not by the cert-manager Issuer's CA"

openssl verify -CAfile "$ca" "$cert" >/dev/null || fail "$cert does not verify against $ca"

echo "all checks passed"
