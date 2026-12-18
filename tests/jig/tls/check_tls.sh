#!/usr/bin/env bash
# Runs inside tls-consumer. Usage: check_tls.sh <namespace> <rsa key length> <custom secret names: true|false>
set -euo pipefail

namespace=$1
key_length=$2
if [ "$3" = true ]; then
    cert_name=custom-tls.crt
    key_name=custom-tls.key
    ca_name=custom-ca.crt
    default_names=(tls.crt tls.key ca.crt)
else
    cert_name=tls.crt
    key_name=tls.key
    ca_name=ca.crt
    default_names=()
fi

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

for dir in /stackable/tls-3d /stackable/tls-42h; do
    test -f "$dir/$cert_name" || fail "$dir has no $cert_name: $(ls "$dir")"
    test -f "$dir/$key_name" || fail "$dir has no $key_name: $(ls "$dir")"
    # The key under its name has to be the one the certificate was issued for.
    [ "$(openssl x509 -in "$dir/$cert_name" -noout -pubkey)" = "$(openssl pkey -in "$dir/$key_name" -pubout)" ] \
        || fail "$dir/$key_name is not the key of $dir/$cert_name"
    for name in "${default_names[@]}"; do
        test ! -e "$dir/$name" || fail "$dir has $name besides its custom name"
    done
done

# Seconds the certificate has left, which is its lifetime less the minutes since it was issued.
lifetime_left() {
    local not_after
    not_after=$(openssl x509 -in "$1" -noout -enddate | sed -e 's/^notAfter=//')
    echo $(( $(date -d "$not_after" +%s) - $(date +%s) ))
}

# The operator takes up to 20% off a requested lifetime as jitter.
check_lifetime() {
    local left
    left=$(lifetime_left "$1")
    if [ "$left" -lt $(( $2 * 3600 )) ] || [ "$left" -gt $(( $3 * 3600 )) ]; then
        fail "$1 has $(( left / 3600 ))h left, expected between $2h and $3h"
    fi
}
check_lifetime "/stackable/tls-3d/$cert_name" 57 72
# 31d requested, capped at the class's 42h.
check_lifetime "/stackable/tls-42h/$cert_name" 33 42

# With jitter-factor 0.001 the jitter is at most 172s of the requested 2d. The operator backdates
# notBefore by 5 minutes, so the validity is 2d plus 300s less the jitter. The default factor of 0.2
# takes up to 9.6h off, and lands in this window about once in 200 runs.
not_before=$(openssl x509 -in /stackable/tls-low-jitter/tls.crt -noout -startdate | sed -e 's/^notBefore=//')
not_after=$(openssl x509 -in /stackable/tls-low-jitter/tls.crt -noout -enddate | sed -e 's/^notAfter=//')
validity=$(( $(date -d "$not_after" +%s) - $(date -d "$not_before" +%s) ))
longest=$(( 48 * 3600 + 300 ))
if [ "$validity" -gt "$longest" ] || [ "$validity" -lt $(( longest - 173 )) ]; then
    fail "/stackable/tls-low-jitter/tls.crt is valid for ${validity}s, expected between $(( longest - 173 ))s and ${longest}s"
fi

san="DNS:my-tls-service.$namespace.svc.cluster.local"
for dir in /stackable/tls-3d /stackable/tls-42h; do
    openssl x509 -in "$dir/$cert_name" -noout -ext subjectAltName | grep -q -F "$san" \
        || fail "$dir/$cert_name has no $san: $(openssl x509 -in "$dir/$cert_name" -noout -ext subjectAltName)"
done

# The certificates and the CA that signed them are generated with the class's key length. The 42h
# bundle holds the CA alone, which the trust-root check below requires.
for cert in "/stackable/tls-3d/$cert_name" /stackable/tls-domain-components/tls.crt "/stackable/tls-42h/$ca_name"; do
    openssl x509 -in "$cert" -noout -text | grep -q -F "Public-Key: ($key_length bit)" \
        || fail "$cert: $(openssl x509 -in "$cert" -noout -text | grep 'Public-Key')"
done

# One subject per line, for every certificate in a PEM bundle.
subjects() {
    while openssl x509 -noout -subject -nameopt utf8,sep_comma_plus_space 2>/dev/null; do :; done < "$1" \
        | sed -e 's/^subject=//' | sort
}

expected=$(printf '%s\n' "CN=secret-operator self-signed" "CN=cert 1" "CN=cert 2" "CN=cert 3a" "CN=cert 3b" \
    "CN=cert 4a" "CN=cert 4b" "CN=cert 5" "CN=cert 6" | sort)
actual=$(subjects "/stackable/tls-3d/$ca_name")
[ "$actual" = "$expected" ] || fail "trust roots of tls-$namespace:"$'\n'"$actual"$'\n'"expected:"$'\n'"$expected"

actual=$(subjects "/stackable/tls-42h/$ca_name")
[ "$actual" = "CN=secret-operator self-signed" ] || fail "trust roots of tls-$namespace-42h:"$'\n'"$actual"

# The CA bundle has to verify the certificate it came with.
openssl verify -CAfile "/stackable/tls-3d/$ca_name" "/stackable/tls-3d/$cert_name" >/dev/null \
    || fail "/stackable/tls-3d/$cert_name does not verify against its own CA bundle"

subject=$(openssl x509 -in /stackable/tls-domain-components/tls.crt -noout -subject -nameopt utf8,sep_comma_plus_space | sed -e 's/^subject=//')
expected="CN=generated certificate for pod, DC=tls-consumer, DC=$namespace, DC=svc, DC=cluster, DC=local"
[ "$subject" = "$expected" ] || fail "subject DN is '$subject', expected '$expected'"

echo "all checks passed"
