#!/usr/bin/env bash
# Runs inside krb5-client, read from stdin. Usage: kinit.sh <namespace>
# Every principal the scopes promise has to be in the keytab and known to the KDC with the
# keytab's key, which a kinit with the keytab proves.
set -euo pipefail

namespace=$1
node_ip=$(cat /stackable/listener/default-address/address)

klist -k -t -e /stackable/krb/keytab

for principal in \
    "HTTP/$NODE_NAME" \
    "HTTP/$node_ip" \
    "HTTP/krb5-client.$namespace.svc.cluster.local" \
    "HTTP/$POD_NAME.krb5-client.$namespace.svc.cluster.local"; do
    echo "kinit $principal"
    kinit -k -t /stackable/krb/keytab -p "$principal"
done
