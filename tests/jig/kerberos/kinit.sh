#!/usr/bin/env bash
# Usage: kinit.sh <namespace>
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
