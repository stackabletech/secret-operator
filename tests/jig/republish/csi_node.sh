#!/usr/bin/env bash
# Runs on the machine running jig, against the secret-operator CSI node pod on the consumer's node.
#
#   csi_node.sh mounts <pod uid> <node> <n>      the pod's secret volume is mounted exactly n times
#   csi_node.sh publishes <pod uid> <node> <n>   the driver was asked to publish it at least n times
#
# The CSI node pod sees the kubelet's pod directory with bidirectional propagation, so its mount
# table holds every layer mounted there, which the consumer's own mount namespace does not.
set -euo pipefail

what=$1
uid=$2
node=$3
n=$4

read -r csi_namespace csi_pod < <(
    kubectl get pods --all-namespaces -l app.kubernetes.io/name=secret-operator \
        --field-selector "spec.nodeName=$node" -o json \
        | jq -r '.items[] | select(any(.spec.containers[]; .name == "csi-node-service")) | "\(.metadata.namespace) \(.metadata.name)"'
)
if [ -z "${csi_pod:-}" ]; then
    echo "FAIL: no secret-operator CSI node pod on $node" >&2
    exit 1
fi

volume="/var/lib/kubelet/pods/$uid/volumes/kubernetes.io~csi/"

# grep exits 1 for no match, which is a count of 0 here; 2 is an error and stops the script.
count_lines() {
    grep -c -F "$volume" <<< "$1" || [ $? -eq 1 ]
}

case $what in
    mounts)
        table=$(kubectl exec -n "$csi_namespace" "$csi_pod" -c csi-node-service -- cat /proc/self/mountinfo)
        count=$(count_lines "$table")
        echo "$count mounts under $volume"
        [ "$count" -eq "$n" ]
        ;;
    publishes)
        log=$(kubectl logs -n "$csi_namespace" "$csi_pod" -c csi-node-service)
        requests=$(grep -F 'NodePublishVolume' <<< "$log" || [ $? -eq 1 ])
        count=$(count_lines "$requests")
        echo "$count NodePublishVolume requests for $volume"
        [ "$count" -ge "$n" ]
        ;;
    *)
        echo "unknown check: $what" >&2
        exit 2
        ;;
esac
