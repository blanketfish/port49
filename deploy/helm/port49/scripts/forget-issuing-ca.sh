#!/usr/bin/env bash
# Forgets the store's record of the issuing CA, for when the Secret holds the CA you want and the store records another: a restore from a snapshot older than a rotation, or a CA lost for good.
#
#   forget-issuing-ca.sh <namespace> <release> --current sha256:<64 hex digits>
#   forget-issuing-ca.sh prod port49 --current sha256:0123...cdef
#
# The brokers that start with another CA than the one the store records crash-loop, and the image has no shell, so this runs
# `port49-broker forget-issuing-ca` for you: it scales the broker StatefulSet to 0, runs the command in a one-shot pod on
# broker-0's volume and config, and scales back to the count it found, on every exit. The fingerprint is the one the
# crash-looping broker's log names as the CA the store records. Every certificate that CA signed stops working, and
# people sign in again. Make the new CA first (`port49d key issuing-ca new`), then run this. The command never reads the CA.
# If a controller (a GitOps tool, an HPA) holds the replica count it will scale it back itself.
set -euo pipefail

usage="usage: forget-issuing-ca.sh <namespace> <release> --current sha256:<64 hex digits>"
ns=${1:?$usage}
rel=${2:?$usage}
shift 2
[ "$#" -eq 2 ] && [ "$1" = --current ] || { echo "$usage" >&2; exit 2; }
fp=$2
# Checked before anything is stopped.
[[ $fp =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "forget-issuing-ca.sh: --current is sha256: and 64 lowercase hex digits, as the broker's log prints it" >&2; exit 2; }
sts=$rel-broker
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib.sh
. "$here/lib.sh"

run_stopped "$sts-forget-ca-$$" "[\"forget-issuing-ca\",\"--config\",\"/etc/port49/config/port49-broker.yaml\",\"--current\",\"$fp\"]"
