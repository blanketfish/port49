# Shared by revoke-offline.sh and forget-issuing-ca.sh (sourced; sets nothing on its own).
# The scripts never use `kubectl exec` into a broker pod (it may be the one crash-looping, and the
# image has no shell): they start one-shot pods built from the broker StatefulSet's own pod spec,
# on the node that holds the PVC, and delete every pod they started on every exit.

# ns, rel and sts are set by the script before the first call.
K() { kubectl -n "$ns" "$@"; }
die() { echo "$(basename "$0"): $*" >&2; exit 1; }

started=()
cleanup() {
  local p
  for p in ${started[@]+"${started[@]}"}; do
    # --wait: a helper pod that mounts a broker's PVC (and may hold the CA key) is gone before the
    # script returns, so a caller never scales a broker back onto a PVC a pod still writes.
    K delete pod "$p" --ignore-not-found --wait=true --timeout=60s >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

sts_field() { K get statefulset "$sts" -o jsonpath="$1"; }

# The node a broker's PVC lives on: the node of its pod when it runs, else the PV's node affinity,
# else empty (the scheduler places the pod, as it must for a network volume).
node_of() { # ordinal
  local n pv var="NODE_$1"
  if [ -n "${!var+x}" ]; then printf '%s' "${!var}"; return 0; fi
  n=$(K get pod "$sts-$1" -o jsonpath='{.spec.nodeName}' 2>/dev/null || true)
  if [ -z "$n" ]; then
    pv=$(K get pvc "data-$sts-$1" -o jsonpath='{.spec.volumeName}' 2>/dev/null || true)
    [ -z "$pv" ] || n=$(kubectl get pv "$pv" -o jsonpath='{.spec.nodeAffinity.required.nodeSelectorTerms[0].matchExpressions[0].values[0]}' 2>/dev/null || true)
  fi
  printf '%s' "$n"
}

# Remembers broker $1's node now, before a scale-down takes its pod away.
prime_node() { # ordinal
  local n
  n=$(node_of "$1")
  printf -v "NODE_$1" '%s' "$n"
}

# A pod from the broker StatefulSet's own spec (image, security context, initContainers, volumes
# and mounts, so every path matches the broker's), with its data volume pointing at the PVC of
# broker $1 and its command replaced.
broker_pod() { # ordinal name command-json args-json
  local ord=$1 name=$2 cmd=$3 args=$4 pvc node nodefrag image vols mounts psec csec init
  pvc="data-$sts-$ord"
  node=$(node_of "$ord")
  nodefrag=""
  if [ -n "$node" ]; then nodefrag="\"nodeName\":\"$node\","; fi
  image=$(sts_field '{.spec.template.spec.containers[0].image}')
  vols=$(sts_field '{.spec.template.spec.volumes}')
  # The one-shot commands never read the issuing CA, and its Secret may be the thing that is gone: the pod must not wait for it.
  vols=${vols//\"name\":\"issuing-ca\",\"secret\":\{/\"name\":\"issuing-ca\",\"secret\":\{\"optional\":true,}
  mounts=$(sts_field '{.spec.template.spec.containers[0].volumeMounts}')
  psec=$(sts_field '{.spec.template.spec.securityContext}')
  csec=$(sts_field '{.spec.template.spec.containers[0].securityContext}')
  init=$(sts_field '{.spec.template.spec.initContainers}')
  vols="${vols%]},{\"name\":\"data\",\"persistentVolumeClaim\":{\"claimName\":\"$pvc\"}}]"
  started+=("$name")
  K apply -f - >/dev/null <<JSON
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"$name","labels":{"app.kubernetes.io/name":"port49-oneshot"}},
 "spec":{"restartPolicy":"Never","activeDeadlineSeconds":420,${nodefrag}"automountServiceAccountToken":false,
  "securityContext":$psec,"initContainers":$init,"volumes":$vols,
  "containers":[{"name":"run","image":"$image","command":$cmd,"args":$args,
    "securityContext":$csec,"volumeMounts":$mounts}]}}
JSON
}

# Waits until no pod matches selector $1 (a label selector), and does nothing when none do: with no
# matching pod some kubectl versions answer `kubectl wait --for=delete` with exit 1 ("no matching
# resources found"), which under `set -e` would end a break-glass before it started.
wait_none() { # selector
  local n
  n=$(K get pods -l "$1" -o name 2>/dev/null | grep -c . || true)
  [ "${n:-0}" -eq 0 ] && return 0
  # The pods can vanish between the count and the wait, and wait then errors: look again, and fail only
  # when some still exist.
  K wait --for=delete pod -l "$1" --timeout=120s >/dev/null && return 0
  n=$(K get pods -l "$1" -o name 2>/dev/null | grep -c . || true)
  [ "${n:-0}" -eq 0 ]
}

# Waits for a one-shot pod to finish, prints its log, and succeeds only if it did.
finish() { # name
  local phase="" _
  for _ in $(seq 1 180); do
    phase=$(K get pod "$1" -o jsonpath='{.status.phase}' 2>/dev/null || true)
    case $phase in Succeeded | Failed) break ;; esac
    sleep 2
  done
  K logs "$1" -c run || true
  [ "$phase" = Succeeded ]
}

# Runs `port49-broker ARGS` in a one-shot pod on broker-0's volume and config, with every broker stopped, and starts the
# brokers again on every exit: success, failure, and a signal. It notes the replica count first and scales back to it. The pod
# is gone (waited for) before the brokers come back: broker-0 would otherwise restart on the same volume while the command
# may still be writing there. If a controller (a GitOps tool, an HPA) holds the replica count it scales it back itself.
# The caller sets rel, sts and ns, and passes the pod's name and the arguments as a JSON list. It ends the script with the
# command's status, so a caller puts nothing after it.
run_stopped() { # name args-json
  local name=$1 args=$2 status=0
  replicas=$(sts_field '{.spec.replicas}')
  [ -n "$replicas" ] || die "no StatefulSet $sts in namespace $ns"
  prime_node 0 # broker-0's node, read before its pod goes
  scaled=
  trap restore EXIT
  echo "stopping the brokers (replicas $replicas -> 0)"
  scaled=1
  K scale "statefulset/$sts" --replicas=0 >/dev/null
  wait_none "app.kubernetes.io/name=port49,app.kubernetes.io/instance=$rel,app.kubernetes.io/component=broker"
  broker_pod 0 "$name" '["/usr/local/bin/port49-broker"]' "$args"
  finish "$name" || status=$?
  echo "starting the brokers (replicas 0 -> $replicas)"
  exit "$status" # the trap scales them back; no `||` around this function, or set -e would stop applying inside it
}

restore() {
  cleanup
  [ -z "${scaled:-}" ] || K scale "statefulset/$sts" --replicas="$replicas" >/dev/null
}
