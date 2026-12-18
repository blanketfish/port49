#!/bin/sh
# The compose stack's setup (plan 7f, Task 1), as root, at every `up`.
# Each component's volume gets its own files and nothing else (plan 7e,
# Ruling 1: no host holds both etcd identities):
#   - public files 0644 and directories 0755, owned by root;
#   - a private key 0600, owned by uid 65532, which every port49 process and
#     etcd runs as (keyfile: owner-only; the write fence: a file and its
#     directory owned by the process's user or root, never group- or
#     world-writable);
#   - a secret is a file, never an environment variable (spec decision 54
#     ruling 2): the device keys in the port49d-keys volume, root:65532 0750
#     with each file 0440, mounted read-only at /run/port49/keys; each
#     component's sealing key in its own -etc volume under secrets/, 65532 0400;
#   - etcd's root key 0600 root, in a volume only etcd-init mounts.
# It also runs port49d store-roles on a staged copy of both components'
# files and leaves the output for etcd-init.
set -eu
C=/src/config L=/src/local U=65532
pub() { install -o 0 -g 0 -m 0644 "$1" "$2"; }
key() { install -o "$U" -g "$U" -m 0600 "$1" "$2"; }
dir() { install -d -o 0 -g 0 -m 0755 "$@"; }

# A key is placed once and never replaced in place: a device holds the key it was
# given, and a sealing key re-written would strand what it sealed. At every `up`:
# absent in the volume: installed; the same bytes: left alone; different bytes:
# refused (the stack stops, the volume untouched); gone from local/: the
# installed one is kept and the line says so; absent from both: skipped, silently. The copy is a temp file in the
# destination directory, linked in without clobbering, so no step overwrites.
TMP=
trap 'rm -f "$TMP"; rm -rf /etc/port49/*' EXIT
once() { # source, destination, owner, group, mode
  if [ ! -e "$1" ]; then
    # In neither place: nothing to install. A config that still names the file is refused by
    # the daemon's own start check, which names the file; a rotation's last step leaves it so.
    [ -e "$2" ] || return 0
    echo "setup: $1 is gone; keeping the installed $2"
    return 0
  fi
  if [ -e "$2" ]; then
    cmp -s "$1" "$2" && return 0
    echo "setup: refusing: $2 differs from $1; keys are never replaced in place (add a new version file)" >&2
    exit 1
  fi
  TMP=$(mktemp "$(dirname "$2")/.once.XXXXXX")
  install -o "$3" -g "$4" -m "$5" "$1" "$TMP"
  ln "$TMP" "$2"
  rm -f "$TMP"
  TMP=
}

# PORT49_INVENTORY=service (compose.inventory.yaml): port49-inventory gives both processes their
# devices, so their copies of the configs name it in place of inventory_file.
conf() { # source, destination
  if [ "${PORT49_INVENTORY:-}" = service ]; then
    inventory-switch "$1" > /etc/port49/switched.yaml
    pub /etc/port49/switched.yaml "$2"
  else
    pub "$1" "$2"
  fi
}
devices() { # destination: the file may be gone once port49-inventory has the devices
  [ "${PORT49_INVENTORY:-}" = service ] && [ ! -e "$C/inventory.yaml" ] || pub "$C/inventory.yaml" "$1"
}
need() { # file, what it is
  [ -s "$1" ] && return 0
  echo "setup: ${1#/src/} is missing or empty: $2. The stack stays as it is until you put it there (the page \"First sync\" of the docs)" >&2
  exit 1
}
# The key that signs the inventory is made once. With another one, the service can't open its saved
# inventories, and port49d and the broker refuse its new ones, so a key that was in use is never
# replaced here. new-signing-key does that, with the old public key beside the new one.
signing() { # the key's directory, then the files and directories that show that a key was in use
  [ -e "$1/signing.key" ] && return 0
  at=$1
  shift
  for p in "$@"; do
    [ -f "$p" ] || [ -n "$(ls -A "$p" 2>/dev/null | grep -v -x control.sock || true)" ] || continue
    echo "setup: the signing key of port49-inventory is gone from the inventory-etc volume. The stack stays as it is. Restore the key from your backup, or make a new one: the page \"First sync\" of the docs has the commands under \"A lost or leaked signing key\"" >&2
    exit 1
  done
  newkey "$at"
}
newkey() { # the key's directory
  rm -rf "$1.new"
  install -d -o "$U" -g "$U" -m 0700 "$1.new"
  port49d key inventory --dir "$1.new" > /dev/null # its line names the directory before the mv
  chown "$U:$U" "$1.new/signing.key" "$1.new/signing.pub"
  rm -rf "$1"
  mv "$1.new" "$1"
  echo "setup: made a signing key for port49-inventory; save a copy with your other secrets (the page \"First sync\" of the docs)"
}
# port49d and the broker accept two public keys, the current one and the one before. They are the same
# file except while the key is being replaced.
pubkeys() { # the key's directory, port49d's volume, the broker's volume
  for v in "$2" "$3"; do
    [ -e "$v/inventory-signing-old.pub" ] || pub "$1/signing.pub" "$v/inventory-signing-old.pub"
    pub "$1/signing.pub" "$v/inventory-signing.pub"
  done
}
signedby() { # a saved inventory, a public key: whether the key signed it, by the id that it names
  id=$(sed '/^-/d' "$2" | base64 -d | tail -c 32 | sha256sum | cut -c1-16)
  grep -q "\"key_id\":\"ed25519:$id\"" "$1"
}
replacekey() { # the key's directory, port49d's volume, the broker's volume, the service's volume, its state
  if [ ! -e "$2/inventory-signing.pub" ]; then
    echo "setup: there is no signing key to replace. On a new install, setup makes one at the start. If the volumes with the keys are lost, restore the key from your backup. Without a backup, remove the volumes inventory-state and broker-inventory and start again: port49d then serves no logins until the first sync works" >&2
    exit 1
  fi
  if ! cmp -s "$2/inventory-signing.pub" "$2/inventory-signing-old.pub"; then
    echo "setup: the last change of the signing key isn't finished: run forget-old-signing-key first, as the page \"First sync\" of the docs says" >&2
    exit 1
  fi
  # The service needs the key that signed its saved inventory, and it has room for one old key.
  saved=$5/published.json
  [ -e "$saved" ] || saved=$5/history/$(ls "$5/history" 2>/dev/null | sort -n | tail -n 1)
  if [ ! -e "$4/signing-old.pub" ] || [ ! -f "$saved" ] || signedby "$saved" "$2/inventory-signing.pub"; then
    pub "$2/inventory-signing.pub" "$4/signing-old.pub"
  elif ! signedby "$saved" "$4/signing-old.pub"; then
    echo "setup: the saved inventory of port49-inventory is signed with a key that isn't here, so setup can't tell which old key the service needs. It goes on and leaves signing-old.pub as it is. If the service doesn't start, the page \"First sync\" of the docs has the steps under \"A lost or leaked signing key\"" >&2
  elif [ -e "$1/signing.key" ]; then
    echo "setup: no new key was made. port49-inventory hasn't signed anything with the last new key yet, and it still needs the one before to open its saved inventory. With another new key it wouldn't start. First start it (docker compose up -d --no-deps port49-inventory) and let a sync work (docker compose exec port49-inventory port49-inventory sync). Then run this again" >&2
    exit 1
  fi
  # else the last new key is lost before it signed anything: the one before stays with the service
  newkey "$1"
  pubkeys "$1" "$2" "$3"
}
forgetkey() { # port49d's volume, the broker's volume
  for v in "$1" "$2"; do
    pub "$v/inventory-signing.pub" "$v/inventory-signing-old.pub"
  done
}
if [ "${PORT49_INVENTORY:-}" = service ]; then
  I=/vol/inventory-etc
  need "$C/port49-inventory.yaml" "the config of port49-inventory"
  need "$L/etcd/port49-inventory.pem" "the certificate of port49-inventory, from the CA in etcd/ca.pem, with the name port49-inventory"
  need "$L/etcd/port49-inventory-key.pem" "the key of that certificate"
  need "$L/inventory" "the directory with the token for NetBox or Nautobot and the CA of its certificate"
  for f in "$L"/inventory/*; do
    need "$f" "a file for port49-inventory"
  done
  dir "$I"
  for d in /vol/inventory-state /vol/broker-inventory; do
    chown "$U:$U" "$d"
    chmod 0700 "$d"
  done
  dir /vol/port49d-etc /vol/broker-etc
  case "${1:-}" in
    new-signing-key)
      replacekey "$I/signing" /vol/port49d-etc /vol/broker-etc "$I" /vol/inventory-state
      exit 0 ;;
    forget-old-signing-key)
      forgetkey /vol/port49d-etc /vol/broker-etc
      echo "setup: port49d and the broker accept only the new signing key after a SIGHUP"
      exit 0 ;;
  esac
  signing "$I/signing" /vol/inventory-state /vol/broker-inventory /vol/port49d-etc/inventory-signing.pub
  pub "$C/port49-inventory.yaml" "$I/port49-inventory.yaml"
  pub "$C/policy.yaml" "$I/policy.yaml"
  pub "$L/etcd/ca.pem" "$I/etcd-ca.pem"
  pub "$L/etcd/port49-inventory.pem" "$I/server.pem"
  key "$L/etcd/port49-inventory-key.pem" "$I/server-key.pem"
  # the tokens and the CAs of NetBox or Nautobot, under the names they have in local/
  for f in "$L"/inventory/*; do
    case "$f" in
      *-key.pem) key "$f" "$I/$(basename "$f")" ;;
      *.pem) pub "$f" "$I/$(basename "$f")" ;;
      *) key "$f" "$I/$(basename "$f")" ;;
    esac
  done
  pubkeys "$I/signing" /vol/port49d-etc /vol/broker-etc
  [ -e "$I/signing-old.pub" ] || pub /vol/port49d-etc/inventory-signing-old.pub "$I/signing-old.pub"
fi
# `docker compose run --rm setup /usr/local/bin/setup.sh inventory` ends here: the configs that port49d
# and the broker run with stay as they are, so a restart of one of them doesn't switch it. Both get the
# policy, so that the operator can compare the devices with the policy they will have.
if [ $# -gt 0 ]; then
  [ "${PORT49_INVENTORY:-}" = service ] || { echo "setup: compose.inventory.yaml isn't in use: put COMPOSE_FILE=compose.yaml:compose.inventory.yaml into .env" >&2; exit 1; }
  [ "$1" = inventory ] || { echo "setup: $1 isn't something setup.sh does" >&2; exit 2; }
  pub "$C/policy.yaml" /vol/port49d-etc/policy.yaml
  pub "$C/policy.yaml" /vol/broker-etc/policy.yaml
  echo "setup: wrote the files of port49-inventory and the policy; port49d and the broker still take their devices from where they did"
  exit 0
fi

dir /vol/port49d-etc/etcd /vol/port49d-etc/secrets
conf "$C/port49d.yaml" /vol/port49d-etc/port49d.yaml
pub "$C/policy.yaml" /vol/port49d-etc/policy.yaml
devices /vol/port49d-etc/inventory.yaml
pub "$L/etcd/ca.pem" /vol/port49d-etc/etcd/ca.pem
pub "$L/etcd/port49d.pem" /vol/port49d-etc/etcd/port49d.pem
key "$L/etcd/port49d-key.pem" /vol/port49d-etc/etcd/port49d-key.pem
once "$L/secrets/encryption.key" /vol/port49d-etc/secrets/encryption.key "$U" "$U" 0400

# The device keys: one file per version, never rewritten once a device holds
# it. A new version is a new file written here and named in the policy.
install -d -o 0 -g "$U" -m 0750 /vol/port49d-keys
for k in "$L"/keys/*; do
  [ -e "$k" ] || continue
  once "$k" "/vol/port49d-keys/$(basename "$k")" 0 "$U" 0440
done
for k in /vol/port49d-keys/*; do
  [ -e "$k" ] || continue
  [ -e "$L/keys/$(basename "$k")" ] || echo "setup: $L/keys/$(basename "$k") is gone; keeping the installed $k"
done

dir /vol/broker-etc/etcd /vol/broker-etc/broker /vol/broker-etc/secrets
conf "$C/port49-broker.yaml" /vol/broker-etc/port49-broker.yaml
pub "$C/policy.yaml" /vol/broker-etc/policy.yaml
devices /vol/broker-etc/inventory.yaml
pub "$L/etcd/ca.pem" /vol/broker-etc/etcd/ca.pem
pub "$L/etcd/port49-broker.pem" /vol/broker-etc/etcd/port49-broker.pem
key "$L/etcd/port49-broker-key.pem" /vol/broker-etc/etcd/port49-broker-key.pem
pub "$L/broker/broker-ca.pem" /vol/broker-etc/broker/broker-ca.pem
pub "$L/broker/broker.pem" /vol/broker-etc/broker/broker.pem
key "$L/broker/broker-key.pem" /vol/broker-etc/broker/broker-key.pem
once "$L/secrets/broker-encryption.key" /vol/broker-etc/secrets/broker-encryption.key "$U" "$U" 0400
# The roots an admin operation's touch is checked against, when a deployment
# names them (README, "Admin operations").
[ ! -f "$L/broker/attestation-roots.pem" ] || pub "$L/broker/attestation-roots.pem" /vol/broker-etc/broker/attestation-roots.pem

dir /vol/etcd-pki
pub "$L/etcd/ca.pem" /vol/etcd-pki/ca.pem
for m in etcd-1 etcd-2 etcd-3; do
  pub "$L/etcd/$m.pem" "/vol/etcd-pki/$m.pem"
  key "$L/etcd/$m-key.pem" "/vol/etcd-pki/$m-key.pem"
  chown "$U:$U" "/vol/$m-data"
  chmod 0700 "/vol/$m-data"
done

install -d -o 0 -g 0 -m 0700 /vol/etcd-root
pub "$L/etcd/ca.pem" /vol/etcd-root/ca.pem
pub "$L/etcd/root.pem" /vol/etcd-root/root.pem
install -o 0 -g 0 -m 0600 "$L/etcd/root-key.pem" /vol/etcd-root/root-key.pem

# store-roles reads both components' stores: blocks and the files they name, at the
# paths each container sees them: stage both here, in this container alone.
# The staged copy holds both components' etcd private keys and the exited
# container keeps its filesystem layer, so /etc/port49 is a tmpfs (compose.yaml)
# and is emptied on every exit (the trap at the top)
# (Ruling 1 holds inside the project). The sealing key is not staged: store-roles reads no
# secret. Nothing after setup needs it: etcd-init
# reads roles.sh from the etcd-root volume.
dir /etc/port49/etcd
cp /vol/port49d-etc/port49d.yaml /vol/broker-etc/port49-broker.yaml /etc/port49/
cp /vol/port49d-etc/etcd/* /vol/broker-etc/etcd/* /etc/port49/etcd/
port49d store-roles --config /etc/port49/port49d.yaml --broker-config /etc/port49/port49-broker.yaml \
  > /vol/etcd-root/roles.sh
echo "setup: the component volumes are written; store-roles staged for etcd-init"
