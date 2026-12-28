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
#     ruling 2): the TACACS+ keys in the port49d-keys volume, root:65532 0750
#     with each file 0440, mounted read-only at /etc/port49/keys; each
#     component's encryption key in its own -etc volume under secrets/, 65532 0400;
#   - etcd's root key 0600 root, in a volume only etcd-init mounts.
# It also runs port49d store-roles on a staged copy of both components'
# files and leaves the output for etcd-init.
set -eu
C=/src/config L=/src/local U=65532
pub() { install -o 0 -g 0 -m 0644 "$1" "$2"; }
key() { install -o "$U" -g "$U" -m 0600 "$1" "$2"; }
dir() { install -d -o 0 -g 0 -m 0755 "$@"; }

# A key is placed once and never replaced in place: a device holds the key it was
# given, and an encryption key re-written would strand what it sealed. At every `up`:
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
# Revocation lists kept as files (docs: "Client certificate sign-in"): each *.crl in local/broker goes into the broker's
# folder beside the client CA, where certificate_status.crls names it as file: /etc/port49/broker/<name>.crl.
crls() { # the directory that holds the lists, the broker's directory in its volume
  for f in "$1"/*.crl; do
    [ -e "$f" ] || continue
    pub "$f" "$2/$(basename "$f")"
  done
}
need() { # file, what it is
  [ -s "$1" ] && return 0
  echo "setup: ${1#/src/} is missing or empty: $2. The stack stays as it is until you put it there (the page \"From NetBox or Nautobot\" of the docs)" >&2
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
    echo "setup: the signing key of port49-inventory is gone from the inventory-etc volume. The stack stays as it is. Restore the key from your backup, or make a new one: the page \"A lost or leaked inventory key\" of the docs has the commands" >&2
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
  echo "setup: made a signing key for port49-inventory; save a copy with your other secrets (the page \"From NetBox or Nautobot\" of the docs)"
}
# port49d and the broker accept two public keys, the current one and the one before. They are the same
# file except while the key is being replaced.
pubkeys() { # the key's directory, port49d's volume, the broker's volume
  for v in "$2" "$3"; do
    [ -e "$v/inventory-signing-old.pub" ] || pub "$1/signing.pub" "$v/inventory-signing-old.pub"
    pub "$1/signing.pub" "$v/inventory-signing.pub"
  done
}
keyid() { # a public key: the id by which a saved inventory names it
  echo "ed25519:$(sed '/^-/d' "$1" | base64 -d | tail -c 32 | sha256sum | cut -c1-16)"
}
# The service opens its saved inventory with signing.pub or with signing-old.pub, so signing-old.pub has
# to be the key that signed it. This looks for that key wherever one may be left.
serviceold() { # the service's volume, its state, "must" to stop if the file can't be read, port49d's volume, the broker's volume
  saved=$2/published.json
  [ -e "$saved" ] || saved=$2/history/$(ls "$2/history" 2>/dev/null | sort -n | tail -n 1)
  id=
  if [ -f "$saved" ]; then
    id=$(grep -o '"key_id":"ed25519:[0-9a-f]\{16\}"' "$saved" 2>/dev/null | head -n 1 | cut -d '"' -f 4)
    if [ -z "$id" ] && [ "$3" = must ]; then
      echo "setup: can't tell which key signed the saved inventory ${saved#/vol/}: the file is damaged or unreadable. Nothing was changed. The page \"A lost or leaked inventory key\" of the docs has the steps under \"If port49-inventory doesn't start\"" >&2
      exit 1
    fi
  fi
  any=
  for p in "$1/signing-old.pub" "$1/signing/signing.pub" "$1"/old-*.pub "$4"/inventory-signing*.pub "$5"/inventory-signing*.pub; do
    [ -f "$p" ] || continue
    [ -n "$any" ] || any=$p
    if [ -n "$id" ] && [ "$(keyid "$p")" = "$id" ]; then
      [ "$p" = "$1/signing-old.pub" ] || pub "$p" "$1/signing-old.pub"
      return 0
    fi
  done
  [ -z "$id" ] || echo "setup: the saved inventory of port49-inventory is signed with $id, and that key isn't here. If the service doesn't start, the page \"A lost or leaked inventory key\" of the docs has the steps under \"If port49-inventory doesn't start\"" >&2
  # the service's config names the file, so there has to be one
  [ -e "$1/signing-old.pub" ] || pub "$any" "$1/signing-old.pub"
}
keyids() { # port49d's volume: the keys that port49d and the broker accept
  new=$(keyid "$1/inventory-signing.pub") old=$(keyid "$1/inventory-signing-old.pub")
  [ "$new" = "$old" ] && echo "only $new" || echo "$new (new) and $old (old)"
}
accepted() { # what port49d and the broker accepted before, port49d's volume
  echo "setup: signing keys that port49d and the broker accept: $1 before, and $(keyids "$2") after the SIGHUP: docker compose kill -s HUP port49d port49-broker"
  echo "setup: logins go on. Don't restart port49d or the broker until port49-inventory has signed with the new key"
}
nokey() {
  echo "setup: there is no signing key to replace. On a new install, setup makes one at the start. If the volumes with the keys are lost, restore the key from your backup. Without a backup, start afresh: the page \"A lost or leaked inventory key\" of the docs has the steps under \"If port49-inventory doesn't start\"" >&2
  exit 1
}
replacekey() { # the service's volume, its state, port49d's volume, the broker's volume
  [ -e "$3/inventory-signing.pub" ] || nokey
  if ! cmp -s "$3/inventory-signing.pub" "$3/inventory-signing-old.pub"; then
    echo "setup: the last change of the signing key isn't finished: run forget-old-signing-key first, as the page \"A lost or leaked inventory key\" of the docs says" >&2
    exit 1
  fi
  serviceold "$1" "$2" must "$3" "$4"
  before=$(keyids "$3")
  # A service that wasn't stopped may still sign with this one. The next start of setup finds it here.
  pub "$3/inventory-signing.pub" "$1/old-$(keyid "$3/inventory-signing.pub" | cut -d : -f 2).pub"
  newkey "$1/signing"
  pubkeys "$1/signing" "$3" "$4"
  echo "setup: the old key is still accepted. If it leaked, run forget-old-signing-key now, and then send the SIGHUP"
  accepted "$before" "$3"
}
forgetkey() { # the service's volume, its state, port49d's volume, the broker's volume
  now=$1/signing/signing.pub # the readers don't have it yet if new-signing-key was interrupted
  [ -e "$now" ] || now=$3/inventory-signing.pub
  [ -e "$now" ] || nokey
  serviceold "$1" "$2" must "$3" "$4"
  before=none
  [ ! -e "$3/inventory-signing-old.pub" ] || before=$(keyids "$3")
  for v in "$3" "$4"; do
    [ "$now" = "$v/inventory-signing.pub" ] || pub "$now" "$v/inventory-signing.pub"
    pub "$now" "$v/inventory-signing-old.pub"
  done
  accepted "$before" "$3"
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
      replacekey "$I" /vol/inventory-state /vol/port49d-etc /vol/broker-etc
      exit 0 ;;
    forget-old-signing-key)
      forgetkey "$I" /vol/inventory-state /vol/port49d-etc /vol/broker-etc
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
  serviceold "$I" /vol/inventory-state "" /vol/port49d-etc /vol/broker-etc
  pubkeys "$I/signing" /vol/port49d-etc /vol/broker-etc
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

# keys is the empty folder the port49d-keys volume is mounted on: the volume is read-only, so the
# folder has to exist in it already.
dir /vol/port49d-etc/etcd /vol/port49d-etc/secrets /vol/port49d-etc/keys
conf "$C/port49d.yaml" /vol/port49d-etc/port49d.yaml
pub "$C/policy.yaml" /vol/port49d-etc/policy.yaml
devices /vol/port49d-etc/inventory.yaml
pub "$L/etcd/ca.pem" /vol/port49d-etc/etcd/ca.pem
pub "$L/etcd/port49d.pem" /vol/port49d-etc/etcd/port49d.pem
key "$L/etcd/port49d-key.pem" /vol/port49d-etc/etcd/port49d-key.pem
once "$L/secrets/encryption.key" /vol/port49d-etc/secrets/encryption.key "$U" "$U" 0400

# The TACACS+ keys: one file per version, never rewritten once a device holds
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
# The client CA: only for certificate sign-in (README, "How people sign in"). OIDC or a directory password has none.
[ ! -f "$L/broker/client-ca.pem" ] || pub "$L/broker/client-ca.pem" /vol/broker-etc/broker/client-ca.pem
crls "$L/broker" /vol/broker-etc/broker
# The CA of an identity provider with a private certificate (humans[].ca_file: /etc/port49/broker/idp-ca.pem).
[ ! -f "$L/broker/idp-ca.pem" ] || pub "$L/broker/idp-ca.pem" /vol/broker-etc/broker/idp-ca.pem
# The CAs for scripts' certificates (identity.machines[].trust_anchor_file: /etc/port49/broker/workload-ca.pem) and the bundle the broker
# sends clients (tls_ca_bundle_file: /etc/port49/broker/ca-bundle.pem). Both are public. The bundle is read again while the broker runs.
[ ! -f "$L/broker/workload-ca.pem" ] || pub "$L/broker/workload-ca.pem" /vol/broker-etc/broker/workload-ca.pem
[ ! -f "$L/broker/ca-bundle.pem" ] || pub "$L/broker/ca-bundle.pem" /vol/broker-etc/broker/ca-bundle.pem
# The directory's files (docs: "Groups from your directory"), under /etc/port49/directory: ca.pem and krb5.conf are public;
# anything else, a keytab or a bind password, is the broker's alone.
directory() { # the directory with the files, the broker's directory in its volume
  for f in "$1"/*; do
    [ -f "$f" ] || continue
    dir "$2"
    case "$(basename "$f")" in
      ca.pem|krb5.conf) pub "$f" "$2/$(basename "$f")" ;;
      *) key "$f" "$2/$(basename "$f")" ;;
    esac
  done
}
directory "$L/directory" /vol/broker-etc/directory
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
# (Ruling 1 holds inside the project). The encryption key is not staged: store-roles reads no
# secret. Nothing after setup needs it: etcd-init
# reads roles.sh from the etcd-root volume.
dir /etc/port49/etcd
cp /vol/port49d-etc/port49d.yaml /vol/broker-etc/port49-broker.yaml /etc/port49/
cp /vol/port49d-etc/etcd/* /vol/broker-etc/etcd/* /etc/port49/etcd/
port49d store-roles --config /etc/port49/port49d.yaml --broker-config /etc/port49/port49-broker.yaml \
  > /vol/etcd-root/roles.sh
echo "setup: the component volumes are written; store-roles staged for etcd-init"
