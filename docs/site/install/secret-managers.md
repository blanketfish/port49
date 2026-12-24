---
title: Secrets in a secrets manager
description: Put the sealing key in a systemd credential, a Compose secret, or a Vault or External Secrets file, and which of these port49 accepts.
---

# Secrets in a secrets manager

This page is for when your install guide's plain files are not enough. At the end the sealing key, and where it can, the device keys,
come from your own secrets manager as files that pass port49's [secret-file rule](#the-secret-file-rule).
Do this after the install works. port49 has no client for any secret store: a store reaches it as a file that an agent renders.

## systemd: `LoadCredential=`

`LoadCredential=` keeps port49d's encryption key unreadable to everyone but port49d. systemd renders the file
`root:root` 0440 with an ACL granting only `port49d`, and port49d reads that ACL, so the file is accepted.

1. On the port49d server, in a drop-in (`systemctl edit port49d`), add
   `LoadCredential=encryption.key:/etc/port49/secrets/encryption.key`.
2. In `port49d.yaml`, set [`encryption.current.secret_ref`](../reference/config/port49d.md#encryption-current-secret_ref) to
   `file:/run/credentials/port49d.service/encryption.key`. Leave `file_dir` as shipped.
3. Restart port49d.

**You should see:** port49d starts and the log has no refusal naming the file.

Device keys stay in `/etc/port49/keys`. systemd cannot add a credential to a running unit, and a restart
closes every session in flight. We haven't tested the broker's unit form, so the broker keeps a file
readable by `port49-broker`.

## Containers: Compose `secrets:`

The host file must be `root:65532` mode 0440. Compose applies no `uid`, `gid` or `mode` from the long syntax,
and port49d refuses `0444`. Adding a secret recreates port49d, so don't use it for device keys. It may carry
the encryption key. We haven't tested that on its own.

## Helm: how the chart mounts secrets

The chart mounts every secret as a file, never an environment variable, and never with `subPath`. The pod
sets `fsGroup: 65532` with `fsGroupChangePolicy: OnRootMismatch`, and the volume's `defaultMode` is `0440`,
so files are `root:65532` 0440.

A `subPath` mount of a Secret does not update in place, because the kubelet updates only a whole mount.

## Which secret agents work

port49 has no client for any secret store. A store reaches it as a file its agent renders, and the file has
to pass the secret-file rule.

| Mechanism | device keys | Encryption key | Why |
|---|---|---|---|
| External Secrets into a Secret volume | Yes | Yes | A new version reaches a running process. `examples/external-secret.yaml` has one Secret key per version. |
| Vault Agent injector | No | Yes, with `vault.hashicorp.com/agent-run-as-same-user: "true"` | By default the agent is uid 100 and owns the file, and port49d refuses the owner. With the annotation the file is port49d's own. A new version is a pod rollout, which fails the no-restart need of a device key. |
| Secrets Store CSI driver | No | No | Its files are `root` 0644 (a world bit: refused), or 0440, which the process's user cannot read. The driver sets no group for `fsGroup` to act on. |

??? info "How we tested this"
    - `LoadCredential=` and Compose `secrets:`:
      [L84](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L84-systemd-docker.md)
      (systemd 255, Ubuntu 24.04, the shipped unit).
    - The `subPath` mount did not change after three minutes while the whole mount did, and External Secrets
      reached a running process: [L82](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L82-kind.md)
      (kind v0.29.0, node image v1.33.1).
    - Vault Agent and the CSI driver:
      [L83](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L83-kind.md).

## How port49 reads secret files

This page explains which secret files port49 accepts and why. It has no steps. To put the files in place, follow your
[install guide](index.md). To keep them in a secrets manager, see [Secrets in a secrets manager](secret-managers.md).
When port49d refuses a file now, the message names the file and the fix, and your method's troubleshoot page has it.

port49 holds three kinds of secret: the key that seals its stored records, the keys it uses for etcd and TLS, and the device keys
that you type into each device.

1. No secret is written in a configuration file or the policy. They carry only the secret's name.
2. Prefer a `file:` secret. An `env:` secret shows in `docker inspect`.
3. A mount, a package or a secret agent puts the file on disk.

Rotation is on [What you have and when it expires](../operate/keys/index.md).

### How a policy names a secret

A key version in the policy names its secret with `secret_ref`:

| Form | Example | Meaning |
|---|---|---|
| `env:NAME` | `env:PORT49_KEY_CORE_V1` | The environment variable `NAME`, read once, exactly as set. |
| `file:/absolute/path` | `file:/etc/port49/keys/core-v1` | A file, with one trailing newline removed. The path must be absolute and clean (no `..`, no doubled `/`). |

```yaml title="policy.yaml"
keys:
  core:
    current: {version: 2, secret_ref: "file:/etc/port49/keys/core-v2"}
    accept:
      - {version: 1, secret_ref: "file:/etc/port49/keys/core-v1", retire_after: "2027-01-31"}
```

A reference that does not parse is refused without being printed, because the likeliest cause is the secret
pasted where its name goes: rotate that secret. An empty secret is refused. A `file:` secret can be added
while port49d runs, but an `env:` variable is read once, so a new one needs a restart.
[`encryption.current.secret_ref`](../reference/config/port49d.md#encryption-current-secret_ref) and [`encryption.previous.secret_ref`](../reference/config/port49d.md#encryption-previous-secret_ref) take the same forms and must be exactly
32 bytes ([`encryption` reference](../reference/config/port49d.md#encryption)).

### Where a policy may point: `key_secret_refs`

The policy is committed and reviewed, so it must not pick which of the host's secrets becomes a device key.
`port49d.yaml` carries an allowance, and port49d refuses a `secret_ref` outside it before it reads anything.
Two settings make the allowance, and changing either needs a restart
([reference](../reference/config/port49d.md#key_secret_refs)):

- [`key_secret_refs.env_prefix`](../reference/config/port49d.md#key_secret_refs-env_prefix) (default `PORT49_KEY_`)
- [`key_secret_refs.file_dir`](../reference/config/port49d.md#key_secret_refs-file_dir) (default `/run/port49/keys`; absolute, clean, never `/`)

`port49-broker` refuses a `key_secret_refs` setting. To check a policy against your allowance in CI, run
[`port49 policy test --config port49d.yaml`](../reference/commands/port49.md#port49-policy-test).

The encryption key is never under `file_dir`, because a policy could then name it as a device key. It is
`/etc/port49/secrets/encryption.key`, and on systemd the broker's copy is
`/etc/port49/secrets/broker-encryption.key`.

### The secret-file rule

Whoever can write a file decides who gets what it grants. So port49d refuses to read a `file:` secret
unless the file and every directory above it pass these checks:

- Owner: the user port49 runs as, or root.
- Mode: no world bit, and no write bit for anyone but the owner. `0440` and `0600` pass; `0644` does not.
- Group read needs a group the process is in (its own, or a supplementary one such as Kubernetes'
  `fsGroup`). A file readable by another group, such as Debian's `ssl-cert`, is refused: `chgrp` it.
- A POSIX ACL is judged by its entries: any other user, a group the process is not in, anyone with write,
  or other with anything is refused.
- A link is followed, but the file it comes to must lie inside `file_dir`.
- The directory holding the file, and every directory above it, is owned by the service user or root and
  not writable by others. A read-only mount does not excuse the holding directory. The one excuse is a
  sticky directory the service user or root owns (the Vault injector's 1777 volume), for a file with one
  hard link.

Every refusal names the file and the fix, and none prints a byte of the secret. For example, if
`/etc/port49` is group-writable, port49d says `the directory /etc/port49 is mode drwxrwxr-x, writable by
others than its owner`. Run `chmod go-w /etc/port49` on the server, restart port49d, and the message is gone.

systemd keeps device keys in `/etc/port49/keys` (`file_dir` is set there in the shipped config). Containers and Helm keep them in
`/run/port49/keys`.

### Adding a key file {#when-a-key-file-is-not-there-yet}

1. Put the new file on disk first.
2. Then add the policy line that names it.

Never rewrite a file in place. `port49_key_secret_files_changed` counts that
([alert](../reference/alerts.md#port49_key_secret_files_changed)). Put the new bytes in a new file, as
[Rotate a device key](../operate/keys/device-key.md#add-a-version-with-a-new-file) says.
