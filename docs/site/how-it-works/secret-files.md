---
title: How port49 reads secret files
description: How a policy names a secret, which files port49 accepts, and why it refuses the others.
---

# How port49 reads secret files

This page explains which secret files port49 accepts and why. It has no steps. To put the files in place, follow your
[install guide](../install/index.md). To keep them in a secrets manager, see [Keep secrets in a secrets manager](../install/secret-managers.md).
When port49d refuses a file now, the message names the file and the fix, and your method's troubleshoot page has it.

port49 holds three kinds of secret: the key that seals its stored records, the keys it uses for etcd and TLS, and the device keys
that you type into each device.

1. No secret is written in a configuration file or the policy. They carry only the secret's name.
2. Prefer a `file:` secret. An `env:` secret shows in `docker inspect`.
3. A mount, a package or a secret agent puts the file on disk.

Rotation is on [Which key do I rotate?](../operate/keys/index.md).

## How a policy names a secret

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

## Where a policy may point: `key_secret_refs`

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

## The secret-file rule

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

## Adding a key file {#when-a-key-file-is-not-there-yet}

1. Put the new file on disk first.
2. Then add the policy line that names it.

Never rewrite a file in place. `port49_key_secret_files_changed` counts that
([alert](../reference/alerts.md#port49_key_secret_files_changed)). Put the new bytes in a new file, as
[Rotate a device key](../operate/keys/device-key.md#add-a-version-with-a-new-file) says.
