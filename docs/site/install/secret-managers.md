---
title: Keep secrets in a secrets manager
description: Put the sealing key in a systemd credential, a Compose secret, or a Vault or External Secrets file, and which of these port49 accepts.
---

# Keep secrets in a secrets manager

This page is for when your install guide's plain files are not enough. At the end the sealing key, and where it can, the device keys,
come from your own secrets manager as files that pass port49's [secret-file rule](../how-it-works/secret-files.md#the-secret-file-rule).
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
