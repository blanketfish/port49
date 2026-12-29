---
title: "Servers: every case"
description: What port49d sees as a device's address, what the Helm chart needs and mounts, every check on a secret file, and which secret agents pass it.
---

# Servers: every case

This page is for AI agents and for anyone who needs every case. For a task, use the menu: the install guides for
[systemd](../install/systemd.md), [containers](../install/containers.md) and [Helm](../install/helm.md).

## What port49d sees as a device's address {#source-address-cases}

port49d admits a device by the source address of its connection. What changes it:

- **Compose.** For a device on another host, port49d sees the device's own address. For a device on another Docker network of the same host,
  it sees the Compose gateway's address (`172.30.49.1` by default) and refuses the login as `device_mismatch`. A connection that docker-proxy
  itself relays is untested.
- **Kubernetes.** Measured on kind, with kube-proxy in iptables mode, a device outside every node and a NodePort Service
  ([the lab register](lab-register.md#l39)):

    | `externalTrafficPolicy`, and where the device dials | Result |
    |---|---|
    | `Cluster`, a node running the pod | fails: port49d sees a pod-network address |
    | `Cluster`, a node not running the pod | fails: port49d sees that node's own address |
    | `Local`, a node running the pod | works: port49d sees the device's own address |
    | `Local`, a node not running the pod | times out, and port49d logs nothing |

    MetalLB in BGP mode advertises the address only from nodes with a ready pod ([the lab register](lab-register.md#l85)). A cloud load balancer is
    untested.

## What the Helm chart needs and how it mounts it

- `etcd.endpoints`: every member, at least three. The schema refuses fewer, a repeated member, one that is not https, and an empty Secret name. A
  client given one URL has no failover.
- `keys.existingSecret`: mounted whole at `/etc/port49/keys`, in port49d's pod only.
- `encryption.existingSecret` and `encryption.id`: mounted in both pods.
- `policy` and `inventory`: the text of the two files.

The chart mounts every secret as a file, never as an environment variable and never with `subPath`. The pod sets `fsGroup: 65532` with
`fsGroupChangePolicy: OnRootMismatch`, and the volume's `defaultMode` is `0440`, so the files are `root:65532` 0440. The kubelet updates only a
whole mount, so a `subPath` mount of a Secret never changes in place.

Every setting is in the [chart reference](../reference/helm-chart.md).

## Every check on a secret file {#secret-file-checks}

port49 refuses a `file:` secret unless the file and every directory above it pass:

- **Owner:** the user port49 runs as, or root.
- **Mode:** no world bit, and no write bit for anyone but the owner.
- **Group read:** only for a group the process is in, its own or a supplementary one such as Kubernetes' `fsGroup`.
- **POSIX ACL:** judged by its entries. Any other user, a group the process is not in, anyone with write, or other with anything is refused.
- **Link:** followed, but for a TACACS+ key the file it comes to must lie inside `key_secret_refs.file_dir`.
- **Directories:** the one that holds the file, and every one above it, is owned by the service user or root and not writable by others. A
  read-only mount does not excuse the holding directory. The one excuse is a sticky directory that the service user or root owns (the Vault
  injector's 1777 volume), for a file with one hard link.

Every refusal names the file and the fix, and none prints a byte of the secret.

### How a reference is read

- `env:NAME` is read once, exactly as set. A new variable needs a restart.
- `file:/path` is read with one trailing newline removed. The path must be absolute and clean: no `..` and no doubled `/`. A new file can be added while port49d
  runs.
- A reference that does not parse is refused without being printed, because the likeliest cause is the secret pasted where its name goes. Rotate
  that secret. An empty secret is refused.
- The encryption key ([`encryption`](../reference/config/port49d.md#encryption)) must be exactly 32 bytes. Keep it outside `file_dir`, or a policy could name it as a
  TACACS+ key.
- port49d refuses a policy's `secret_ref` outside [`key_secret_refs`](../reference/config/port49d.md#key_secret_refs) before it reads anything. Changing
  that setting needs a restart, and `port49-broker` refuses it.
  [`port49 policy test --port49d-config port49d.yaml`](../reference/commands/port49.md#port49-policy-test) checks a policy against it.

## Why a secret agent passes or fails

The steps are on [Secrets in a secrets manager](../install/secret-managers.md).

| Mechanism | TACACS+ keys | Encryption key | Why |
|---|---|---|---|
| systemd `LoadCredential=` | no | yes, for port49d | systemd renders the file `root:root` 0440 with an ACL for `port49d` alone. It can't add a credential to a running unit. Untested for the broker. |
| Compose `secrets:` | no | untested by itself | Compose applies no `uid`, `gid` or `mode`, so the host file must be `root:65532` 0440. port49d refuses 0444. Adding one recreates port49d. |
| External Secrets into a Secret volume | yes | yes | A new version reaches a running process. |
| Vault Agent injector | no | yes, with `agent-run-as-same-user` | By default the agent is uid 100 and owns the file, which port49d refuses. A new version is a pod rollout. |
| Secrets Store CSI driver | no | no | Its files are `root` 0644, or 0440 that the process can't read. The driver sets no group for `fsGroup` to act on. |

Measured in the lab: [systemd 255 and Compose](lab-register.md#l84), [External Secrets and `subPath`](lab-register.md#l82), and
[Vault Agent and the CSI driver](lab-register.md#l83).
