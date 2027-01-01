---
title: Requirements
description: What every port49 deployment needs from the network, etcd, disks and clocks.
---

# Requirements

Check these before you install port49 with [systemd](../install/systemd.md), [containers](../install/containers.md) or
[Helm](../install/helm.md). How we measured them, and what goes wrong without them, is in the
[complete entries](../agents/reference/requirements.md).

## Device source address

port49d knows a device by the address it connects from. So nothing between them may change that address: no NAT and no proxy, unless
each device keeps its own fixed address there and your inventory has it.

- **On a server:** nothing to do.
- **In a container:** a published port can change the address ([Install with containers](../install/containers.md)).
- **In Kubernetes:** a `LoadBalancer` Service needs `externalTrafficPolicy: Local`, which the chart sets
  ([Install with Helm](../install/helm.md)).

## etcd

- Three members, used by nothing but port49.
- etcd 3.4.24, 3.5.8 or 3.6, or later. port49d refuses an older one.
- port49's two roles, which [`port49d store-roles`](commands/port49d.md#port49d-store-roles) prints.
- Compaction, a quota and backups.
- The URL of each member in every config file, never a load balancer or a VIP.

Without etcd, port49 can run as one process that keeps everything in memory. That is for a trial only.

## etcd disk

A fast disk: the 99th percentile of etcd's WAL fsync stays under 10 ms. NVMe for data centers and cloud SSD volumes do that. A
consumer QLC drive failed our test. With a slow disk, logins fail with `store_unavailable` now and then.

The folder of port49d's accounting records ([`accounting.spool_path`](config/port49d.md#accounting-spool_path)) needs the same.

Two alerts watch this: [etcd_disk_slow](alerts.md#etcd_disk_slow), for which Prometheus must scrape etcd, and
[port49_accounting_spool_disk_slow](alerts.md#port49_accounting_spool_disk_slow).

## broker.state_dir { #broker-state-dir }

Each broker needs a folder of its own that survives a restart, with a backup. It holds the CA key that signs people's
certificates, if port49 issues them, and the broker's copy of all revocations.

## State files {#state-files}

These small files tell port49 after a restore of etcd what the restore lost, and a restarted port49d which revocations stand while the directory is unreachable. Keep each on a disk that survives a restart, and
[back it up](../install/backups.md#what-to-back-up).

| File | Who writes it, and where | If you lose it |
|---|---|---|
| `restore.json` | port49d, at [`accounting.spool_path`](config/port49d.md#accounting-spool_path) plus `.restore.json`. | After a restore, a used token could work again. Delete the unspent tokens before port49d reaches the restored store ([how](../agents/restores.md#the-restore-floor)). |
| `revocations.json` | port49d, at [`accounting.spool_path`](config/port49d.md#accounting-spool_path) plus `.revocations.json`. It is written only with [several regions](../install/several-regions.md). | Nothing, unless port49d restarts while the directory etcd is away. |
| `marks.json` | Each broker, in its `broker.state_dir`. | The broker can't put back revocations that a restore lost. If no broker has its copy, make every revocation since the snapshot again. |
| `witness.json` | Each broker, in its `broker.state_dir`. | The broker deletes all unspent tokens once, to be safe. People ask for a new one. |

## Clocks

Run NTP on every server with a broker or port49d, and on every node in Kubernetes. The clocks must differ by much less than your
shortest [`token_ttl`](config/policy.md#subjects-token_ttl).

- **A broker that is behind** gives out tokens that expire too early, or at once. Those logins fail with `token_not_found`, and
  nothing else points at the clock. port49 can't see this.
- **A broker that is ahead** gives out tokens that live too long. [port49_token_clock_skew](alerts.md#port49_token_clock_skew) tells you.
- **A wrong clock** also moves the time from which a person's sign-in counts again after a logout record that could not be read: the broker that
  replaces the record uses its own clock, so every broker's clock must agree.

So alert on the servers' own time sync. With node_exporter, that is `node_timex_sync_status == 0` and
`abs(node_timex_offset_seconds) > 1`.
