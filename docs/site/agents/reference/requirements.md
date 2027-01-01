---
title: "Requirements: every case"
search:
  boost: 0.3
description: What every port49 deployment needs from the network, etcd, disks and clocks.
---

# Requirements: every case

The complete entries of [Requirements](../../reference/requirements.md), under the same anchors.

This page lists what every deployment needs before you install: the right source address, etcd, a fast disk, a kept
volume and clocks. Check each against your hosts first. The install pages for [systemd](../../install/systemd.md),
[containers](../../install/containers.md) and [Helm](../../install/helm.md) each have a step
that meets them.

## Device source address

port49d admits a device by the address it sees, so nothing in front of port 49 may rewrite the
device's source address. A NAT or a proxy in front of port 49 breaks admission, unless each device
keeps its own fixed address there and the inventory lists it.

- On a host, this is the default.
- In a container, a published port can change the address. See [Install with containers](../../install/containers.md).
- In Kubernetes, a `LoadBalancer` Service needs `externalTrafficPolicy: Local`, which is the chart's
  default. `Cluster` makes port49d see a pod-network or node address. The measurements are on
  [Install with Helm](../../install/helm.md).

## etcd

port49 runs on its own etcd cluster of three members, never another system's. The cluster needs port49's
two roles (`port49d store-roles` prints them), compaction, a quota and backups.

A member must be etcd 3.4.24, 3.5.8 or 3.6 or later. port49d refuses an older one and says which. Its
start line names every member it checked, for example `etcd https://etcd-1.example.com:2379 3.6.15, ... at
or above the floor (3.4.24, 3.5.8 or 3.6)`. Every config names every member's URL, never a load
balancer or a VIP.

The memory store is one process and is for a trial only. See [Stores](../stores.md).

## etcd disk

!!! info "WAL fsync p99 under 10 ms"
    etcd needs a disk with sustained WAL fsync p99 under 10 ms, which is etcd's own guidance. Datacenter
    NVMe and cloud SSD volumes qualify. A consumer QLC drive does not.

A drive that stalls pushes port49's store calls past the 500 ms call timeout in bursts, and a store call
that times out answers a token login `store_unavailable`. The `etcd_disk_slow` alert fires when the WAL
fsync p99 or the backend commit p99 stays over its limit for 10 minutes. It reads etcd's own metrics, so
scrape etcd.

??? info "How we tested this"
    On a GCE pd-ssd (400 GB, declared by the operator) the load run passed every cell with a WAL fsync mean
    of 0.72 to 0.86 ms. A consumer QLC drive failed it. The figures and the gates are in
    [`load-beehive-gates.md`](https://github.com/blanketfish/port49/blob/main/tests/lab/results/load-beehive-gates.md),
    and the other `load-*` files in `tests/lab/results/` are the rest of the run.

port49d's accounting spool directory needs the same, under 10 ms. That figure is port49's alert
threshold, not etcd's. port49d acknowledges each accounting record only after an fsync, so a slow disk
caps accounting latency. The `port49_accounting_spool_disk_slow` alert watches it.

## broker.state_dir { #broker-state-dir }

`broker.state_dir` holds the revocation marks, the witness (the broker's record of the store's last
state) and the issuing CA. It must survive a restart, so put it on a volume that is kept and back it up
with the host. Each broker has its own.

## State files {#state-files}

port49 writes four small files: three so that it can tell after an etcd restore what the restore lost, and one so that a port49d that restarts while the directory is unreachable knows which revocations stand. Keep each on a
volume that survives a restart, and back it up ([what to back up](../../install/backups.md#what-to-back-up)).

| File | Who writes it, and where | If you lose it |
|---|---|---|
| `restore.json` | port49d, beside the accounting spool: [`accounting.spool_path`](config/port49d.md#accounting-spool_path) plus `.restore.json`. | After a restore, port49d can't tell that a token it gets back was spent. Delete the unspent tokens before port49d reaches the restored store ([why](../restores.md#the-restore-floor)). |
| `revocations.json` | port49d, beside the accounting spool: [`accounting.spool_path`](config/port49d.md#accounting-spool_path) plus `.revocations.json`. Written only with [several regions](../../install/several-regions.md). It holds the revocations port49d last had from the directory, at mode 0600 and at most 8 MiB, and no secret. | Nothing, unless port49d restarts while the directory etcd is away. |
| `marks.json` | Each broker, in its `broker.state_dir`. It copies the revocations. | The broker can't put back a revocation that a restore lost, and logs `had no marks.json at this start`. If no broker's copy survived, make every revocation since the snapshot again. |
| `witness.json` | Each broker, in its `broker.state_dir`. It records the store's last state. | The broker can't tell a restore, so the first time it takes over the store's records it deletes every unspent token. Each person asks for a new token once. |

## Clocks

Every broker host and every port49d host keeps its clock on NTP. In Kubernetes these are the nodes'
clocks, and in a container the host's. A subject's `token_ttl` may be 30 seconds, so the hosts' clocks
must differ by far less than that.

??? info "How a wrong clock changes a login"
    The broker writes a token with its expiry, which is its own time of minting plus `token_ttl`. port49d
    honours the token only before that time on its own clock, and the store's leases only clean up later.
    On etcd, the two clocks therefore decide a login together.

    - **A broker behind.** A broker 20 seconds behind turns a 30-second token into a 10-second one. One 30
      seconds behind mints tokens that are dead on arrival, and every login with one fails
      `token_not_found`, the same as a typo. Nothing else points at the clock.
    - **A broker ahead.** Each token lasts longer by the skew, until its lease reclaims it: at most
      `lease_grace` (5 minutes) plus two minutes past `token_ttl`.

      port49d logs `clock: a token was
      minted ... ahead of this host's clock`, counts it in `port49_token_minted_ahead_total` and raises
      the `port49_token_clock_skew` ticket. Skew never admits a token minted for another device or one
      already spent. It widens an unspent token's window only up to that bound.
    - **A session's end time.** A session ends at its `auth_time` plus `max_session_age`. For a
      certificate login `auth_time` is the broker's own clock, and for OIDC the provider's, capped at the
      broker's current time. Skew moves the end time by the skew.
    - **A [context](../../reference/glossary.md)'s verification time.** It is capped at port49d's
      clock: a broker behind makes a context look staler (`context_stale` sooner), and one ahead cannot
      push it into the future.

    The memory store is one process and has one clock.

port49 cannot see a broker that is behind, so alert on the hosts' own NTP sync. With node_exporter,
alert on `node_timex_sync_status == 0` and on `abs(node_timex_offset_seconds) > 1`.
