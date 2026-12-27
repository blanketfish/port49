---
title: Look after etcd
description: Keep port49's etcd from filling up, and know what else it needs from you.
---

# Look after etcd

port49 keeps everything in etcd. When etcd is full or gone, nobody can log in through port49. This page has the few things to set and to watch. If
etcd is full now, go to [Make room in a full etcd](../../troubleshoot/etcd.md#etcd-make-room).

## Keep it from filling up {#your-own-etcd}

etcd keeps the history of every change, and port49 writes at each login. Without a clean-up it reaches its size limit and refuses every write.

The example files of all three installs have the right settings. With an etcd of your own, set these on every member and restart one at a time:

=== "systemd"

    ```text title="/etc/etcd/etcd-1.yaml"
    auto-compaction-mode: periodic
    auto-compaction-retention: "10m"
    quota-backend-bytes: 8589934592
    ```

=== "Containers"

    ```text title="compose.yaml"
    ETCD_AUTO_COMPACTION_MODE: periodic
    ETCD_AUTO_COMPACTION_RETENTION: 10m
    ETCD_QUOTA_BACKEND_BYTES: "8589934592"
    ```

=== "Helm"

    ```text title="statefulset.yaml"
    - {name: ETCD_AUTO_COMPACTION_MODE, value: periodic}
    - {name: ETCD_AUTO_COMPACTION_RETENTION, value: "10m"}
    - {name: ETCD_QUOTA_BACKEND_BYTES, value: "8589934592"}
    ```

The first two throw away history older than ten minutes. The last sets the limit to 8 GiB. etcd's own default is 2 GiB.

## Watch it

- **Size.** The alert [etcd_db_nearly_full](../../reference/alerts.md#etcd_db_nearly_full) fires at 80% of the limit, before anything is refused. It needs
  etcd's own metrics in your [monitoring](../../install/monitoring.md).
- **What port49 says.** [`port49d`](../../reference/commands/port49d.md#port49d-running) and
  [`port49-broker`](../../reference/commands/port49-broker.md#port49-broker-running) look at each member when they start, and log a line when one has the
  2 GiB default or is over 80% full. They start anyway. Set the limit and the clean-up as above, then
  [make room](../../troubleshoot/etcd.md#etcd-make-room).
- **An etcd before 3.6** doesn't tell port49 its limit. port49 then speaks up at 80% of 2 GiB. If you set a higher limit yourself, there is nothing to do.
- **The disk.** A slow disk makes logins fail in bursts ([what etcd needs](../../reference/requirements.md#etcd-disk)).
- **The certificates.** Those from our example end after a year, and an alert warns you about etcd's members and CA, but not `root`
  ([renew them](../keys/etcd-certificates.md)).
- **The backups.** Look now and then whether today's file is there, and copied to another machine ([Turn on backups](../../install/backups.md)).
