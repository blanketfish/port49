---
title: Look after etcd
description: Keep port49's etcd from filling up, and know what else it needs from you.
---

# Look after etcd

port49 keeps everything in etcd. When etcd is full or gone, nobody can log in through port49, so set and watch these few things. If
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

## Let only etcd's members use their own port {#members-port}

The members talk to each other on port 2380. Whoever may connect there can change everything in etcd, because etcd's user rights don't apply on that
port. So name the members' certificates, or port49d's certificate opens it too.

The example files have this. With an etcd of your own, set the common names (CN) of your members' certificates on every member. Then restart one at a time:

=== "systemd"

    ```text title="/etc/etcd/etcd-1.yaml"
    peer-transport-security:
      allowed-cn: [etcd-1, etcd-2, etcd-3]
    ```

=== "Containers"

    ```text title="compose.yaml"
    ETCD_PEER_CERT_ALLOWED_CN: etcd-1,etcd-2,etcd-3
    ```

=== "Helm"

    ```text title="statefulset.yaml"
    - {name: ETCD_PEER_CERT_ALLOWED_CN, value: "etcd-0,etcd-1,etcd-2"}
    ```

The list needs etcd 3.6. On an older one, give the members' port a CA of its own. In your firewall, open port 2380 only between the members.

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

## A record in etcd cannot be read {#a-record-cannot-be-read}

The broker's [log](../../troubleshoot/index.md#read-the-log) has this line, with a different hash each time:

```text title="You should see"
etcd: a logout record cannot be read (key_sha256 3214b841a758fd41). The person or session it names must sign in again. Nothing to do unless this repeats.
```

A logout record is damaged or empty. The hash names the record, never the person.

- **Who is affected.** Only the person or session the record names. Nobody else is refused.
- **What port49 does by itself.** It writes a readable logout in place of the record, dated at that moment and kept for at most 48 hours. Every
  broker then uses that one time. The person's sign-ins from before it are refused. They sign in again after a minute, and that works.
- **What to do.** Nothing. The line is said once for each record.
- **If it repeats** for new hashes, something keeps writing bad records into etcd. On **an etcd server**, with
  [an etcdctl with root's rights](../../troubleshoot/etcd.md#make-room-containers-helm), run `etcdctl user list` to see who may write there, and look at
  what [`port49d store-roles`](../../reference/commands/port49d.md#port49d-store-roles) says each role needs.
- **If the person stays refused for longer**, the decision log has `store_unavailable` with `store_call: read_logouts` and `store_outcome: refused`
  for them. The broker's etcd user may not write that key: add the grant that `port49d store-roles` prints.

An empty record under a mapping value (`mk/`) is different. port49 does not replace it, and it has no line of its own. Each directory check of a
person who has that mapping value fails, and only those people are refused. Delete the record as etcd's root. On **an etcd server**, with
[an etcdctl with root's rights](../../troubleshoot/etcd.md#make-room-containers-helm), list the keys and delete the one whose name holds the
mapping value (a space is `%20`, a slash `%2F`). Use your [`prefix`](../../reference/config/port49d.md#stores-directory-etcd-prefix)
in place of `/port49/`:

```sh title="On an etcd server"
etcdctl get --prefix /port49/v1/mk/ --keys-only
etcdctl del /port49/v1/mk/KEY
```
