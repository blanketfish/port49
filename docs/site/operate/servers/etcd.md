---
title: Look after etcd
description: Turn on auto-compaction, set the quota and watch the size, so that etcd does not fill up.
---

# Look after etcd

Use this page when you run your own etcd for port49. You will turn on the settings that keep etcd from
filling up, and know which warning to act on. If etcd is already full, go to
[Make room in a full etcd](../../fix/etcd.md#etcd-make-room).

## If you run your own etcd {#your-own-etcd}

An etcd that never cleans up its history fills its quota. port49 cannot see from its side whether cleanup is
on. A full etcd refuses every write, and then no login by token works.

1. Turn on auto-compaction in etcd's own configuration. The shipped examples use
   `auto-compaction-mode: periodic` with `auto-compaction-retention: "10m"`.
2. Set the quota in etcd's own configuration. The shipped examples use `quota-backend-bytes: 8589934592`
   (8 GiB). etcd's default is 2 GiB.
3. Load the shipped alert [etcd_db_nearly_full](../../reference/alerts.md#etcd_db_nearly_full). It opens a ticket
   at 80% of the quota, before anything is refused.

## What port49d and the broker say at start

[`port49d`](../../reference/commands/port49d.md#port49d-running) and
[`port49-broker`](../../reference/commands/port49-broker.md#port49-broker-running) check each member at every start. They say
so on stderr when a member has a 2 GiB size limit, etcd's default, or when a member's database uses more than
80% of its limit. They name the members, and the start goes on. A member that gave no answer is left out. A
2 GiB limit set on purpose gets the line too.

When you see it, set `quota-backend-bytes`, turn on auto-compaction (`auto-compaction-mode` and
`auto-compaction-retention`), then [compact and defragment](../../fix/etcd.md#etcd-make-room).

etcd before 3.6 does not report its size limit (we checked 3.5.21; 3.6 reports it). For such a member
port49d says nothing until its database passes 80% of etcd's 2 GiB default. Then it says how big the
database is, and that it cannot see the member's limit. Check `--quota-backend-bytes` on the member first:

- If the database is under 80% of it, there is nothing to do.
- If not, raise it, then [compact and defragment](../../fix/etcd.md#etcd-make-room).

## Next

- [Check that everything is healthy](../check-health.md)
- [Restore from a backup](restore.md)
