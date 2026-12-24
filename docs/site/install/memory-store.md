---
title: Run a trial without etcd
description: Start port49d with the memory store for a trial, and keep its revocations file safe.
---

# Run a trial without etcd

This page is for a trial on one machine, with no etcd. At the end port49d runs with the memory store and keeps revocations in a
file that survives a restart. Do not use it in production: the memory store lives in one process's RAM and is lost when that process
stops. An etcd install, which is what the install guides set up, sets no `broker.revocations_file` and does not run this command.
What each store holds is on [What the stores do](../how-it-works/stores.md).

## 1. Create the revocations file

Revocations must survive a restart, so port49d saves them to
[`broker.revocations_file`](../reference/config/port49d.md#broker-revocations_file) and reads that file at every start.

1. Create the file once, before the first start, as the user port49d runs as:

    ```sh title="On the port49d server"
    port49d init-revocations --config /etc/port49/port49d.yaml
    ```

    [`port49d init-revocations`](../reference/commands/port49d.md#port49d-init-revocations) refuses when the file exists, so a second run changes nothing.

**You should see:** the file at the path in `broker.revocations_file`, and no error.

## 2. Keep it

port49d never creates `broker.revocations_file` itself. A missing or unreadable file stops the start, because a fresh empty file would
quietly undo every revocation.

!!! warning "Never run `init-revocations` from the unit's `ExecStartPre=`"
    If the file is lost, `ExecStartPre=` would create an empty one at the next start and hide the loss. Every
    person you had revoked could then log in. Run it once, by hand.

Back up the directory that holds the file. [What to back up](backups-and-monitoring.md#what-to-back-up) says what else is in it.
