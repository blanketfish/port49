---
title: Try it on your laptop
description: Run the whole of port49 on one host with Docker Compose, using a throwaway certificate authority, and sign in to it.
---

# Try it on your laptop

This page runs port49 on one host so you can see a login work. It takes about ten minutes. You need Docker
with Compose and a checkout of the port49 repository. At the end, `port49 login` prints that you are logged
in.

The trial's certificates protect nothing real. Don't use it for production. To install port49 for real,
start at [Install](../install/index.md).

--8<-- "deploy/compose/README.md:trial"

## Run a trial without etcd

This page is for a trial on one machine, with no etcd. At the end port49d runs with the memory store and keeps revocations in a
file that survives a restart. Do not use it in production: the memory store lives in one process's RAM and is lost when that process
stops. An etcd install, which is what the install guides set up, sets no `broker.revocations_file` and does not run this command.
What each store holds is on [What the stores do](../agents/stores.md).

### 1. Create the revocations file

Revocations must survive a restart, so port49d saves them to
[`broker.revocations_file`](../reference/config/port49d.md#broker-revocations_file) and reads that file at every start.

1. Create the file once, before the first start, as the user port49d runs as:

    ```sh title="On the port49d server"
    port49d init-revocations --config /etc/port49/port49d.yaml
    ```

    [`port49d init-revocations`](../reference/commands/port49d.md#port49d-init-revocations) refuses when the file exists, so a second run changes nothing.

**You should see:** the file at the path in `broker.revocations_file`, and no error.

### 2. Keep it

port49d never creates `broker.revocations_file` itself. A missing or unreadable file stops the start, because a fresh empty file would
quietly undo every revocation.

!!! warning "Never run `init-revocations` from the unit's `ExecStartPre=`"
    If the file is lost, `ExecStartPre=` would create an empty one at the next start and hide the loss. Every
    person you had revoked could then log in. Run it once, by hand.

Back up the directory that holds the file. [What to back up](../install/backups.md#what-to-back-up) says what else is in it.

## What next

- [How a login works](how-a-login-works.md) follows one login from start to finish.
- [Words we use](../reference/words-we-use.md) explains the terms.
- [Install](../install/index.md) sets port49 up for real.
