---
title: Try it on your laptop
description: Run all of port49 on one machine with Docker Compose and throwaway certificates, and sign in to it.
---

# Try it on your laptop

At the end the whole of port49 runs on your machine, and you are signed in to it. There is no device in this trial:
[A small pilot](pilot.md) adds a real switch.

--8<-- "deploy/compose/README.md:trial"

## Run a trial without etcd

You can also run port49d alone, with everything in its memory. This is for tests only: when port49d stops, every session is gone.
You set it up through [`stores`](../reference/config/port49d.md#stores) and a `broker:` block in `port49d.yaml`.

Only revocations outlive a restart, in the file that
[`broker.revocations_file`](../reference/config/port49d.md#broker-revocations_file) names. Create it once, before the first start, with
[`port49d init-revocations`](../reference/commands/port49d.md#port49d-init-revocations):

```sh title="On the port49d server"
sudo -u port49d port49d init-revocations
```

!!! warning "Never run `init-revocations` from a unit's `ExecStartPre=`"
    port49d never creates `broker.revocations_file` itself, and won't start without it. Otherwise a lost file would come back
    empty, and everyone you had revoked could log in again.

Next: [A small pilot](pilot.md), a login to one real switch.
