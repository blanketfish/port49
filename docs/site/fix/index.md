---
title: Fix a problem
description: Find what you see, and go to the page that says what is wrong and what to do.
---

# What do you see?

Find what you see in the table. Each page says what is wrong and what to do. If nobody can log in, start with
the two checks below.

| You see | Go to |
|---|---|
| Every login fails, or devices ask for a local password | [Nobody can log in](nobody-can-log-in.md) |
| One person, or one device, cannot log in | [One person or one device cannot log in](one-login-fails.md) |
| A device refuses its local account | [Get in with break-glass](break-glass.md) |
| etcd is down, full, corrupt, or takes no writes | [etcd is down, full or damaged](etcd.md) |
| A login was refused `store_unavailable` | [A login was refused store_unavailable](etcd.md#a-login-was-refused-with-store_unavailable) |
| [`port49 revoke`](../reference/commands/port49.md#port49-revoke), `port49 directory` or another admin command is refused | [An admin command is refused](admin-command-refused.md) |
| port49-inventory's key or certificate is lost or leaked | [A lost or leaked inventory key](inventory-key.md) |
| A sync from NetBox or Nautobot fails, or says devices are held | [When a sync fails](sync-fails.md#when-a-sync-fails) |
| An alert fired | [An alert fired](../reference/alerts.md) |
| A line in port49's log you do not recognise | [Log lines](../reference/log-lines.md) |
| A process will not start | [systemd](wont-start-systemd.md), [containers](wont-start-containers.md) or [Helm](wont-start-helm.md) |
| What each device does when a part of port49 is down | [Failure matrix](../agents/failure-matrix.md) |

## Check port49d {#check-port49d}

--8<-- "docs/site/_snippets/check-port49d.md"

## Read port49's log {#read-the-log}

Most pages here say "the log says". This is where to read it, and how to find one device or one person in it.

--8<-- "docs/site/_snippets/read-the-log.md"

## Ask each store

[`port49d store-status`](../reference/commands/port49d.md#port49d-store-status) prints each store's state and exits 3
when one does not answer. [How to run it per deployment](../operate/check-health.md#store-status).

```sh title="On the port49d server"
port49d store-status
```

To see what port49 would do for one person on one device, have the person run
[`port49 explain --device <device>`](../reference/commands/port49.md#port49-explain) on their own computer. It asks
the broker and names the grant and the reason.
