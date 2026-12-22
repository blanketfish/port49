---
title: Fix a problem
description: Find what you see, and go to the page that says what is wrong and what to do.
---

# Fix a problem

Find what you see in the table. Each page says what is wrong and what to do. If nobody can log in, start with
the two checks below.

| You see | Go to |
|---|---|
| Every login fails, or devices ask for a local password | [Nobody can log in](nobody-can-log-in.md) |
| One person, or one device, cannot log in | [One person or one device cannot log in](one-login-fails.md) |
| A device refuses its local account | [Get in with break-glass](break-glass.md) |
| etcd is down, full, corrupt, or takes no writes | [etcd is down, full or damaged](etcd.md) |
| A login was refused `store_unavailable` | [A login was refused store_unavailable](store-unavailable.md) |
| [`port49 revoke`](../reference/commands.md#port49-revoke), `port49 directory` or another admin command is refused | [An admin command is refused](admin-command-refused.md) |
| port49-inventory's key or certificate is lost or leaked | [A lost or leaked inventory key](inventory-key.md) |
| A sync from NetBox or Nautobot fails | [When a sync fails](../admin/inventory-sync-problems.md#when-a-sync-fails) |
| An alert fired | [An alert fired](alerts.md) |
| A line in port49's log you do not recognise | [Log lines](log-lines.md) |
| A process will not start | [systemd](../operate/systemd/troubleshoot.md), [containers](../operate/containers/troubleshoot.md) or [Helm](../operate/helm/troubleshoot.md) |
| What each device does when a part of port49 is down | [Failure matrix](../operate/troubleshooting/failure-matrix.md) |

## Two checks that answer most first questions

1. **Is port49d serving?** Run this from any machine that reaches port49d. A `200` means it is serving. A
   `503` with `waiting for the store` means its store is failing and it has closed its TACACS+ listener.

    ```sh title="On your workstation"
    curl <port49d-host>:9049/readyz
    ```

2. **Does each store answer?** Run [`port49d store-status`](../reference/commands.md#port49d-store-status). It
   prints each store's state and exits 3 when one does not answer
   ([how to run it per deployment](../operate/check-health.md#store-status)).

    ```sh title="On the port49d server"
    port49d store-status
    ```

To see what port49 would do for one person on one device, have the person run
[`port49 explain --device <device>`](../reference/commands.md#port49-explain) on their own computer. It asks
the broker and names the grant and the reason.
