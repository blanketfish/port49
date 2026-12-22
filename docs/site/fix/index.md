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
| A sync from NetBox or Nautobot fails | [When a sync fails](sync-fails.md#when-a-sync-fails) |
| An alert fired | [An alert fired](alerts.md) |
| A line in port49's log you do not recognise | [Log lines](log-lines.md) |
| A process will not start | [systemd](../operate/systemd/troubleshoot.md), [containers](../operate/containers/troubleshoot.md) or [Helm](../operate/helm/troubleshoot.md) |
| What each device does when a part of port49 is down | [Failure matrix](../operate/troubleshooting/failure-matrix.md) |

## Check port49d {#check-port49d}

Run this first. It asks port49d whether it is serving. The metrics port listens on `127.0.0.1` by default on
systemd and containers, so run it on the port49d server.

=== "systemd"

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    ```

=== "Containers"

    Run this on the Docker host. The stack publishes the port on `127.0.0.1` only.

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl get --raw "/api/v1/namespaces/port49/pods/<release>-port49d-0:9049/proxy/readyz"
    ```

What the answer means:

| You see | What it means |
|---|---|
| `serving` | port49d runs and answers devices. |
| `waiting for the store` | port49d's store is failing. It has closed its TACACS+ listener, and devices use their local login. [etcd is down, full or damaged](etcd.md) |
| etcd `is full`, `reports corruption`, `refuses port49d's writes` or `does not finish port49d's writes` | etcd answers reads and takes no writes. port49d has closed its listener. [etcd is down, full or damaged](etcd.md) |
| `starting` or `draining` | port49d is starting, or shutting down. Wait a few seconds. |
| No answer | port49d is not running, or you asked from the wrong machine. [Nobody can log in](nobody-can-log-in.md) |

## Ask each store

[`port49d store-status`](../reference/commands.md#port49d-store-status) prints each store's state and exits 3
when one does not answer. [How to run it per deployment](../operate/check-health.md#store-status).

```sh title="On the port49d server"
port49d store-status
```

To see what port49 would do for one person on one device, have the person run
[`port49 explain --device <device>`](../reference/commands.md#port49-explain) on their own computer. It asks
the broker and names the grant and the reason.
