---
title: Troubleshoot
description: Find what you see, and go to the page that says what is wrong and what to do.
---

# What do you see?

Start here when something is wrong. If logins fail, first find out whether it is everyone.

| Who can't log in? | Go to |
|---|---|
| Everyone, or devices ask for a local password | [Nobody can log in](nobody-can-log-in.md) |
| One person, or one device | [One person or one device cannot log in](one-login-fails.md) |
| You must get into a device now, and it refuses its local account | [Get in with break-glass](break-glass.md) |
| Nobody is refused, but logins or commands take many seconds | [Logins are slow](nobody-can-log-in.md#slow-logins) |

For anything else, find what you see:

| You see | Go to |
|---|---|
| port49d or the broker won't start | [systemd](wont-start-systemd.md), [containers](wont-start-containers.md) or [Helm](wont-start-helm.md) |
| A message says etcd is full, corrupt, or takes no writes | [etcd is down, full or damaged](etcd.md) |
| A device that uses TLS can't connect | [TLS problems](tls.md) |
| [`port49 revoke`](../reference/commands/port49.md#port49-revoke) or another admin command is refused | [An admin command is refused](admin-command-refused.md) |
| A sync from NetBox or Nautobot fails | [A sync fails](sync-fails.md) |
| port49d or the broker refuses a device list or a policy | [port49d refuses a list or a policy](list-refused.md) |
| A device is missing from port49 | [Devices port49 leaves out](devices-left-out.md) |
| The inventory service's key is lost or leaked | [A lost or leaked inventory key](inventory-key.md) |
| No broker and no backup has the issuing CA any more | [If the CA is lost](../operate/keys/issuing-ca.md#if-the-ca-is-lost) |
| An encryption key is gone with its container volume | [Put a saved key back](../operate/keys/encryption-key.md#put-back) |
| A backup job failed | [If a backup fails](../install/backups.md#backup-fails) |
| An alert fired | [Alerts](../reference/alerts.md) |
| A line in the log you don't recognise | [Log lines](../reference/log-lines.md) |

## Check port49d {#check-port49d}

This asks port49d whether it answers devices. Run it on the port49d server, because it listens only there.

--8<-- "docs/site/_snippets/check-port49d.md"

`serving` means port49d is up. [What every other answer means](nobody-can-log-in.md#what-the-check-tells-you).

## Read port49's log {#read-the-log}

port49d's log has the logins and commands. The broker's log has the tokens and revocations.

=== "systemd"

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b -n 100 --no-pager
    ```

    ```sh title="On the broker server"
    sudo journalctl -u port49-broker -b -n 100 --no-pager
    ```

    ```sh title="On the inventory server"
    sudo journalctl -u port49-inventory -b -n 100 --no-pager
    ```

    journald's rate limit is set so high for port49d and the broker that it drops no record. journald deletes the oldest lines when it reaches its
    size limit, `SystemMaxUse` in `/etc/systemd/journald.conf`. To keep them longer, send them to a log server.

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose logs --tail 100 port49d
    docker compose logs --tail 100 port49-broker
    docker compose logs --tail 100 port49-inventory
    ```

    If a Docker log driver sends the logs to another server, set its option `mode: non-blocking`. port49 then never waits for that server. Docker drops
    new lines while its buffer is full: 1 MB, or your `max-buffer-size`. Apply it with `docker compose up -d`.

=== "Helm"

    Each pod has its own log. The second pod's name ends in `-1`.

    **Where you run kubectl and helm**:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 logs --tail 100 port49-port49d-0
    kubectl -n port49 logs --tail 100 port49-broker-0
    kubectl -n port49 logs --tail 100 port49-inventory-0
    ```

To find one person or one device in it, see [Find the attempt](one-login-fails.md#find-the-attempt).

The Helm commands in this area use the release `port49` in the namespace `port49`. With another release name, replace
`port49-` at the start of each name.
