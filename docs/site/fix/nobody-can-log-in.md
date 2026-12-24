---
title: Nobody can log in
description: Find which part of port49 is down when every login fails or devices ask for a local password.
---

# Nobody can log in

Use this page when logins fail on every device, or devices ask for a local password. You will find which part
of port49 is down and what to do. Start with the check below.

## Check port49d {#check-port49d}

--8<-- "docs/site/_snippets/check-port49d.md"

## What the check tells you

| You see | What is wrong | What to do |
|---|---|---|
| The check gets no answer | port49d is down or unreachable. Devices get TCP 49 refused, or no answer, and use their local login. With no answer they [wait before each login and command](break-glass.md#no-answer). | [Start port49d](#start-port49d). Use [break-glass](break-glass.md) meanwhile. |
| The check says `waiting for the store` | port49d's store is failing. port49d refuses token logins with `store_unavailable` and has closed its listeners (it does so about 5 seconds after the store fails, at the defaults; up to 11 on some devices). Devices use their local login. | Fix the store: [when the session store is down](etcd.md#when-the-session-store-is-the-one-that-is-down). |
| The check says etcd `is full` | etcd answers reads and takes no writes. port49d has closed its listeners. | [Make room in a full etcd](etcd.md#etcd-make-room). |
| The check says etcd `reports corruption` | The same, and compacting does not help. | [etcd reports corruption](etcd.md#etcd-corrupt). |
| The check says etcd `refuses port49d's writes` or `does not finish port49d's writes` | The same. | [When etcd takes no writes](etcd.md#etcd-takes-no-writes). |
| People who hold a token log in, and [`port49 token`](../reference/commands/port49.md#port49-token) fails | The broker is down, so no new token can be minted. Open sessions continue. | [Start the broker](#start-port49d). If that takes long, see [Nobody can get a token](#nobody-can-get-a-token). |
| [`port49 token`](../reference/commands/port49.md#port49-token) fails, and the identity provider or the directory is down | No new token can be minted. Held tokens still work. | Restore the provider or the directory. If that takes long, see [Nobody can get a token](#nobody-can-get-a-token). |
| port49d or the broker says at start that etcd has "a 2 GiB size limit", or "uses more than 80% of its size limit" | Nothing is wrong yet, and the start went on. At the limit etcd refuses every write, and no token login works. | [Look after etcd](../operate/servers/etcd.md#your-own-etcd). |
| Token logins fail right after you restored etcd, and the alert [port49_redemption_restore_unjudged](../reference/alerts.md#port49_redemption_restore_unjudged) fires | port49d checks after a restore that no token comes back to life. It does this by reading a record it keeps in the store. It can't read that record now, so it can't tell whether the store went back in time, and it refuses every token login until it can. | Give port49d's etcd account read access to `meta/witness`, or fix the store. Don't delete `restore.json` to clear it. [The line to look for](../reference/log-lines.md#the-session-store-was-restored-from-a-snapshot) |

These alerts can also be firing: [port49_target_down](../reference/alerts.md#port49_target_down),
[port49_target_absent](../reference/alerts.md#port49_target_absent) and
[port49_store_health_failures_close](../reference/alerts.md#port49_store_health_failures_close).

The [failure matrix](../agents/failure-matrix.md#when-logins-fail) says what each device does in each case.

**Don't:**

- Restart port49d in a loop to "wake it". While the store is down it waits with its listener closed and
  comes back by itself.
- Change the devices' AAA configuration. They already use their local login.

## Start port49d or the broker {#start-port49d}

Start the one that is down, then run the check again. The log of the one that won't start says why:
[read it](index.md#read-the-log).

=== "systemd"

    ```sh title="On the port49d server"
    sudo systemctl start port49d
    ```

    ```sh title="On the broker server"
    sudo systemctl start port49-broker
    ```

=== "Containers"

    ```sh title="On the port49d server, in the Compose folder"
    docker compose start port49d port49-broker
    ```

=== "Helm"

    Look at the pods first. If they are there and crashing, the log says why. If a port49d or broker pod does not
    exist, someone scaled it to 0: scale it back to the number it had (the chart's default is 2).

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get pods
    kubectl -n port49 scale statefulset/port49-port49d --replicas=2
    kubectl -n port49 scale statefulset/port49-broker --replicas=2
    ```

    With another release name, replace `port49-` at the start of each name.

If it won't start: [systemd](wont-start-systemd.md), [containers](wont-start-containers.md) or [Helm](wont-start-helm.md).

## Nobody can get a token {#nobody-can-get-a-token}

The broker, the directory or the identity provider is down, and nobody holds a valid token. port49d is
healthy. A typed local password is no token, so port49d says no, and the device refuses the local account
too.

1. Bring the broker, the directory or the provider back. Held tokens keep working meanwhile.
2. If that takes too long, use [a way in](break-glass.md#no-token-way-in).

Open sessions run on. Once the broker has not re-checked a session for
[`session.staleness_ceiling`](../reference/config/port49d.md#session-staleness_ceiling) (4 hours by default),
port49d denies its commands with `context_stale`. The time counts from each session's last re-check, so some
sessions stop sooner than others.
