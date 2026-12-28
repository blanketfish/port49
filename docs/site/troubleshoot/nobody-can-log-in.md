---
title: Nobody can log in
description: Find which part of port49 is down when every login fails or devices ask for a local password.
---

# Nobody can log in

Find the part that is down, and get logins working again. If you must get into a device before that,
[use break-glass](break-glass.md), the device's own local account.

## Check port49d {#check-port49d}

Run this first, on each port49d server your devices use:

--8<-- "docs/site/_snippets/check-port49d.md"

## What the check tells you {#what-the-check-tells-you}

| The answer | What is wrong | What to do |
|---|---|---|
| None, or connection refused | port49d isn't running, or it can't start because etcd is down. Devices use [break-glass](break-glass.md). | Ask again for a minute. If it says `waiting for the store` once, [bring etcd back](etcd.md#when-the-session-store-is-the-one-that-is-down). If not, [start port49d](#start-port49d). |
| `waiting for the store` | etcd, port49's database, doesn't answer. port49d has closed its TACACS+ port, so devices use [break-glass](break-glass.md). | [Bring etcd back](etcd.md#when-the-session-store-is-the-one-that-is-down). |
| etcd `is full` | etcd takes no writes, so no token works. port49d has closed its port. | [Make room in etcd](etcd.md#etcd-make-room). |
| etcd `reports corruption`, or a line about port49d's role or its writes | The same. | [etcd takes no writes](etcd.md#etcd-takes-no-writes). If it started right after you restored etcd, don't delete `restore.json`. |
| `waiting for a first bundle` | A new port49d has no device list yet. | [Fix the sync](sync-fails.md). |
| `starting` or `draining` | port49d is starting or stopping. | Wait a few seconds and ask again. |
| `serving` | port49d is up. The fault is elsewhere. | Read on. |

## port49d says `serving` {#port49d-serves}

On **your computer**, try one login with [`port49 ssh`](../reference/commands/port49.md#port49-ssh), which gets a token and then connects:

```sh title="On your computer"
port49 ssh <device>
```

- **It gets no token.** Go to [Nobody can get a token](#nobody-can-get-a-token).
- **It connects, and the device refuses you.** [Read port49d's log](index.md#read-the-log).
    - It has records of the refused logins: look up their reason in
      [One person or one device cannot log in](one-login-fails.md#what-the-record-says).
    - It has none: the devices don't reach port49d. Check the path to TCP port 49, or your TLS port, and any load balancer.

Don't restart port49d again and again: once etcd is back, it opens by itself. Don't change the devices' AAA lines either.

## Start port49d or the broker {#start-port49d}

=== "systemd"

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo systemctl start port49d
    ```

    ```sh title="On the broker server"
    sudo systemctl start port49-broker
    ```

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose start port49d port49-broker
    ```

=== "Helm"

    **Where you run kubectl and helm**:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get pods
    ```

    If a pod starts again and again, read why its last start ended: `kubectl -n port49 logs port49-port49d-0 --previous`.

    If a pod is missing, someone scaled it to 0. Scale it back to the number in your `values.yaml` (the chart's default is 2):

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 scale statefulset/port49-port49d --replicas=<number>
    kubectl -n port49 scale statefulset/port49-broker --replicas=<number>
    ```

Then run the check again. If it won't start, go to the page for [systemd](wont-start-systemd.md),
[containers](wont-start-containers.md) or [Helm](wont-start-helm.md).

## Nobody can get a token {#nobody-can-get-a-token}

port49d is healthy here, so devices still ask it, and it refuses break-glass.

1. Look at what `port49 ssh` or `port49 login` says:

    | It says | What to do |
    |---|---|
    | `no agent at` | You aren't signed in. Run [`port49 login`](../reference/commands/port49.md#port49-login) and try again. |
    | the broker `is unreachable` or `did not answer` | [Start the broker](#start-port49d). |
    | `identity_provider_unavailable` | Bring back your identity provider. |
    | `directory_unavailable`, or `the directory did not answer` | Bring back a directory server. |
    | `store_unavailable`, or `could not reach its store` | [Bring etcd back](etcd.md). |

    For anything else, read [the broker's log](index.md#read-the-log). People who already hold a token can log in meanwhile.
2. If that takes too long, use [a way in with break-glass](break-glass.md#no-token-way-in).

Open sessions keep working at first. After [`session.staleness_ceiling`](../reference/config/port49d.md#session-staleness_ceiling)
(4 hours by default) port49 denies their commands with `context_stale`.

## Logins are slow {#slow-logins}

If logins work but take seconds, one port49d in the device's list probably gives no answer at all: its machine is off, or a
firewall drops the packets. The device waits for it before it asks the next one. NX-OS waits 6 to 10 seconds at every login and
about 6 seconds at every command. Junos waits about 3 seconds at every login.

Bring that machine or path back.

The alerts [port49_target_down](../reference/alerts.md#port49_target_down) and
[port49_target_absent](../reference/alerts.md#port49_target_absent) name a port49d that is gone. A login refused with
`store_unavailable` means [etcd didn't answer](etcd.md#a-login-was-refused-with-store_unavailable).
