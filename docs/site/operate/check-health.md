---
title: Check that everything is healthy
description: Three quick checks that show whether port49d, the broker and etcd are healthy.
---

# Check that everything is healthy

Use this page after an upgrade, or when someone reports a problem. After a minute you know whether each program runs, whether it reaches etcd,
and what port49 would do for one person.

## 1. Ask each program

`serving` means that it is up. [Nobody can log in](../troubleshoot/nobody-can-log-in.md#what-the-check-tells-you) explains every other answer.

=== "systemd"

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    ```

    ```sh title="On the broker server"
    curl 127.0.0.1:9050/readyz
    ```

=== "Containers"

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    curl 127.0.0.1:9050/readyz
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl get --raw "/api/v1/namespaces/port49/pods/port49-port49d-0:9049/proxy/readyz"
    kubectl get --raw "/api/v1/namespaces/port49/pods/port49-broker-0:9050/proxy/readyz"
    ```

    Ask the other pods too (`-1`). With another release name, replace `port49-` at the start of each pod name.

The broker says `serving` even when it can't reach etcd. The next check shows that.

## 2. Ask whether etcd answers {#store-status}

[`port49d store-status`](../reference/commands/port49d.md#port49d-store-status) shows it for port49d, and
[`port49-broker store-status`](../reference/commands/port49-broker.md#port49-broker-store-status) for the broker.

=== "systemd"

    ```sh title="On the port49d server"
    port49d store-status
    ```

    ```sh title="On the broker server"
    port49-broker store-status
    ```

=== "Containers"

    ```sh title="On the port49d server, in the Compose folder"
    docker compose exec port49d port49d store-status
    docker compose exec port49-broker port49-broker store-status
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 exec port49-port49d-0 -- port49d store-status
    kubectl -n port49 exec port49-broker-0 -- port49-broker store-status
    ```

```text title="You should see"
directory  etcd    3/3 members  reachable  cache 0.4s
session    shares the directory store
```

Each line is one store: `directory` has people and revocations, `session` has the open sessions. With one etcd they are the same. `3/3 members` counts the etcd
members that answer, and `cache` is the age of port49's own copy. The command exits 0 when every store answers and 3 when one doesn't.

`logouts pending` on a line means that a logout from your identity provider hasn't reached the directory store yet.

## 3. Ask what port49 would do for one person

Have the person run [`port49 explain`](../reference/commands/port49.md#port49-explain). It names the grant that lets them in, or the reason that
nothing does:

```sh title="On your workstation"
port49 explain --device <device>
```

## When a check fails

| You see | Go to |
|---|---|
| no answer from `/readyz` | [Nobody can log in](../troubleshoot/nobody-can-log-in.md) |
| `waiting for the store`, or `store-status` exits 3 | [etcd is down, full or damaged](../troubleshoot/etcd.md) |
| `explain` names no grant | [One person or one device cannot log in](../troubleshoot/one-login-fails.md) |

If a monitoring tool should restart a dead program, let it ask `/healthz`, not `/readyz` ([Health checks](../reference/health-checks.md)).
