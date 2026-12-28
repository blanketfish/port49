---
title: Check that everything is healthy
description: Three quick checks that show whether port49d, the broker and etcd are healthy.
---

# Check that everything is healthy

Check port49 after an upgrade, or when someone reports a problem. It takes a minute.

<a id="1-ask-each-program"></a>

## 1. Check port49d and the broker

Ask each one whether it's ready. Both should answer `serving`. [Nobody can log in](../troubleshoot/nobody-can-log-in.md#what-the-check-tells-you) explains every other answer. If you use NetBox or Nautobot, check
`port49-inventory` too: it has no text to show, so read the number. `200` means that it has a list, `503` that it has none yet.

=== "systemd"

    On **the port49d server**:

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    ```

    ```sh title="On the broker server"
    curl 127.0.0.1:9050/readyz
    ```

    ```sh title="On the inventory server"
    curl -s -o /dev/null -w '%{http_code}\n' 127.0.0.1:9051/readyz
    ```

=== "Containers"

    On **the port49d server**:

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    curl 127.0.0.1:9050/readyz
    curl -s -o /dev/null -w '%{http_code}\n' 127.0.0.1:9051/readyz      # port49-inventory
    ```

=== "Helm"

    **Where you run kubectl and helm**:

    ```sh title="Where you run kubectl and helm"
    kubectl get --raw "/api/v1/namespaces/port49/pods/port49-port49d-0:9049/proxy/readyz"
    kubectl get --raw "/api/v1/namespaces/port49/pods/port49-broker-0:9050/proxy/readyz"
    ```

    `port49-inventory` is ready when `kubectl -n port49 get pod port49-inventory-0` shows `1/1`.

    Check your other pods too (`-1` and up). With another release name, replace `port49-` at the start of each pod name.

The broker says `serving` even when it can't reach etcd. The next check shows that.

## 2. Check etcd {#store-status}

[`port49d store-status`](../reference/commands/port49d.md#port49d-store-status) shows it for port49d, and
[`port49-broker store-status`](../reference/commands/port49-broker.md#port49-broker-store-status) for the broker.

=== "systemd"

    On **the port49d server**:

    ```sh title="On the port49d server"
    port49d store-status
    ```

    ```sh title="On the broker server"
    port49-broker store-status
    ```

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose exec port49d port49d store-status
    docker compose exec port49-broker port49-broker store-status
    ```

=== "Helm"

    **Where you run kubectl and helm**:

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

<a id="3-ask-what-port49-would-do-for-one-person"></a>

## 3. Check one person's access

Have the person run, on **their computer**, [`port49 explain`](../reference/commands/port49.md#port49-explain). It names the grant that lets them in, or the reason that
nothing does:

```sh title="On your computer"
port49 explain --device <device>
```

## When a check fails

| You see | Go to |
|---|---|
| no answer from `/readyz` | [Nobody can log in](../troubleshoot/nobody-can-log-in.md) |
| `waiting for the store`, or `store-status` exits 3 | [etcd is down, full or damaged](../troubleshoot/etcd.md) |
| `explain` names no grant | [One person or one device cannot log in](../troubleshoot/one-login-fails.md) |

If a monitoring tool should restart a dead program, let it ask `/healthz`, not `/readyz` ([Health checks](../reference/health-checks.md)).
