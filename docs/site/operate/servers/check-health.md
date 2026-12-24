---
title: Check that everything is healthy
description: Three quick checks that show whether port49d, the broker and the stores are healthy.
---

# Check that everything is healthy

Use this page when you want to know whether port49 is healthy, for example after an upgrade or when a person
reports a problem. It takes a minute. You will know whether each process runs and each store answers.

## 1. Ask each process

The answer `serving` means the process is up. [The start page](../../fix/index.md#check-port49d) says what every
other answer means. The metrics ports listen on `127.0.0.1` by default, so ask on the server that runs the
process.

=== "systemd"

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    ```

    ```sh title="On the broker server"
    curl 127.0.0.1:9050/readyz
    ```

=== "Containers"

    Run these on the Docker host.

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    curl 127.0.0.1:9050/readyz
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl get --raw "/api/v1/namespaces/port49/pods/port49-port49d-0:9049/proxy/readyz"
    kubectl get --raw "/api/v1/namespaces/port49/pods/port49-broker-0:9050/proxy/readyz"
    ```

    With another release name, replace `port49-` at the start of each pod name.

The broker's `/readyz` stays `200` through a store outage. Use step 2 to see its stores.

A supervisor that restarts a container must use `/healthz`, not `/readyz`. See
[Health checks](../../reference/health-checks.md).

## 2. Ask for the state of each store {#store-status}

Use [`port49d store-status`](../../reference/commands/port49d.md#port49d-store-status) to see which store is down and how
old port49d's copy of the directory is.

=== "systemd"

    ```sh title="On the port49d server"
    port49d store-status
    ```

=== "Containers"

    ```sh title="On the port49d server, in the Compose folder"
    docker compose exec port49d port49d store-status
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 exec <pod> -- port49d store-status
    ```

On a broker, run [`port49-broker store-status`](../../reference/commands/port49-broker.md#port49-broker-store-status) the same
way. It asks `127.0.0.1:9050`. For another address, give that process's
[`metrics_listen`](../../reference/config/port49d.md#metrics_listen) address with `--metrics`.

It prints one line per store: the backend, the etcd members answering out of those listed, whether the store
is reachable, and the directory's cache age. Exit 0 means every store answers, 3 means one does not, and 1
means the process does not answer.

??? info "Reading the output"
    ```text title="You should see"
    directory  etcd    3/3 members  reachable  cache 0.4s
    session    etcd    1/1 members  reachable
    directory  etcd    ?/? members  unreachable  cache 41.2s  1 logouts pending
               <why the store did not answer, on a line of its own>
    ```

    `feeds down:` lists a feed whose watch has stopped. A session store that is the directory store prints
    `shares the directory store`, and the memory backend prints `in process`.

## 3. Ask what port49 would do for one person

Have the person run this on their own computer. It asks the broker and names the grant and the reason.

```sh title="On your workstation"
port49 explain --device <device>
```

See [`port49 explain`](../../reference/commands/port49.md#port49-explain).

## When a check fails

| You see | Go to |
|---|---|
| `/readyz` does not answer | [Nobody can log in](../../fix/nobody-can-log-in.md) |
| `waiting for the store`, or `store-status` exits 3 | [etcd is down, full or damaged](../../fix/etcd.md) |
| `explain` names no grant | [One person or one device cannot log in](../../fix/one-login-fails.md) |
