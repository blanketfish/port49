---
title: "Replace etcd's CA"
description: Replace the certificate authority that signs etcd's certificates, without losing etcd for port49d, the broker or the inventory service.
---

# Replace etcd's CA

This page replaces the CA that signs etcd's certificates, in three steps. At the end etcd, port49d, the broker and
port49-inventory all use the new CA and the old one is gone from every file. Restart only one host, or one etcd member, at a
time.

port49-inventory checks port49d's and the broker's certificates with etcd's CA, and they check its certificate with the same
one. So port49-inventory needs the new CA before any of these certificates changes.

!!! warning "Finish before the old CA expires"
    port49d and the broker don't start while `ca.pem` has an expired CA in it, even beside a valid one.

## Steps

1. **Trust both CAs.**
    1. Put both certificates, the old and the new one, into `trusted-ca-file` of each etcd member.
    2. Put both into `/etc/port49/etcd/ca.pem` on every port49 host. With containers, use `local/etcd/ca.pem`, then run
       `docker compose up -d`. With Helm, use `ca.crt` in the Secret `port49-etcd-ca`.
    3. Restart etcd's members, then port49-inventory, port49d and the broker.
2. **Replace the certificates** of etcd's members, port49d, the broker and port49-inventory with ones from the new CA.
   Restart port49d and the broker: they read their certificate only at the start, and would lose etcd in step 3. etcd and
   port49-inventory need no restart here.
3. **Take the old CA out** of all these files, and restart etcd's members, port49-inventory, port49d and the broker again.

## How to restart each part

=== "systemd"

    ```sh title="On the port49d and broker servers"
    sudo systemctl restart port49-inventory port49d port49-broker
    ```

    Run it on one host at a time. Restart an etcd member with your own tooling, one member at a time.

=== "Containers"

    ```sh title="On the port49d server, in the Compose folder"
    docker compose up -d
    docker compose restart port49-inventory port49d port49-broker
    ```

    Put the CA files in `local/etcd/ca.pem` first. `up -d` copies them in.

=== "Helm"

    Put both CAs in `ca.crt` of the Secret `port49-etcd-ca`, then restart the pods one after the other:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 rollout restart statefulset/port49-port49d
    kubectl -n port49 rollout restart statefulset/port49-broker
    kubectl -n port49 rollout restart statefulset/port49-inventory
    ```

    Wait for `kubectl -n port49 rollout status` of each to say the rollout is complete before the next.

## Don't forget etcd's `root` user

Replace the certificate of etcd's `root` user in step 2. The [daily snapshots](../../install/backups-and-monitoring.md#what-to-back-up) use it, and after
step 3 they would fail without a word in port49's logs. If they run on a host that isn't an etcd member, the file in its
`ETCDCTL_CACERT` needs both CAs in step 1 and loses the old one in step 3.

## Check it

After step 3, on each port49d and broker server, check that it is ready:

```sh title="On the port49d and broker servers"
port49d healthcheck --ready && port49-broker healthcheck --ready
```

Command reference: [`port49d healthcheck`](../../reference/commands/port49d.md#port49d-healthcheck),
[`port49-broker healthcheck`](../../reference/commands/port49-broker.md#port49-broker-healthcheck). Both exit 0 when the process can reach
etcd. A host that still has only the old CA fails to connect, and its log names the certificate. [Stores](../../how-it-works/stores.md) shows what
a healthy store looks like.
