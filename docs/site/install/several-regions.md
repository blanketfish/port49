---
title: Several regions
description: Run port49 in more than one region, with one directory etcd stretched across them and a session etcd in each region.
---

# Several regions

This page sets up port49 for more than one region. At the end each region runs its own `port49d` and `port49-broker`, all regions share
one directory, and each region has its own session etcd. Do it after the install for one region works, and before people use it. You
need a working [install](index.md) in one region, and an etcd member in each region.

port49 keeps its state in two stores. The directory store holds what every region must agree on: revocations, second factors and
the link from each person to their directory entry. The session store holds the rest: tokens, receipts and open sessions. A region
that loses the directory keeps serving ([what happens](../fix/etcd.md#a-region-loses-the-directory)).

With one site, leave `stores.session` out: the session store is then the directory store, and its records live under one prefix. A
`stores.session` you do name must reach a different cluster, or the same one with the same keys in both blocks. Two blocks that reach one
cluster and prefix under different names are refused at start. The disk and clock the etcd members need are in
[Requirements](../reference/requirements.md).

## 1. Set up the two etcd clusters

1. Stretch one directory etcd across the regions, with one member in each. It is the cluster from your install.

    !!! warning "With two regions, put the third member somewhere else"
        etcd needs more than half of its members to take a write. With two regions, put a third member in a third place, such as another
        site. If two of the three members share a region, losing that region stops every change to the directory, such as revoking
        someone's access, until it is back.

2. Give each region a session etcd of its own, three members, in that region. Keep it in the region: at start each process scans every
   live context, 500 to a page, under `bulk_timeout` (30 seconds), which takes about contexts / 500 times the round trip to the
   session etcd.

## 2. Point each region at its stores

In each region's `port49d.yaml` and `port49-broker.yaml`, name the directory etcd's members and that region's session etcd's members.
Each region names its own session endpoints and nothing else differs. Complete files are in `examples/stores/multi-region/`.

```yaml title="/etc/port49/port49d.yaml"
stores:
  directory:
    backend: etcd
    etcd:
      endpoints: [https://etcd-dir-a.example.net:2379, https://etcd-dir-b.example.net:2379, https://etcd-dir-c.example.net:2379]
      ca_file: /etc/port49/etcd-ca.pem
      daemon: {cert_file: /etc/port49/etcd-daemon.pem, key_file: /etc/port49/etcd-daemon-key.pem}
  session:
    backend: etcd
    etcd:
      endpoints: [https://etcd-sess-a.example.net:2379, https://etcd-sess-b.example.net:2379, https://etcd-sess-c.example.net:2379]
      ca_file: /etc/port49/etcd-ca.pem
      prefix: /port49/
      daemon: {cert_file: /etc/port49/etcd-daemon.pem, key_file: /etc/port49/etcd-daemon-key.pem}
```

The keys that matter, from the [`port49d` reference](../reference/config/port49d.md#stores):

- [`stores.directory.etcd.endpoints`](../reference/config/port49d.md#stores-directory-etcd-endpoints): every member of the directory etcd.
- [`stores.session.backend`](../reference/config/port49d.md#stores): `etcd`, for a session etcd of the region's own.
- `stores.session.etcd.endpoints`: every member of this region's session etcd.

List every member. The list is static: there is no member discovery, so a member replaced at a new address needs a config change
and a restart. With one endpoint, a reboot of that member sends the region's devices to break-glass (the device's local login).

!!! warning "Never mix backends"
    A split starts on fresh stores. There is no migration from one store to two.

=== "systemd"

    Put the two files on each region's servers.

=== "Containers"

    The stack runs one host with its own etcd. For several regions, run the stack on one host per region, with the region's own secrets, and
    point the configs as above.

=== "Helm"

    Install with `-f examples/values-multi-region.yaml`, replacing the example names. Each region's release names its own session endpoints.

## 3. Give port49 its roles in both clusters

Run [`port49d store-roles`](../reference/commands/port49d.md#port49d-store-roles) once against the stretched directory cluster, and its session section against each region's
session etcd, each as that cluster's root. It prints one section per cluster. See step 5 of your install guide for how to run the output.

## 4. Give each device one region

Put the `port49d` of one region only in a device's server list. A token lives in the session etcd of the region that minted it, so
another region's `port49d` finds none and answers `FAIL` (`token_not_found`). Most devices do not go on to break-glass after a `FAIL`.

## 5. Use the same encryption keys everywhere

Every region holds the same `encryption:` keys. A process that lacks the current key id behaves in one of two ways. With a directory
store of its own (a split), it exits 1, naming the store and the id. With one shared store, the start goes on and the alert
[port49_crypt_store_key_unknown](../reference/alerts.md#port49_crypt_store_key_unknown) fires. The rotation steps are on
[Rotate the encryption key](../operate/keys/encryption-key.md).

To check, run `port49d store-status` in each region.

```sh title="On the port49d server"
port49d store-status
```

**You should see:** one line per store, each saying `reachable`, and exit code 0. [`port49d store-status`](../reference/commands/port49d.md#port49d-store-status) says what each line means.
