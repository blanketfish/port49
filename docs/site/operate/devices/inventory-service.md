---
title: The inventory service
description: What port49-inventory does, how to start a sync, who may start one, and how to move from a file to the service.
---

# The inventory service

`port49-inventory` reads your sources (NetBox, Nautobot or files), checks the result against the policy, and publishes a
bundle signed with an Ed25519 key. This page says how to start a sync and who may. To connect it to NetBox or Nautobot,
see [Choose what is read](../../install/devices/what-is-read.md).

port49d polls the service ([`inventory.service.poll_interval`](../../reference/config/port49d.md#inventory-service-poll_interval), 30 seconds by default). It verifies every bundle against
[`inventory.service.verify_key_files`](../../reference/config/port49d.md#inventory-service-verify_key_files) and applies one only when it is newer than the one in force.

The service re-reads its configuration only at a restart. A SIGHUP starts a sync. After an edit and before the restart,
check the file:

Command reference: [`port49-inventory check-config`](../../reference/commands/port49-inventory.md#port49-inventory-check-config).

```sh title="On the inventory sync server"
sudo -u port49-inventory port49-inventory check-config
```

If the service is down, no device is refused. The fleet keeps authenticating on the bundle in force. The
[alerts](../../reference/alerts.md#inventory) tell you the service is failing, a bundle is refused or its snapshot is stale.
port49d and the broker save the last inventory they applied in
[`state_dir`](../../reference/config/port49d.md#inventory-service-state_dir), so a restart needs no service. A file `sequence_went_back` there means that the service
[was restored or lost its state](changed-keys.md#changed-keys). port49d removes it.

[First sync](../../install/devices/netbox-nautobot.md) has the setup steps: the token, the certificate, the signing key and the configs.

## When does it sync?

- At its [`interval`](../../reference/config/port49-inventory.md#interval): default `10m`, from `1m` to `24h`, set on the service or on one source.
- At the service's start. It refuses to serve with no snapshot at all.
- When NetBox or Nautobot sends a webhook for a source that names a [`webhook_secret_ref`](../../reference/config/port49-inventory.md#sync-webhook_secret_ref).
- On demand, with [`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync) (below).
- When [`policy_file`](../../reference/config/port49-inventory.md#policy_file) changes. The service publishes the devices it has with the new policy. It doesn't read NetBox or
  Nautobot for that, so it works while they are down.

Size `interval` to how long a change may wait. If a webhook is lost, a newly racked device can't be admitted for up to one
`interval`.

## Start a sync, and who may {#who-may-sync}

| Who | Certificate | May |
|---|---|---|
| port49d and port49-broker | the one they have for etcd, from [`client_ca_file`](../../reference/config/port49-inventory.md#client_ca_file) | read the inventory |
| You, on the service's host | none | start a sync, [allow a held change](held-changes.md) |
| People and automation elsewhere | one from [`syncer_ca_file`](../../reference/config/port49-inventory.md#syncer_ca_file), with their name under [`syncers`](../../reference/config/port49-inventory.md#syncers) | the same as you |

**On the service's host,** run it as root:

Command reference: [`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync).

```sh title="On the inventory sync server"
sudo port49-inventory sync
```

With containers, run `docker compose exec port49-inventory port49-inventory sync`. With Helm, run
`kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync`. Whoever may run `kubectl exec` in that pod can also
allow held changes.

The service's user can run it too, and nobody else. The log names the caller as `local`, with the number of the user. With
`sudo` that is 0, and `sudo`'s own log has the person.

**From another computer,** use [`port49 inventory sync --service URL --ca FILE --cert FILE --key FILE`](../../reference/commands/port49.md#port49-inventory-sync). First set two
keys in `port49-inventory.yaml` and restart the service:

```yaml title="port49-inventory.yaml"
syncer_ca_file: /etc/port49-inventory/people-ca.pem
syncers: ["user:alice@example.com"]
```

The keys that matter:

- [`syncer_ca_file`](../../reference/config/port49-inventory.md#syncer_ca_file): the CA that issues people's certificates
- [`syncers`](../../reference/config/port49-inventory.md#syncers): who may start a sync from another computer

`syncer_ca_file` is the CA that issues people's certificates. Names are exact: `user:<email>` in lower case, or a
certificate's URI SAN such as `spiffe://...`. `*` is not a wildcard. Whoever is in `syncers` can allow a held change, so
check which automation accounts are there.

!!! danger "Never issue a person's certificate from etcd's CA"
    etcd takes every certificate of its CA as a client. One with the common name `root` could act as its root user. The
    service refuses to start if both keys name the same CA, or if one CA signed the other.

## From a file to the service {#from-a-file-to-the-service}

After the restart, port49d and port49-broker go on with the devices of your old file until the service answers. They
compare its first inventory with them, under the limits on [removed devices](remove-many.md) and
[changed keys and addresses](changed-keys.md#changed-keys).

Over a limit they keep the old devices and raise `port49_inventory_bundle_refused`. The log names the devices and says how
to allow the change. On a first installation there is nothing to compare, and the service's inventory applies at once.

The move is done when `port49_inventory_bundle_sequence` is above 0 on port49d and on the broker. Until then, a device that
you remove in NetBox or Nautobot stays in port49. If you allow a change by its ID, set it in `port49d.yaml` and in
`port49-broker.yaml`: both check the same list.

## If a sync fails

See [When a sync fails](../../fix/sync-fails.md).

## Save a verified copy of what is published

Run this on a workstation. It writes a verified copy of the published bundle. Without `--from` it accepts an older genuine
bundle, so read the header's sequence first.

```sh title="On your workstation"
port49 inventory export --service URL --ca FILE --cert FILE --key FILE --verify-key FILE --out inventory.yaml
```

Command reference: [`port49 inventory export`](../../reference/commands/port49.md#port49-inventory-export). The flags are the same as for
[`port49 inventory sync`](../../reference/commands/port49.md#port49-inventory-sync) from another computer.
