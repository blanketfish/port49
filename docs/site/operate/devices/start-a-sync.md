---
title: Start a sync by hand
description: Start a sync from NetBox or Nautobot now, see when the next one comes, and move between a file and the inventory service.
---

# Start a sync by hand

`port49-inventory` reads your sources (NetBox, Nautobot or files), checks the result against the policy, and publishes a
bundle signed with an Ed25519 key. This page says how to start a sync and who may. To connect it to NetBox or Nautobot,
see [Choose what is read](../../install/devices/what-the-sync-reads.md#choose-what-is-read).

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
[was restored or lost its state](held-changes.md#changed-keys). port49d removes it.

[From NetBox or Nautobot](../../install/devices/netbox-nautobot.md) has the setup steps: the token, the certificate, the signing key and the configs.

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
[changed keys and addresses](held-changes.md#changed-keys).

Over a limit they keep the old devices and raise `port49_inventory_bundle_refused`. The log names the devices and says how
to allow the change. On a first installation there is nothing to compare, and the service's inventory applies at once.

The move is done when `port49_inventory_bundle_sequence` is above 0 on port49d and on the broker. Until then, a device that
you remove in NetBox or Nautobot stays in port49. If you allow a change by its ID, set it in `port49d.yaml` and in
`port49-broker.yaml`: both check the same list.

## If a sync fails

See [A sync fails](../../fix/sync-fails.md).

## Save a verified copy of what is published

Run this on a workstation. It writes a verified copy of the published bundle. Without `--from` it accepts an older genuine
bundle, so read the header's sequence first.

```sh title="On your workstation"
port49 inventory export --service URL --ca FILE --cert FILE --key FILE --verify-key FILE --out inventory.yaml
```

Command reference: [`port49 inventory export`](../../reference/commands/port49.md#port49-inventory-export). The flags are the same as for
[`port49 inventory sync`](../../reference/commands/port49.md#port49-inventory-sync) from another computer.

## Move from an inventory file {#moving-from-a-file}

Skip this on a new install.

1. Look for three things that a file can have and NetBox can't give port49:

    - **`key_ref` on a device.** Add a key group with the device's name to the policy: `{match: {name: edge-sw1}, key_ref: example}`.
    - **`key_groups` in the file.** Move them to the policy.
    - **`transport: tls`.** [Set the field in NetBox](move-to-tls.md#synced-transport) first, or the device goes back to its shared key
      and its logins fail.

    With systemd, roll each change of the policy out to every port49d host and to the service's host, and run `sudo systemctl reload port49d`.
    With containers, run `docker compose run --rm setup /usr/local/bin/setup.sh inventory` after each change of the policy. port49d then has it
    for the comparison. With Helm, [upgrade with the changed policy](../policy/put-in-place.md), and wait until it is in force.

2. Compare the two lists, with [`port49 inventory export`](../../reference/commands/port49.md#port49-inventory-export) and [`port49 inventory diff`](../../reference/commands/port49.md#port49-inventory-diff).

    === "systemd"

        On a port49d host:

        ```sh title="On the port49d server"
        sudo -u port49d port49 inventory export --service https://port49-inventory.example.com:8445 \
          --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
          --verify-key /etc/port49/inventory-signing.pub > netbox.yaml
        port49 inventory diff --policy /etc/port49/policy.yaml --config /etc/port49/port49d.yaml \
          /etc/port49/inventory.yaml netbox.yaml
        ```

    === "Containers"

        ```sh title="On the port49d server, in the Compose folder"
        docker compose exec -T port49d port49 inventory export --service https://port49-inventory:8443 \
          --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
          --verify-key /etc/port49/inventory-signing.pub > local/netbox.yaml
        docker compose exec -T port49d port49 inventory diff --policy /etc/port49/policy.yaml --config /etc/port49/port49d.yaml \
          /etc/port49/inventory.yaml /dev/stdin < local/netbox.yaml
        ```

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec -i port49-port49d-0 -- port49 inventory export --service https://port49-inventory.port49.svc:8443 \
          --ca /etc/port49/etcd-ca/ca.crt --cert /etc/port49/etcd/tls.crt --key /etc/port49/etcd/tls.key \
          --verify-key /dev/stdin < ~/port49-inventory/signing/signing.pub > ~/port49-inventory/netbox.yaml
        kubectl -n port49 exec -i port49-port49d-0 -- port49 inventory diff --policy /etc/port49/config/policy.yaml \
          --config /etc/port49/config/port49d.yaml /etc/port49/config/inventory.yaml /dev/stdin < ~/port49-inventory/netbox.yaml
        ```

    If a device is removed in this list, its logins will stop. Add it to NetBox, or make sure that you don't need it.
    If the last line says `refused`, port49d would refuse the move too.

3. Keep your inventory file for the [way back](#going-back).

You don't have to move all hosts at once. After [step 5 of From NetBox or Nautobot](../../install/devices/netbox-nautobot.md#point-at-service), port49d and the broker go on with the old devices until they have compared them with the new ones. If
too many devices would go or change, they keep the old ones, the alert
[port49_inventory_bundle_refused](../../reference/alerts.md#port49_inventory_bundle_refused) fires, and the log names the devices and says what
to do.

## Going back to a file {#going-back}

If devices changed in NetBox since the move, save them first with `port49 inventory export` as in [Move from an inventory file](#moving-from-a-file). Otherwise take your
old file.

=== "systemd"

    1. On each host of port49d and the broker, put the file in place:

        ```sh title="On the port49d and broker servers"
        sudo install -m 0644 netbox.yaml /etc/port49/inventory.yaml
        ```

    2. In both configs, remove `service:` and its lines, and set `inventory_file: /etc/port49/inventory.yaml` again.
    3. Run `check-config` for both and restart them, one host after the other.
    4. On the host that runs port49-inventory, stop the service: `sudo systemctl disable --now port49-inventory`.

=== "Containers"

    1. Put the file in place as `config/inventory.yaml`. An export is in `local/netbox.yaml`.
    2. Take the `COMPOSE_FILE` line out of `.env`.
    3. Run `docker compose up -d --remove-orphans`. It starts port49d and the broker with the file, and removes the service's container. Its
       volumes stay.

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
      --set-file inventory=inventory.yaml --set-json 'inventoryService.sync=[]'
    ```

    `inventory.yaml` is your old file, or an export. port49d and the brokers restart with it, one pod after the other, and the service's pod goes.
    Its Secrets and its volume claim `data-port49-inventory-0` stay.
