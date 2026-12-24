---
title: Start a sync by hand
description: Have port49 read NetBox or Nautobot now, let a webhook do it at every change, and move between a file and the inventory service.
---

# Start a sync by hand

port49 reads NetBox and Nautobot every ten minutes ([`interval`](../../reference/config/port49-inventory.md#interval)). To have it read a change
now, run this:

=== "systemd"

    ```sh title="On the inventory sync server"
    sudo port49-inventory sync
    ```

=== "Containers"

    ```sh title="On the inventory sync server, in the Compose folder"
    docker compose exec port49-inventory port49-inventory sync
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync
    ```

It answers with one of these, and port49d and the broker follow within 30 seconds:

| Answer | Meaning |
|---|---|
| `published bundle 42` | The change is in the new list, number 42. |
| `unchanged` | port49 had it already. |
| Devices `keep their old` address or key | [Someone has to allow the change](held-changes.md). |
| `refused` or `failed` | Nothing changed. [The reason says why](../../fix/sync-fails.md). |

Add `--dry-run` to see what a sync would change, without changing anything. Add `--show-left-out` to list the devices port49 can't serve.
Reference: [`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync).

## Take each change at once, with a webhook {#webhook}

NetBox or Nautobot then tells port49 about each change, and port49d has it in about half a minute. The shipped Compose and Helm files
don't open a port for this, so there you add one yourself. We haven't tested that.

1. Make a secret on the service's host:

    ```sh title="On the inventory sync server"
    openssl rand -hex 32 | sudo install -o port49-inventory -g port49-inventory -m 0400 /dev/stdin /etc/port49-inventory/webhook-secret
    ```

2. Add [`webhook_listen`](../../reference/config/port49-inventory.md#webhook_listen) and
   [`webhook_secret_ref`](../../reference/config/port49-inventory.md#sync-webhook_secret_ref), and restart the service:

    ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
    webhook_listen: ":8444"
    sync:
      - name: netbox
        webhook_secret_ref: file:/etc/port49-inventory/webhook-secret
    ```

3. Copy etcd's CA certificate, never its key, to the host of NetBox or Nautobot. It checks the service's certificate with it. Then make the
   webhook there:

    === "NetBox"

        - A **webhook**: URL `https://port49-inventory.example.com:8444/v1/webhook/netbox`, method POST, content type `application/json`, your
          secret, and the CA file's path.
        - An **event rule** that calls it when a **device** is created, updated or deleted.

    === "Nautobot"

        A **webhook** for the content type **dcim | device**, when one is created, updated or deleted: URL
        `https://port49-inventory.example.com:8444/v1/webhook/nautobot`, method POST, content type `application/json`, your secret, and the CA
        file's path.

    The URL ends with the source's `name`. If port49 reads virtual machines, add them too.

4. Edit a device. The service's log says `deliveries authenticate`.

A message that gets lost isn't sent again. The next regular sync brings the change.

## Let other people start one {#who-may-sync}

Root on the service's host needs no certificate. For people elsewhere, set
[`syncer_ca_file`](../../reference/config/port49-inventory.md#syncer_ca_file), the CA of people's certificates, and
[`syncers`](../../reference/config/port49-inventory.md#syncers), such as `["user:alice@example.com"]`. They can then use
[`port49 inventory sync`](../../reference/commands/port49.md#port49-inventory-sync), and also allow held changes.

!!! danger "Never issue a person's certificate from etcd's CA"
    etcd lets in every certificate from its CA. One with the name `root` could control all of port49's data.

## Move from an inventory file {#moving-from-a-file}

Do this after [step 4 of From NetBox or Nautobot](../../install/devices/netbox-nautobot.md#4-start-it), before step 5.

1. Move what NetBox and Nautobot can't give port49:

    - A device's `key_ref`, and `key_groups:` in the file, go into the policy's
      [`key_groups`](../../reference/config/policy.md#key_groups-match-name).
    - For a device with `transport: tls`, [set the TLS field](move-to-tls.md#synced-transport). Otherwise it goes back to its shared key, and its
      logins fail.

2. Compare the two lists:

    === "systemd"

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

    Logins stop on a device that the list calls `removed`, so add it to NetBox or Nautobot. If the last line says `refused`, port49d would
    refuse the new list too, and go on with the old one.

3. Keep the file, and go on with [step 5](../../install/devices/netbox-nautobot.md#point-at-service).

Reference: [`port49 inventory export`](../../reference/commands/port49.md#port49-inventory-export),
[`port49 inventory diff`](../../reference/commands/port49.md#port49-inventory-diff).

## Go back to a file {#going-back}

If devices changed since the move, export the list again as above, and use it as `inventory.yaml`.

=== "systemd"

    Put the file at `/etc/port49/inventory.yaml` on each port49d and broker host. In both configs, replace the `service:` block with
    `inventory_file: /etc/port49/inventory.yaml`. Restart both, one host after the other. Then stop the service with
    `sudo systemctl disable --now port49-inventory`.

=== "Containers"

    Put the file at `config/inventory.yaml`, take the `COMPOSE_FILE` line out of `.env`, and run `docker compose up -d --remove-orphans`.

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
      --set-file inventory=inventory.yaml --set-json 'inventoryService.sync=[]'
    ```
