---
title: Start a sync by hand
description: Have port49 read NetBox or Nautobot now, or let a webhook do it at every change.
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
| `Waiting for approval`, or devices `keep their old` address or key | [Someone has to approve it](held-changes.md). |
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

Root on the service's host needs no certificate, and neither does anyone who may use Docker there or run `kubectl exec` in the pod. They can also
allow held changes. For people elsewhere, set
[`syncer_ca_file`](../../reference/config/port49-inventory.md#syncer_ca_file), the CA of people's certificates, and
[`syncers`](../../reference/config/port49-inventory.md#syncers), such as `["user:alice@example.com"]`. They can then use
[`port49 inventory sync`](../../reference/commands/port49.md#port49-inventory-sync), and also allow held changes.

!!! danger "Never issue a person's certificate from etcd's CA"
    etcd lets in every certificate from its CA. One with the name `root` could control all of port49's data.
