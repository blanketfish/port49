---
title: Start a sync by hand
description: Have port49 read NetBox or Nautobot now, or let a webhook do it at every change.
---

# Start a sync by hand

port49 reads NetBox and Nautobot every ten minutes ([`interval`](../../reference/config/port49-inventory.md#interval)). To have it read a change
now, run this:

**On your computer**, after [`port49 login`](../../reference/commands/port49.md#port49-login). You need the
[right `sync_inventory`](../../install/admin-access.md#rights):

```sh title="On your computer"
port49 inventory sync
```

Your agent asks a broker, and the broker asks port49-inventory in your name. No touch of your security key is needed for this.

!!! note "On the inventory server, root can do the same without a broker"
    If no broker answers, or you have no right yet, run this **on the inventory server**:

    === "systemd"

        ```sh title="On the inventory server"
        sudo port49-inventory sync
        ```

        To look first, add `--dry-run`:

        ```sh title="On the inventory server"
        sudo port49-inventory sync --dry-run
        ```

    === "Containers"

        ```sh title="On the inventory server, in the Compose folder"
        docker compose exec port49-inventory port49-inventory sync
        ```

        To look first, add `--dry-run`:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose exec port49-inventory port49-inventory sync --dry-run
        ```

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync
        ```

        To look first, add `--dry-run`:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --dry-run
        ```

It answers with one of these, and port49d and the broker follow within 30 seconds:

| Answer | Meaning |
|---|---|
| `published bundle 42` | The change is in the new list, number 42. |
| `unchanged` | port49 had it already. |
| `Waiting for approval` | Someone has to [approve the devices on the list](held-changes.md). Everything else went through. |
| `refused` or `failed` | Nothing changed. [The reason says why](../../troubleshoot/sync-fails.md). |

Add `--dry-run` to see what a sync would change, without changing anything. If you edited `port49-inventory.yaml`, it shows
what the service would do after a restart. Add `--show-left-out` to list the devices port49 can't serve.
Reference: [`port49 inventory sync`](../../reference/commands/port49.md#port49-inventory-sync),
[`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync).

## Take each change at once, with a webhook {#webhook}

NetBox or Nautobot then tells port49 about each change, and a new device can log people in after 10 to 20 seconds.

1. Make a secret, and turn the webhook on with [`webhook_listen`](../../reference/config/port49-inventory.md#webhook_listen) and
   [`webhook_secret_ref`](../../reference/config/port49-inventory.md#sync-webhook_secret_ref):

    === "systemd"

        On **the inventory server**:

        ```sh title="On the inventory server"
        openssl rand -hex 32 | sudo install -o port49-inventory -g port49-inventory -m 0400 /dev/stdin /etc/port49-inventory/webhook-secret
        ```

        Add the two lines to the config:

        ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
        webhook_listen: ":8444"
        sync:
          - name: netbox
            # ... the lines you have ...
            webhook_secret_ref: file:/etc/port49-inventory/webhook-secret
        ```

        ```sh title="On the inventory server"
        sudo systemctl restart port49-inventory
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the inventory server, in the Compose folder"
        openssl rand -hex 32 | install -m 0600 /dev/stdin local/inventory/webhook-secret
        ```

        Add the two lines to the config:

        ```yaml title="config/port49-inventory.yaml"
        webhook_listen: ":8444"
        sync:
          - name: netbox
            # ... the lines you have ...
            webhook_secret_ref: file:/etc/port49-inventory/webhook-secret
        ```

        Open the port to NetBox or Nautobot in a file of your own, and add that file to `COMPOSE_FILE` in `.env`:

        ```yaml title="compose.override.yaml"
        services:
          port49-inventory:
            ports: ["8444:8444"]
        ```

        ```sh title="On the inventory server, in the Compose folder"
        docker compose run --rm setup /usr/local/bin/setup.sh inventory
        docker compose up -d --no-deps port49-inventory
        docker compose restart port49-inventory
        ```

    === "Helm"

        We haven't tested the webhook on a cluster. **Where you run kubectl and helm**, add a file `webhook-secret` to the Secret `port49-inventory`
        ([how](../keys/source-token.md#webhook-secret)), and the two lines to your values:

        ```yaml title="values.yaml"
        inventoryService:
          sync:
            - name: netbox
              # ... the lines you have ...
              webhook_secret_ref: file:/etc/port49/inventory/webhook-secret
        config:
          inventory:
            webhook_listen: ":8444"
        ```

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        ```

        If NetBox or Nautobot runs outside the cluster, make a Service for port 8444 of the pod `port49-inventory-0`.

2. NetBox or Nautobot has to trust the certificate it sees. By default that's the service's own, so copy `ca.pem` of etcd's CA to **the server of NetBox or
   Nautobot**, never its key. If the name in that certificate isn't the one in the URL, give the webhook a
   [certificate of its own](../../reference/config/port49-inventory.md#webhook_tls_cert_file). You need that with Nautobot and containers, because
   Nautobot refuses a URL whose name has no dot.
3. Make the webhook:

    === "NetBox"

        - A **webhook**: URL `https://port49-inventory.example.com:8444/v1/webhook/netbox`, method POST, content type `application/json`, your
          secret, and the CA file's path.
        - An **event rule** that calls it when a **device** is created, updated or deleted. NetBox sends it only while its worker (`rqworker`) runs.

    === "Nautobot"

        A **webhook** for the content type **dcim | device**, when one is created, updated or deleted: URL
        `https://port49-inventory.example.com:8444/v1/webhook/nautobot`, method POST, content type `application/json`, your secret, and the CA
        file's path.

    The URL ends with the source's `name`. If port49 reads virtual machines, add them too.

4. Edit a device. The service's log says `deliveries authenticate`.

If a message gets lost, or the sync it starts fails, the next regular sync brings the change.

## Let other people start one {#who-may-sync}

Give them the right `sync_inventory` under their subject's `api:` in the policy ([how](../../install/admin-access.md#rights)), and they run
`port49 inventory sync` on their own computers. The right also lets them see the list that waits. Approving needs it and a touch of their
security key. A program with the right can start a sync and can't approve.

Root on the service's host needs neither, and neither does anyone who may use Docker there or run `kubectl exec` in the pod.

Which broker may ask the service is [`brokers`](../../reference/config/port49-inventory.md#brokers). Its default is the broker's name, `cn:port49-broker`.

!!! danger "Never issue a person's certificate from etcd's CA"
    etcd lets in every certificate from its CA. One with the name `root` could control all of port49's data.
