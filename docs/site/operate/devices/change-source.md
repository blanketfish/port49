---
title: Move devices to another source
description: Move all devices from one NetBox or Nautobot to another, or from a file that port49-inventory reads, and switch the old one off last.
---

# Move devices to another source

Use this to go from one NetBox or Nautobot to another, or from a file that port49-inventory reads. If port49d reads `inventory.yaml` itself, use
[Move from a file](../../install/devices/move-from-a-file.md).

port49-inventory reads both sources until every device has moved. Logins go on.

!!! warning "Leave the old system on until step 6"
    If you switch it off while it's still in `port49-inventory.yaml`, every sync fails after the next restart of port49-inventory, until you take it out.

1. In the **new NetBox or Nautobot**, [prepare a user, a token and the tag](../../install/devices/netbox-nautobot.md#1-prepare-netbox-or-nautobot). Add your devices with the same
   names, addresses, platforms, sites and roles, and the same [TLS field](move-to-tls.md#synced-transport). Don't tag them yet.
2. Add the new source below the old one, with a [`name`](../../reference/config/port49-inventory.md#sync-name) of its own, and restart port49-inventory:

    === "systemd"

        On **the inventory server**, put the CA of the new system's certificate at `/etc/port49-inventory/new-ca.pem`, and add the source:

        ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
        sync:
          - name: netbox
            # ... the lines you have ...
          - name: netbox_new
            type: netbox              # or nautobot
            url: https://netbox-new.example.com
            ca_file: /etc/port49-inventory/new-ca.pem
            token_secret_ref: file:/etc/port49-inventory/new-token
        ```

        Run this, paste the token, then press Enter and Ctrl-D:

        ```sh title="On the inventory server"
        sudo install -o port49-inventory -g port49-inventory -m 0400 /dev/stdin /etc/port49-inventory/new-token
        ```

        Check the file ([`check-config`](../../reference/commands/port49-inventory.md#port49-inventory-check-config)), and restart:

        ```sh title="On the inventory server"
        sudo -u port49-inventory port49-inventory check-config
        sudo systemctl restart port49-inventory
        ```

    === "Containers"

        In **the Compose folder**, put the CA of the new system's certificate at `local/inventory/new-ca.pem`, and add the source:

        ```yaml title="config/port49-inventory.yaml"
        sync:
          - name: netbox
            # ... the lines you have ...
          - name: netbox_new
            type: netbox              # or nautobot
            url: https://netbox-new.example.com
            ca_file: /etc/port49-inventory/new-ca.pem
            token_secret_ref: file:/etc/port49-inventory/new-token
        ```

        Run this, paste the token, then press Enter and Ctrl-D:

        ```sh title="On the inventory server, in the Compose folder"
        install -m 0600 /dev/stdin local/inventory/new-token
        ```

        Check the file ([`check-config`](../../reference/commands/port49-inventory.md#port49-inventory-check-config)), and restart:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose run --rm setup /usr/local/bin/setup.sh inventory
        docker compose run --rm --no-deps port49-inventory check-config
        docker compose restart port49-inventory
        ```

    === "Helm"

        **Where you run kubectl and helm**, save the token as `~/port49-inventory/new-token` and the CA of the new system's certificate as
        `~/port49-inventory/new-ca.pem`. Add both to the Secret `port49-inventory`, in the same way as
        [the webhook secret](../keys/source-token.md#webhook-secret). Then add the source, and upgrade:

        ```yaml title="values.yaml"
        inventoryService:
          sync:
            - name: netbox
              # ... the lines you have ...
            - name: netbox_new
              type: netbox            # or nautobot
              url: https://netbox-new.example.com
              ca_file: /etc/port49/inventory/new-ca.pem
              token_secret_ref: file:/etc/port49/inventory/new-token
        ```

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        kubectl -n port49 rollout status statefulset/port49-inventory --timeout=5m
        ```

3. Move a few devices first, then the rest. **Tag them in the new system, then take the tag off in the old one**, or take them out of the old file. In the other
   order, a sync in between can remove them from port49. While a device is in both, syncs are refused, and logins go on with the last list.
4. [Start a sync](start-a-sync.md), without `--dry-run`:
    - A device that changes only its source goes over by itself.
    - One that also changes its address, transport or TACACS+ key, loses an attribute that your policy uses, or that nobody could log in to any more, stays as it was and
      [waits for your approval](held-changes.md#allow-a-held-change). The sync shows the list and its ID.
5. When every device is moved and approved, start a sync with `--dry-run`. Go on when it ends without an error and nothing waits. If it says `it answered with no device`,
   a device is still under the old source: do step 4 again.
6. Take the old source out of the file you edited in step 2, and restart port49-inventory in the same way. Start one more sync.
   **When it works, switch the old system off.**

**You use a webhook?** [Set it up](start-a-sync.md#webhook) for the new source too, before step 6.

We haven't run these steps between two NetBox or Nautobot systems.
