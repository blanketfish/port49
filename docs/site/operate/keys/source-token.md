---
title: Replace the token for NetBox or Nautobot
description: Give port49-inventory a new token, webhook secret or CA file for NetBox or Nautobot.
---

# Replace the token for NetBox or Nautobot

Give port49-inventory a new API token before you delete the old one. While the token is wrong, syncs fail, and logins go on with the devices port49
has.

1. Make a new token in **NetBox** or **Nautobot**, with [the same rights](../../install/devices/netbox-nautobot.md). Leave the old one for now.
2. Put it in place, and restart the service. It reads the token only when it starts.

    === "systemd"

        On **the inventory server**, paste the token, then press Enter and Ctrl-D:

        ```sh title="On the inventory server"
        sudo install -o port49-inventory -g port49-inventory -m 0400 /dev/stdin /etc/port49-inventory/source-token
        sudo systemctl restart port49-inventory
        ```

    === "Containers"

        In **the Compose folder**, write the token to `local/inventory/source-token`, then:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose run --rm setup /usr/local/bin/setup.sh inventory
        docker compose restart port49-inventory
        ```

    === "Helm"

        **Where you run kubectl and helm**, write the token to `~/port49-inventory/source-token`, and put your other saved files back beside it. Then run the two
        commands of [Put the signing key back](../../troubleshoot/inventory-key.md#put-it-back). With External Secrets, save it in Vault as in
        [the install](../../install/devices/netbox-nautobot.md#2-put-the-files-in-place), and restart the service when the Secret is new.

3. [Run a dry sync](../devices/start-a-sync.md). If it reads your devices, delete the old token.

We haven't run these steps against a NetBox or Nautobot.

## The webhook secret {#webhook-secret}

Follow the same steps with the file `webhook-secret`. [Make a new one](../devices/start-a-sync.md#webhook), and set it in the webhook in NetBox or Nautobot
right after the restart. Between the two, changes reach port49 only with the next planned sync.

## The certificates {#certificates}

- **The CA of NetBox or Nautobot** (`source-ca.pem`): put the old and the new CA in the file, in the same place as the token. The service reads it by itself.
- **The webhook's own certificate,** if you gave it one: replace [its two files](../../reference/config/port49-inventory.md#webhook_tls_cert_file). The
  service reads them by itself. If another CA signed it, first put that CA in the file that NetBox or Nautobot checks.
