---
title: Replace the token for NetBox or Nautobot
description: Give port49-inventory a new token, webhook secret or CA file for NetBox or Nautobot.
---

# Replace the token for NetBox or Nautobot

Give port49-inventory a new API token before you delete the old one. While the token is wrong, syncs fail, and logins go on with the devices port49
has.

## If it leaked {#leaked}

1. **Close the access that leaked it,** or the new one leaks too.
2. **Shut the old one out.** Delete the token in **NetBox** or **Nautobot** now, before you have a new one. Syncs fail until then, and logins go on. A leaked
   [webhook secret](#webhook-secret) only lets someone start a sync: replace it.
3. **Look at the change log** in **NetBox** or **Nautobot** for changes made with the token.

## Change it {#change-it}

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

        **Where you run kubectl and helm**, write the token to `~/port49-inventory/source-token`.

        **With External Secrets,** save it in Vault, and have the Secret filled now. Run the last line again until the time is new:

        ```sh title="Where you run kubectl and helm"
        vault kv put -mount=secret port49/inventory/source-token value=@"$HOME/port49-inventory/source-token"
        kubectl -n port49 annotate externalsecret port49-inventory force-sync="$(date +%s)" --overwrite
        kubectl -n port49 get externalsecret port49-inventory -o custom-columns=NAME:.metadata.name,FILLED:.status.refreshTime
        ```

        Then run `kubectl -n port49 rollout restart statefulset/port49-inventory`.

        **By hand,** put your other saved files back beside it, and run the command for that in [Put the signing key back](../../troubleshoot/inventory-key.md#put-it-back).

3. [Run a dry sync](../devices/start-a-sync.md). If it reads your devices, delete the old token.

A sync with a deleted or wrong token fails with `the token is wrong or has expired` and changes nothing: port49 keeps its devices. If a sync says
`Waiting for approval` for most of your devices, the new token has fewer rights than the old one. Don't approve: make a token with the same rights.

## The webhook secret {#webhook-secret}

Follow the same steps with the file `webhook-secret`. [Make a new one](../devices/start-a-sync.md#webhook), and set it in the webhook in NetBox or Nautobot
right after the restart. Between the two, changes reach port49 only with the next planned sync.

With Helm, save the new secret as `~/port49-inventory/webhook-secret`. **With External Secrets,** save that file in Vault as `port49/inventory/webhook-secret`. **By hand,** add its
[`--from-file` line](../../troubleshoot/inventory-key.md#put-it-back) to the command.

## The certificates {#certificates}

- **The CA of NetBox or Nautobot** (`source-ca.pem`): put the old and the new CA in the file, in the same place as the token. The service reads it by itself.
- **The webhook's own certificate,** if you gave it one: replace [its two files](../../reference/config/port49-inventory.md#webhook_tls_cert_file). The
  service reads them by itself. If another CA signed it, first put that CA in the file that NetBox or Nautobot checks. If its private key leaked, get the new one from
  another CA, and take the old CA out of that file.
