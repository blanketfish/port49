---
title: Move devices to another source
description: Move all devices from one NetBox or Nautobot to another, or from a file that port49-inventory reads, and switch the old one off last.
---

# Move devices to another source

Use this to go from one NetBox or Nautobot to another, or from a file that port49-inventory reads. If port49d reads `inventory.yaml` itself, use
[Move from a file](../../install/devices/move-from-a-file.md). Logins go on during the move.

!!! warning "Leave the old system on until step 5"
    Until then it's your way back.

1. Prepare the **new NetBox or Nautobot** completely. port49 doesn't read it yet, so nothing happens:
    - Make [a user, a token and the tag](../../install/devices/netbox-nautobot.md#1-prepare-netbox-or-nautobot).
    - Give your devices the same names, addresses, platforms, sites and roles, and the same [TLS field](move-to-tls.md#synced-transport).
    - Tag them all.
2. Replace the old source with the new one, and don't restart yet. Keep a copy of the old lines, the old token and the old CA file. Give the new source
   another [`name`](../../reference/config/port49-inventory.md#sync-name). Under the old name, up to three devices an hour get a changed address without your approval.

    === "systemd"

        On **the inventory server**, put the CA of the new system's certificate at `/etc/port49-inventory/new-ca.pem`. Then run this, paste the token, and
        press Enter and Ctrl-D:

        ```sh title="On the inventory server"
        sudo install -o port49-inventory -g port49-inventory -m 0400 /dev/stdin /etc/port49-inventory/new-token
        ```

        ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
        sync:
          - name: netbox_new
            type: netbox              # or nautobot
            url: https://netbox-new.example.com
            ca_file: /etc/port49-inventory/new-ca.pem
            token_secret_ref: file:/etc/port49-inventory/new-token
        ```

    === "Containers"

        In **the Compose folder**, put the CA of the new system's certificate at `local/inventory/new-ca.pem`. Then run this, paste the token, and press Enter
        and Ctrl-D:

        ```sh title="On the inventory server, in the Compose folder"
        install -m 0600 /dev/stdin local/inventory/new-token
        ```

        ```yaml title="config/port49-inventory.yaml"
        sync:
          - name: netbox_new
            type: netbox              # or nautobot
            url: https://netbox-new.example.com
            ca_file: /etc/port49-inventory/new-ca.pem
            token_secret_ref: file:/etc/port49-inventory/new-token
        ```

        Copy the files to where the service reads them. This doesn't restart it. It copies `policy.yaml` too, so finish or undo an edit there first:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose run --rm setup /usr/local/bin/setup.sh inventory
        ```

    === "Helm"

        **Where you run kubectl and helm**, save the token as `~/port49-inventory/new-token` and the CA of the new system's certificate as
        `~/port49-inventory/new-ca.pem`. Add both to the Secret `port49-inventory`. The old ones stay in it.

        **With External Secrets,** save them in Vault:

        ```sh title="Where you run kubectl and helm"
        vault kv put -mount=secret port49/inventory/new-token value=@"$HOME/port49-inventory/new-token"
        vault kv put -mount=secret port49/inventory/new-ca value=@"$HOME/port49-inventory/new-ca.pem"
        ```

        In your copy of `external-secret-inventory.yaml`, add two entries under `data` of `port49-inventory`:

        ```yaml title="external-secret-inventory.yaml"
            - secretKey: new-token
              remoteRef: {key: port49/inventory/new-token, property: value}
            - secretKey: new-ca.pem
              remoteRef: {key: port49/inventory/new-ca, property: value}
        ```

        Apply it. Run the last line again until it lists `new-token` and `new-ca.pem`:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 apply -f external-secret-inventory.yaml
        kubectl -n port49 describe secret port49-inventory
        ```

        **By hand,** put your other saved files back in `~/port49-inventory`, and make the Secret again with every file it holds. If you added others, such as
        `webhook-secret`, give each a `--from-file` line too:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 create secret generic port49-inventory --dry-run=client -o yaml \
          --from-file=signing.key="$HOME/port49-inventory/signing/signing.key" \
          --from-file=source-token="$HOME/port49-inventory/source-token" \
          --from-file=source-ca.pem="$HOME/port49-inventory/source-ca.pem" \
          --from-file=new-token="$HOME/port49-inventory/new-token" \
          --from-file=new-ca.pem="$HOME/port49-inventory/new-ca.pem" |
          kubectl -n port49 apply --server-side --force-conflicts -f -
        ```

        Then replace the source:

        ```yaml title="values.yaml"
        inventoryService:
          sync:
            - name: netbox_new
              type: netbox            # or nautobot
              url: https://netbox-new.example.com
              ca_file: /etc/port49/inventory/new-ca.pem
              token_secret_ref: file:/etc/port49/inventory/new-token
        ```

        Give the running service the edited file. This doesn't restart it, as `helm upgrade` would. It also puts in the `policy` of `values.yaml`, so finish or undo an edit there
        first:

        ```sh title="Where you run kubectl and helm"
        helm template port49 deploy/helm/port49 -n port49 -f values.yaml --show-only templates/configmaps.yaml |
          kubectl -n port49 apply --server-side --force-conflicts --field-manager=helm -l app.kubernetes.io/component=inventory -f -
        ```

        Kubernetes needs up to two minutes to hand the file and the Secret to the pod.

    If the old source had other lines, such as [`map`](../../reference/config/port49-inventory.md#sync-map),
    [`filter`](../../reference/config/port49-inventory.md#sync-filter-tags) or [`webhook_secret_ref`](../../reference/config/port49-inventory.md#sync-webhook_secret_ref), copy the ones that the new system needs too.

3. [Start a sync](start-a-sync.md) with `--dry-run`. It reads the edited file and changes nothing. The first line must say
   `has changed since the service started`:

    | It shows | Meaning |
    |---|---|
    | nothing about a device | The device goes over by itself. |
    | `move`, under `Waiting for approval` | It would get another address, transport or TACACS+ key, lose an attribute that your policy uses, or have nobody who can log in. It stays as it was until you approve. |
    | `remove`, under `Waiting for approval` | The new system doesn't have it. So many are missing that they [wait for approval](held-changes.md#held-changes) too. |
    | `device removed` | The new system doesn't have it, and **it goes at the restart, without your approval**. |
    | `device added`, `scope ... joined` | A device is new, or more people get access to it. That happens at the restart too. |

    Correct the new system, and run it again until the list has only what you mean.

    !!! warning "Don't leave it like this for long"
        If the service restarts by itself, it starts with the edited file.

4. Restart the service, [start a sync](start-a-sync.md), and [approve what waits](held-changes.md#allow-a-held-change):

    === "systemd"

        On **the inventory server**:

        ```sh title="On the inventory server"
        sudo systemctl restart port49-inventory
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose restart port49-inventory
        ```

    === "Helm"

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        kubectl -n port49 rollout status statefulset/port49-inventory --timeout=5m
        ```

    If you use a [webhook](start-a-sync.md#webhook), set it up in the new system too. Its URL ends with the new `name`.

5. Check that a sync with `--dry-run` says `nothing would change`, and log in to a device. Then switch the old system off, and delete its token.

**To go back** while the old system is still on, put the old lines back. With containers and Helm, run the last command of step 2 again, or the
service doesn't get them. Then do steps 3 and 4 again. A device you approved waits for approval once more.

We haven't run these steps between two NetBox or Nautobot systems.
