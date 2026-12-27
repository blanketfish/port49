---
title: Move from a file to NetBox or Nautobot
description: Compare your inventory file with the list from NetBox or Nautobot before port49 switches to it, and go back to a file.
---

# Move from a file

Take your devices from NetBox or Nautobot in place of your `inventory.yaml`. Before you switch, check that every device in your file is there.
Any device that's missing would lose its logins.

## Move to NetBox or Nautobot {#moving-from-a-file}

Do this after [step 4 of From NetBox or Nautobot](netbox-nautobot.md#4-start-it), before step 5.

1. Move what NetBox and Nautobot can't give port49:

    - A device's `key_ref`, and `key_groups:` in the file, go into the policy's
      [`key_groups`](../../reference/config/policy.md#key_groups-match-name).
    - For a device with `transport: tls`, [set the TLS field](../../operate/devices/move-to-tls.md#synced-transport). Otherwise it goes back to its TACACS+ key, and its
      logins fail.

2. Compare the two lists:

    === "systemd"

        On **the port49d server**:

        ```sh title="On the port49d server"
        sudo -u port49d port49 inventory export --service https://port49-inventory.example.com:8445 \
          --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
          --verify-key /etc/port49/inventory-signing.pub > netbox.yaml
        port49 inventory diff --policy /etc/port49/policy.yaml --config /etc/port49/port49d.yaml \
          /etc/port49/inventory.yaml netbox.yaml
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose exec -T port49d port49 inventory export --service https://port49-inventory:8443 \
          --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
          --verify-key /etc/port49/inventory-signing.pub > local/netbox.yaml
        docker compose exec -T port49d port49 inventory diff --policy /etc/port49/policy.yaml --config /etc/port49/port49d.yaml \
          /etc/port49/inventory.yaml /dev/stdin < local/netbox.yaml
        ```

    === "Helm"

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec -i port49-port49d-0 -- port49 inventory export --service https://port49-inventory.port49.svc:8443 \
          --ca /etc/port49/etcd-ca/ca.crt --cert /etc/port49/etcd/tls.crt --key /etc/port49/etcd/tls.key \
          --verify-key /dev/stdin < ~/port49-inventory/signing/signing.pub > ~/port49-inventory/netbox.yaml
        kubectl -n port49 exec -i port49-port49d-0 -- port49 inventory diff --policy /etc/port49/config/policy.yaml \
          --config /etc/port49/config/port49d.yaml /etc/port49/config/inventory.yaml /dev/stdin < ~/port49-inventory/netbox.yaml
        ```

    Logins stop on a device that the list calls `removed`, so add it to NetBox or Nautobot. If the last line says `refused`, port49d would
    refuse the new list too, and go on with the old one.

3. Keep the file, and go on with [step 5](netbox-nautobot.md#point-at-service).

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

    In `values.yaml`, put the file's text under `inventory: |`, each line indented by two spaces. Turn the sync off:

    **Where you run kubectl and helm**:

    ```yaml title="values.yaml"
    inventoryService: {sync: []}
    ```

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
    kubectl -n port49 rollout status statefulset/port49-port49d
    kubectl -n port49 rollout status statefulset/port49-broker
    ```
