---
title: Move from a file to NetBox or Nautobot
description: Compare your inventory file with the list from NetBox or Nautobot before port49 switches to it, and go back to a file.
---

# Move from a file

Take your devices from NetBox or Nautobot in place of your `inventory.yaml`. Before you switch, check that every device in your file is there.
Any device that's missing would lose its logins.

From one NetBox or Nautobot to another? See [Move devices to another source](../../operate/devices/change-source.md).

## Move to NetBox or Nautobot {#moving-from-a-file}

Do this after [step 4 of From NetBox or Nautobot](netbox-nautobot.md#4-start-it), before step 5.

1. Move what NetBox and Nautobot can't give port49:

    - A device's `key_ref`, and `key_groups:` in the file, go into the policy's
      [`key_groups`](../../reference/config/policy.md#key_groups-match-name).
    - For a device with `transport: tls`, [set the TLS field](../../operate/devices/move-to-tls.md#synced-transport). Otherwise it goes back to its TACACS+ key, and its
      logins fail.

2. Compare the two lists with [`port49d inventory compare`](../../reference/commands/port49d.md#port49d-inventory-compare). It changes nothing:

    === "systemd"

        On **the port49d server**:

        ```sh title="On the port49d server"
        sudo -u port49d port49d inventory compare https://port49-inventory.example.com:8445
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose exec port49d port49d inventory compare https://port49-inventory:8445
        ```

    === "Helm"

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec port49-port49d-0 -- port49d inventory compare --config /etc/port49/config/port49d.yaml \
          --verify-key /etc/port49/config/inventory-signing.pub https://port49-inventory.port49.svc:8445
        ```

        `no such file or directory`? Kubernetes needs up to two minutes after `helm upgrade` to hand the key to the running pods. Wait, and run it again.

    The first line is the answer, and the last one, `Next:`, says what to do:

    | It says | What to do |
    |---|---|
    | `Safe to switch` | Go on with step 3. This covers people who are in one or two of your policy's groups. If a line below says `Not checked`, check that first. |
    | `Check these changes first` | Read the changes below it. Go on if every one is meant. |
    | `Check first` | It couldn't check everything, so a login may stop. Do what `Next:` says, and compare again. |
    | `Don't switch yet` | Logins would stop on the devices it lists. Add or correct them in NetBox or Nautobot, [start a sync](../../operate/devices/start-a-sync.md), and compare again. |
    | `would refuse this list` | It gives the reason. Correct that, start a sync, and compare again. |

3. Keep the file, and go on with [step 5](netbox-nautobot.md#point-at-service).

## Export the list {#export}

This writes the list that port49-inventory serves to a file, `exported.yaml`, with [`port49 inventory export`](../../reference/commands/port49.md#port49-inventory-export):

=== "systemd"

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo -u port49d port49 inventory export --service https://port49-inventory.example.com:8445 \
      --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
      --verify-key /etc/port49/inventory-signing.pub > exported.yaml
    ```

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose exec -T port49d port49 inventory export --service https://port49-inventory:8445 \
      --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
      --verify-key /etc/port49/inventory-signing.pub > local/exported.yaml
    ```

=== "Helm"

    **Where you run kubectl and helm**:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 exec port49-port49d-0 -- port49 inventory export --service https://port49-inventory.port49.svc:8445 \
      --ca /etc/port49/etcd-ca/ca.crt --cert /etc/port49/etcd/tls.crt --key /etc/port49/etcd/tls.key \
      --verify-key /etc/port49/config/inventory-signing.pub > exported.yaml
    ```

## Go back to a file {#going-back}

Use the file you kept. If devices changed since the move, [export the list](#export) while the service still runs, and use that as `inventory.yaml`.

=== "systemd"

    Put the file at `/etc/port49/inventory.yaml` on each port49d and broker host. In both configs, delete the `inventory:` block: without it, `/etc/port49/inventory.yaml` is read. Restart both, one host after the other. Then stop the service with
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
