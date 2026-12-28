---
title: Devices from NetBox or Nautobot
description: Set up port49-inventory, so that port49 takes its devices from NetBox or Nautobot, on a new install or a running one.
---

# From NetBox or Nautobot

Set up `port49-inventory` so port49 gets its devices from NetBox or Nautobot. Changes you make there reach port49 within ten minutes. If
the sync stops, logins keep working with the last list.

**port49 picks up a device when it:**

- is **active** in NetBox or Nautobot
- has the tag **`port49`**
- has a **primary IP**, the address it connects to port49d from
- has a [**platform** port49 knows](what-the-sync-reads.md#platform-aliases)
- has a **name** of its own, with no spaces or accents

You need a working port49 and an admin account in NetBox 4.x, or Nautobot 2.x or 3.x.

- **New install:** do steps 1 to 4 now, and step 5 with your first device.
- **Devices from a file already:** [compare the two lists](move-from-a-file.md#moving-from-a-file) before step 5.

`port49-inventory` runs once, on one **inventory server**. With systemd that is any server with the `port49-server` package, such as a port49d server.

## 1. Prepare NetBox or Nautobot

1. In **NetBox** or **Nautobot**, make a user that can only **view** [these objects](what-the-sync-reads.md#token-permissions), and a token for it.
2. Make a tag `port49` for devices. On a new install, tag no device yet ([why](index.md#set-up-later)). On a running one, tag every device port49 serves now.
3. In **Nautobot**, check that your sites are locations of the type `Site`, each with a name of its own. If they aren't, [add a line in step 3](what-the-sync-reads.md#site-region-and-room), or
   the sync stops.

!!! warning "A device that is no longer active loses its port49 logins"
    That happens at the next sync, also when your team sets a broken device to `failed` or `offline`. To keep those logins, add the status to
    [`filter.status`](../../reference/config/port49-inventory.md#sync-filter-status) in step 3: `filter: {status: [active, offline, failed]}`.

## 2. Put the files in place

- **The service's certificate and key,** from etcd's CA, [for server use only](../index.md#the-certificates). A client
  certificate from that CA would open etcd to whoever has it.
- **The token.** Paste it into the command with `source-token`, then press Enter and Ctrl-D.
- **`source-ca.pem`:** the CA of NetBox's or Nautobot's certificate. For a public one, copy
  `/etc/ssl/certs/ca-certificates.crt`.
- **The signing key** ([`port49d key inventory`](../../reference/commands/port49d.md#port49d-key-inventory)), which proves that
  a list is yours.

!!! warning "Keep a safe copy of the signing key, but not beside the certificate's key"
    Whoever has both can give port49 a false list.

=== "systemd"

    In `/etc/port49-inventory/`, put the certificate for this server's name as `server.pem`, its key as `server-key.pem` (mode 0400, owner
    `port49-inventory`), and `source-ca.pem`. This server also needs port49d's `/etc/port49/policy.yaml` and `/etc/port49/etcd/ca.pem`.

    ```sh title="On the inventory server"
    sudo install -o port49-inventory -g port49-inventory -m 0400 /dev/stdin /etc/port49-inventory/source-token
    sudo -u port49-inventory port49d key inventory --dir /etc/port49-inventory/signing
    sudo install -m 0644 /etc/port49-inventory/signing/signing.pub /etc/port49/inventory-signing.pub
    ```

    Copy `/etc/port49/inventory-signing.pub` to **every port49d server** and **every broker server**. They must reach port 8445 here.

=== "Containers"

    Put the certificate for the name `port49-inventory` at `local/etcd/port49-inventory.pem`, its key at
    `local/etcd/port49-inventory-key.pem`, and `source-ca.pem` in `local/inventory/`. The signing key is made at the first start.

    ```sh title="On the inventory server, in the Compose folder"
    mkdir -p local/inventory
    install -m 0600 /dev/stdin local/inventory/source-token
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    mkdir -m 0700 ~/port49-inventory ~/port49-inventory/signing ~/port49-inventory-tls
    install -m 0600 /dev/stdin ~/port49-inventory/source-token
    ```

    ```sh title="Where you run kubectl and helm"
    port49d key inventory --dir ~/port49-inventory/signing
    ```

    Put `source-ca.pem` in `~/port49-inventory`, and the certificate for `port49-inventory.port49.svc` in `~/port49-inventory-tls` as
    `tls.crt` and `tls.key`.

    **With External Secrets (recommended),** save them in Vault, and apply a copy of the example. Keep the copy beside your `values.yaml`:

    ```sh title="Where you run kubectl and helm"
    vault kv put -mount=secret port49/inventory/signing-key value=@"$HOME/port49-inventory/signing/signing.key"
    vault kv put -mount=secret port49/inventory/source-token value=@"$HOME/port49-inventory/source-token"
    vault kv put -mount=secret port49/inventory/source-ca value=@"$HOME/port49-inventory/source-ca.pem"
    vault kv put -mount=secret port49/inventory/tls tls_crt=@"$HOME/port49-inventory-tls/tls.crt" tls_key=@"$HOME/port49-inventory-tls/tls.key"
    cp deploy/helm/port49/examples/external-secret-inventory.yaml .
    kubectl -n port49 apply -f external-secret-inventory.yaml
    ```

    **By hand,** make the two Secrets:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-inventory \
      --from-file=signing.key="$HOME/port49-inventory/signing/signing.key" \
      --from-file=source-token="$HOME/port49-inventory/source-token" \
      --from-file=source-ca.pem="$HOME/port49-inventory/source-ca.pem"
    kubectl -n port49 create secret tls port49-inventory-tls \
      --cert="$HOME/port49-inventory-tls/tls.crt" --key="$HOME/port49-inventory-tls/tls.key"
    ```

    Then delete `~/port49-inventory-tls`.

## 3. Configure the service

=== "systemd"

    On the **inventory server**, copy the example and edit it:

    ```sh title="On the inventory server"
    sudo install -m 0644 /usr/share/doc/port49-server/examples/config/port49-inventory.yaml /etc/port49-inventory/
    ```

    ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
    sync:
      - name: netbox
        type: netbox                # or nautobot
        url: https://netbox.example.com
    ```

=== "Containers"

    In **the Compose folder**, edit this file:

    ```yaml title="config/port49-inventory.yaml"
    sync:
      - name: netbox
        type: netbox                # or nautobot
        url: https://netbox.example.com
    ```

=== "Helm"

    **Where you run kubectl and helm**, add this to `values.yaml`:

    ```yaml title="values.yaml"
    inventoryService:
      existingSecret: port49-inventory
      tls: {existingSecret: port49-inventory-tls}
      startOnly: true               # port49d and the brokers stay on the old list for now
      signingPublicKey: |           # the text of ~/port49-inventory/signing/signing.pub
        <the three lines of signing.pub>
      sync:
        - name: netbox
          type: netbox              # or nautobot
          url: https://netbox.example.com
          ca_file: /etc/port49/inventory/source-ca.pem
          token_secret_ref: file:/etc/port49/inventory/source-token
    ```

port49 takes the devices with the tag `port49` ([another tag](../../reference/config/port49-inventory.md#sync-filter-tags)). Reference:
[`type`](../../reference/config/port49-inventory.md#sync-type), [`url`](../../reference/config/port49-inventory.md#sync-url).

Then put your devices' network in the policy's [`key_groups`](../../reference/config/policy.md#key_groups-match-cidr), in place of the
example. Nobody can log in to a device that no key group covers.

## 4. Start it

=== "systemd"

    ```sh title="On the inventory server"
    sudo -u port49-inventory port49-inventory check-config
    sudo systemctl enable --now port49-inventory
    ```

    ```sh title="On the inventory server"
    sudo port49-inventory sync --dry-run
    ```

=== "Containers"

    Put `COMPOSE_FILE=compose.yaml:compose.inventory.yaml` in the file `.env`. From then on, leave out `-f compose.yaml`: it would go
    back to the file.

    ```sh title="On the inventory server, in the Compose folder"
    docker compose build
    docker compose run --rm setup /usr/local/bin/setup.sh inventory
    docker compose run --rm --no-deps port49-inventory check-config
    docker compose up -d --no-deps port49-inventory
    ```

    ```sh title="On the inventory server, in the Compose folder"
    docker compose exec port49-inventory port49-inventory sync --dry-run
    ```

    Save the signing key, and move it off this host:

    ```sh title="On the inventory server, in the Compose folder"
    (umask 077; docker compose cp port49-inventory:/etc/port49-inventory/signing - > local/port49-signing.tar)
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
    kubectl -n port49 rollout status statefulset/port49-inventory --timeout=5m
    ```

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --dry-run
    ```

    When you are done, move `~/port49-inventory` to where you keep your secrets.

[`check-config`](../../reference/commands/port49-inventory.md#port49-inventory-check-config) must report 0 refusals. The dry run
([`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync)) says:

- **On a new install:** `refused; no bundle is published yet: the sources name no device`, then
  `source netbox read no device: ... That is normal until the first device has the tag`. That's right.
- **With tagged devices:** `bundle 1 is current`. `--show-left-out` lists
  [devices port49 can't serve](../../troubleshoot/devices-left-out.md).

**On a new install, stop here.** Next: [Write your first policy](../first-policy.md)

## 5. Switch port49 to the new list {#point-at-service}

port49 still reads `inventory.yaml`. Now tell it to get its devices from the inventory sync.

!!! warning "Before you start, check that step 4 showed your devices"
    With an empty list, nobody can log in. On a new install, wait until your first [device page](../device/index.md#add-to-the-inventory) has tagged a device and
    run a sync.

=== "systemd"

    1. On **every port49d server** and **every broker server**, add this to `port49d.yaml` and `port49-broker.yaml`. port49 then no longer reads
       `/etc/port49/inventory.yaml`.
       [`verify_key_files`](../../reference/config/port49d.md#inventory-service-verify_key_files) proves that a list came from your inventory sync:

        ```yaml title="/etc/port49/port49d.yaml and /etc/port49/port49-broker.yaml"
        inventory:
          service:
            url: https://port49-inventory.example.com:8445
            verify_key_files: [/etc/port49/inventory-signing.pub]
        ```

    2. Check the config and restart, one server after the other ([`port49d check-config`](../../reference/commands/port49d.md#port49d-check-config),
       [`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config)):

        ```sh title="On the port49d and broker servers"
        sudo -u port49d port49d check-config && sudo -u port49-broker port49-broker check-config
        sudo systemctl restart port49d port49-broker
        ```

    3. Wait a few seconds, then check that each server has the list:

        ```sh title="On the port49d and broker servers"
        curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep '^port49_inventory_bundle_sequence'
        ```

=== "Containers"

    1. The file `.env` from step 4 already names the inventory sync.
    2. In **the Compose folder**, start port49d and the broker with it:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose up -d
        ```

    3. Wait a few seconds, then check that both have the list:

        ```sh title="On the port49d server, in the Compose folder"
        curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep '^port49_inventory_bundle_sequence'
        ```

=== "Helm"

    1. In `values.yaml`, turn `startOnly` off:

        ```yaml title="values.yaml"
        inventoryService:
          startOnly: false
        ```

    2. Upgrade. The pods restart one after the other:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        kubectl -n port49 rollout status statefulset/port49-port49d
        kubectl -n port49 rollout status statefulset/port49-broker
        ```

    3. Check that each pod has the list:

        ```sh title="Where you run kubectl and helm"
        for pod in $(kubectl -n port49 get pods -o name | grep -E 'port49d|broker' | cut -d/ -f2); do
          case $pod in *port49d*) port=9049 ;; *) port=9050 ;; esac
          kubectl get --raw "/api/v1/namespaces/port49/pods/$pod:$port/proxy/metrics" | grep '^port49_inventory_bundle_sequence'
        done
        ```

**You should see** a number above 0 for each. `0` means that it has no list yet: wait a minute, then read its [log](../../troubleshoot/index.md#read-the-log).

## What's next

- Add the service to [Prometheus](../monitoring.md#1-let-prometheus-scrape-port49), or no alert tells you when a sync fails.
- [Recommended onboarding](../../operate/devices/onboarding.md) for new devices, with changes that reach port49 at once.
- [Other fields and virtual machines](what-the-sync-reads.md), if your policy needs them.
