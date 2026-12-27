---
title: Devices from NetBox or Nautobot
description: Set up port49-inventory, so that port49 takes its devices from NetBox or Nautobot, on a new install or a running one.
---

# From NetBox or Nautobot

At the end, port49 knows a device within ten minutes after you add it in NetBox or Nautobot. `port49-inventory`
gives port49d and the broker a signed device list. While it is down, logins go on
with the last list.

You need a working port49 and an admin account in NetBox 4.x, or Nautobot 2.x or 3.x.

- **New install:** do steps 1 to 4 now, and step 5 with your first device.
- **Devices from a file already:** [compare the two lists](move-from-a-file.md#moving-from-a-file) before step 5.

Only one host runs it. With containers, work in `deploy/compose/`, and with Helm in a copy of the port49 repository.

## 1. Prepare NetBox or Nautobot

1. Make a user that can only **view** [these objects](what-the-sync-reads.md#token-permissions), and a token for it.
2. Make a tag `port49` for devices. port49 will read only devices with it. On a new install, tag no device yet
   ([why](index.md#set-up-later)). On a running one, tag every device port49 serves now.
3. In Nautobot, make sure there is a location type named `Site`, and that each site has its own name. port49 reads a device's site from it,
   and [stops the sync](what-the-sync-reads.md#custom-fields) without the type, or with two sites of one name. If your sites have another type,
   write `site: location_type.<type>` in `map` ([how](what-the-sync-reads.md#custom-fields)).
4. Give each device its own name without spaces, its own primary IP (the address it connects to port49d from), and a
   [platform port49 knows](what-the-sync-reads.md#platform-aliases).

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

    Use any host with `port49-server`, such as port49d's. In `/etc/port49-inventory/`, put the certificate for this host's name as `server.pem`, its key as `server-key.pem` (mode 0400, owner
    `port49-inventory`), and `source-ca.pem`. This host also needs port49d's `/etc/port49/policy.yaml` and `/etc/port49/etcd/ca.pem`.

    ```sh title="On the inventory sync server"
    sudo install -o port49-inventory -g port49-inventory -m 0400 /dev/stdin /etc/port49-inventory/source-token
    sudo -u port49-inventory port49d key inventory --dir /etc/port49-inventory/signing
    sudo install -m 0644 /etc/port49-inventory/signing/signing.pub /etc/port49/inventory-signing.pub
    ```

    Copy `/etc/port49/inventory-signing.pub` to every port49d and broker host. Those hosts must reach port 8445 here.

=== "Containers"

    Put the certificate for the name `port49-inventory` at `local/etcd/port49-inventory.pem`, its key at
    `local/etcd/port49-inventory-key.pem`, and `source-ca.pem` in `local/inventory/`. The signing key is made at the first start.

    ```sh title="On the inventory sync server, in the Compose folder"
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
    `tls.crt` and `tls.key`. Then:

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

    ```sh title="On the inventory sync server"
    sudo install -m 0644 /usr/share/doc/port49-server/examples/config/port49-inventory.yaml /etc/port49-inventory/
    ```

    Edit `/etc/port49-inventory/port49-inventory.yaml`:

=== "Containers"

    Edit `config/port49-inventory.yaml`:

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    cp deploy/helm/port49/examples/values-inventory.yaml ~/port49-inventory/values.yaml
    ```

    Edit `~/port49-inventory/values.yaml`:

```yaml title="port49-inventory.yaml"
sync:
  - name: netbox
    type: netbox       # or nautobot
    url: https://netbox.example.com
    filter: {tags: [port49]}      # new
```

Reference: [`type`](../../reference/config/port49-inventory.md#sync-type), [`url`](../../reference/config/port49-inventory.md#sync-url),
[`filter.tags`](../../reference/config/port49-inventory.md#sync-filter-tags).

Then put your devices' network in the policy's [`key_groups`](../../reference/config/policy.md#key_groups-match-cidr), in place of the
example. Nobody can log in to a device that no key group covers.

## 4. Start it

=== "systemd"

    ```sh title="On the inventory sync server"
    sudo -u port49-inventory port49-inventory check-config
    sudo systemctl enable --now port49-inventory
    ```

    ```sh title="On the inventory sync server"
    sudo port49-inventory sync --dry-run
    ```

=== "Containers"

    Put `COMPOSE_FILE=compose.yaml:compose.inventory.yaml` in the file `.env`. From then on, leave out `-f compose.yaml`: it would go
    back to the file.

    ```sh title="On the inventory sync server, in the Compose folder"
    docker compose build
    docker compose run --rm setup /usr/local/bin/setup.sh inventory
    docker compose run --rm --no-deps port49-inventory check-config
    docker compose up -d --no-deps port49-inventory
    ```

    ```sh title="On the inventory sync server, in the Compose folder"
    docker compose exec port49-inventory port49-inventory sync --dry-run
    ```

    Save the signing key, and move it off this host:

    ```sh title="On the inventory sync server, in the Compose folder"
    (umask 077; docker compose cp port49-inventory:/etc/port49-inventory/signing - > local/port49-signing.tar)
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values -f ~/port49-inventory/values.yaml \
      --set-file inventoryService.signingPublicKey="$HOME/port49-inventory/signing/signing.pub" \
      --set inventoryService.startOnly=true
    ```

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --dry-run
    ```

    When you are done, move `~/port49-inventory` to where you keep your secrets.

[`check-config`](../../reference/commands/port49-inventory.md#port49-inventory-check-config) must report 0 refusals. The dry run
([`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync)) says:

- **On a new install:** `the sources name no device`. That's right.
- **With tagged devices:** `bundle 1 is current`. `--show-left-out` lists
  [devices port49 can't serve](../../fix/devices-left-out.md).

**On a new install, stop here.** Next: [Write your first policy](../first-policy.md)

## 5. Point port49d and the broker at it {#point-at-service}

!!! warning "Not before the service has a list"
    Without one, a new port49d serves nobody. On a new install, wait until your first
    [device page](../device/index.md#add-to-the-inventory) has tagged a device and run a sync.

=== "systemd"

    In `port49d.yaml` and `port49-broker.yaml` on each host, put this in place of `inventory_file`:

    ```yaml title="/etc/port49/port49d.yaml"
    inventory:
      service:
        url: https://port49-inventory.example.com:8445
        verify_key_files: [/etc/port49/inventory-signing.pub]
    ```

    Then, one host after the other ([`port49d check-config`](../../reference/commands/port49d.md#port49d-check-config),
    [`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config)):

    ```sh title="On the port49d and broker servers"
    sudo -u port49d port49d check-config && sudo -u port49-broker port49-broker check-config
    sudo systemctl restart port49d port49-broker
    curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep '^port49_inventory_bundle_sequence'
    ```

=== "Containers"

    ```sh title="On the port49d server, in the Compose folder"
    docker compose up -d
    curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep '^port49_inventory_bundle_sequence'
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 rollout status statefulset/port49-inventory --timeout=5m
    kubectl -n port49 logs port49-inventory-0 | grep 'published bundle'
    ```

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values --set inventoryService.startOnly=false
    kubectl -n port49 rollout status statefulset/port49-port49d
    kubectl -n port49 rollout status statefulset/port49-broker
    ```

    ```sh title="Where you run kubectl and helm"
    for pod in port49-port49d-0:9049 port49-port49d-1:9049 port49-broker-0:9050 port49-broker-1:9050; do
      kubectl get --raw "/api/v1/namespaces/port49/pods/$pod/proxy/metrics" | grep '^port49_inventory_bundle_sequence'
    done
    ```

After a minute each number is above 0. If one isn't, read its [log](../../fix/index.md#read-the-log). Then add the service to
[Prometheus](../monitoring.md#1-let-prometheus-scrape-port49), or no alert tells you when a sync fails.

When you need it: [other fields and virtual machines](what-the-sync-reads.md), [changes at
once](../../operate/devices/start-a-sync.md#webhook).
