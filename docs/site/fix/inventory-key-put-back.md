---
title: Put the inventory signing key back, or start the service
description: Restore port49-inventory's signing key from a copy, or start the service when it can't open its saved inventory.
---

# Put the signing key back {#put-it-back}

Use this when the signing key is lost and you have a copy, or when port49-inventory does not start. You will end with the service running with a key port49d and the broker accept.

=== "systemd"

    Put the files from your backup back into `/etc/port49-inventory/signing`, with the owner `port49-inventory` and the mode 0600 for
    `signing.key`. Then restart the service:

    ```sh title="On the inventory sync server"
    sudo systemctl restart port49-inventory
    ```

=== "Containers"

    ```sh title="On the inventory sync server, in the Compose folder"
    docker compose run --rm -T setup -c 'tar x -C /vol/inventory-etc' < local/port49-signing.tar
    docker compose up -d
    ```

=== "Helm"

    Put your saved `~/port49-inventory` back first. Then make the Secret again, and restart the service:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-inventory --dry-run=client -o yaml \
      --from-file=signing.key="$HOME/port49-inventory/signing/signing.key" \
      --from-file=source-token="$HOME/port49-inventory/source-token" \
      --from-file=source-ca.pem="$HOME/port49-inventory/source-ca.pem" |
      kubectl -n port49 apply --server-side --force-conflicts -f -
    kubectl -n port49 rollout restart statefulset/port49-inventory
    ```

## If port49-inventory doesn't start {#service-does-not-start}

After a restored backup or a damaged disk, its log can say that it can't open its saved inventory. Logins go on with the devices that
port49d and the broker have.

1. If you have a backup of the signing key that was in use before, give the service its **public** key only. Don't put the old private key
   back: port49d and the broker would accept it again, also if it leaked.

    === "systemd"

        Put the old `signing.pub` on the host as `/etc/port49-inventory/old-signing.pub`, owner `root`, mode 0644. Add it to `port49-inventory.yaml`,
        and start the service:

        ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
        verify_key_files: [/etc/port49-inventory/old-signing.pub]
        ```

        Only the service accepts this key. Once it has published new devices, you can take the line out again.

    === "Containers"

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose run --rm -T setup -c 'tar xO signing/signing.pub > /vol/inventory-etc/old-backup.pub' < local/port49-signing.tar
        docker compose up -d
        ```

    === "Helm"

        Save the old `signing.pub` as `~/port49-inventory/old-backup.pub`, and run:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
          --set-file inventoryService.backupSigningPublicKey="$HOME/port49-inventory/old-backup.pub"
        ```

        Only the service accepts this key. Once it has published new devices, you can take the key out again with
        `--set inventoryService.backupSigningPublicKey=`.

2. Otherwise let the service start without its saved inventory. It then reads all devices from NetBox again. First make sure that the service can
   reach the REST API of NetBox or Nautobot.

    === "systemd"

        ```sh title="On the inventory sync server"
        sudo systemctl stop port49-inventory
        sudo mv /var/lib/port49-inventory /var/lib/port49-inventory.old
        sudo install -d -o port49-inventory -g port49-inventory -m 0700 /var/lib/port49-inventory
        sudo systemctl start port49-inventory
        ```

    === "Containers"

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose stop port49-inventory
        docker compose run --rm setup -c 'find /vol/inventory-state -mindepth 1 -maxdepth 1 -exec rm -rf {} +'
        docker compose up -d
        ```

        If `new-signing-key` or `forget-old-signing-key` sent you here, run it again now, with the steps of [a new signing key](inventory-key-new-signing.md#new-signing-key).

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 scale statefulset/port49-inventory --replicas=0
        kubectl -n port49 wait --for=delete pod/port49-inventory-0 --timeout=2m
        kubectl -n port49 delete pvc data-port49-inventory-0
        kubectl -n port49 scale statefulset/port49-inventory --replicas=1
        ```

3. The service doesn't know the old devices any more, so port49d and the broker compare its first inventory with theirs. If they refuse it because
   devices are missing, [don't raise the limit](../admin/inventory-held-changes.md#missing-after-lost-state). If it's because of changed keys or addresses, see
   [changed keys and addresses](../admin/inventory-held-changes.md#changed-keys).

**With containers, if the volumes `port49d-etc`, `broker-etc` and `inventory-etc` are lost** and you have no backup of the key, start afresh. port49d
then serves no logins until the first sync works:

```sh title="On the inventory sync server, in the Compose folder"
docker compose stop port49-inventory port49d port49-broker
docker compose run --rm setup -c 'find /vol/inventory-state /vol/broker-inventory -mindepth 1 -maxdepth 1 -exec rm -rf {} +'
docker compose up -d
```
