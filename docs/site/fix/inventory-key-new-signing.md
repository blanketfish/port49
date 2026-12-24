---
title: Make a new signing key
description: Replace port49-inventory's signing key when it leaked or is lost with no copy.
---

# Make a new signing key {#new-signing-key}

Use this when the signing key of port49-inventory leaked, or is lost and you have no copy. You will end with a new key that port49d and the broker accept, and the old one refused. Logins go on meanwhile with the devices they already have.

The service signs with the new key only after a sync that works. So if NetBox or Nautobot is down, get it back too.

=== "systemd"

    1. On the service's host, make the key. The command refuses a directory that already has one. If `signing-2` exists from
       the last time, its key is the old one now. Then use other names in all steps:

        | The steps say | Use |
        |---|---|
        | `/etc/port49-inventory/signing-2` | `/etc/port49-inventory/signing-3` |
        | `/etc/port49/inventory-signing-2.pub` | `/etc/port49/inventory-signing-3.pub` |
        | `/etc/port49-inventory/signing` | `/etc/port49-inventory/signing-2` |
        | `/etc/port49/inventory-signing.pub` | `/etc/port49/inventory-signing-2.pub` |

        If `signing-3` exists too, count on in the same way: the old key is the one with the highest number.

        Command reference: [`port49d key inventory`](../reference/commands/port49d.md#port49d-key-inventory).

        ```sh title="On the inventory sync server"
        sudo install -d -o port49-inventory -g port49-inventory -m 0700 /etc/port49-inventory/signing-2
        sudo -u port49-inventory port49d key inventory --dir /etc/port49-inventory/signing-2
        sudo install -m 0644 /etc/port49-inventory/signing-2/signing.pub /etc/port49/inventory-signing-2.pub
        ```

        Copy `/etc/port49/inventory-signing-2.pub` to each port49d and broker host.

    2. On each of these hosts, name the new key in `/etc/port49/port49d.yaml` and in `/etc/port49/port49-broker.yaml`. The same lines go in both files. The setting is [`inventory.service.verify_key_files`](../reference/config/port49d.md#inventory-service-verify_key_files).

        If the old key **leaked**, name only the new one:

        ```yaml title="/etc/port49/port49d.yaml"
        inventory:
          service:
            verify_key_files: [/etc/port49/inventory-signing-2.pub]
        ```

        If it is only **lost**, name both, so that a restart in the meantime does no harm:

        ```yaml title="/etc/port49/port49d.yaml"
        inventory:
          service:
            verify_key_files: [/etc/port49/inventory-signing.pub, /etc/port49/inventory-signing-2.pub]
        ```

        Then reload both. The log says which keys they accept:

        ```sh title="On the port49d and broker servers"
        sudo systemctl reload port49d port49-broker
        sudo journalctl -u port49d -u port49-broker -b | grep 'verify key(s) in force'
        ```

        **If the old key leaked,** a port49d that has to restart before step 4 is through serves no logins. Then name the old key again beside the new one, as
        for a lost key, and restart it. It starts with its saved devices. Until you take the old key out again, after step 4, that host accepts it.

    3. On the service's host, set in `/etc/port49-inventory/port49-inventory.yaml`:

        ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
        signing_key_file: /etc/port49-inventory/signing-2/signing.key
        verify_key_files: [/etc/port49/inventory-signing.pub]
        ```

        The second line is the old public key, so that the service can open what it saved. Then restart it
        ([`port49-inventory check-config`](../reference/commands/port49-inventory.md#port49-inventory-check-config)):

        ```sh title="On the inventory sync server"
        sudo -u port49-inventory port49-inventory check-config
        sudo systemctl restart port49-inventory
        ```

    4. Wait until the first command prints a line. Then port49d and the broker get the new devices within 30 seconds:

        ```sh title="On the inventory sync server"
        sudo journalctl -u port49-inventory -b | grep 'first one signed with the signing key'
        curl -s 127.0.0.1:9051/metrics | grep '^port49_inventory_published_sequence'
        ```

        On each port49d and broker host, check that they have the same number:

        ```sh title="On the port49d and broker servers"
        curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep -e '^port49_inventory_bundle_sequence' -e '^port49_inventory_persist_failed'
        ```

        `port49_inventory_persist_failed` must be 0. Until this step is through, the alert
        [port49_inventory_bundle_refused](../reference/alerts.md#port49_inventory_bundle_refused) can fire.

    5. If you named both keys in step 2, take the old one out and reload again. Then delete the old private key,
       `/etc/port49-inventory/signing/signing.key`, and save the new directory with your other secrets.

=== "Containers"

    1. Check that the service can read NetBox: `docker compose exec port49-inventory port49-inventory sync --dry-run`. Without a sync that
       works, nothing is signed with the new key. If the service doesn't run, go on with step 2. If the key leaked, go on even if this fails:
       logins go on, and the service signs as soon as it can read NetBox.
    2. Stop the service, make the key, tell port49d and the broker, and start the service:

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose stop port49-inventory
        docker compose run --rm setup /usr/local/bin/setup.sh new-signing-key
        docker compose kill -s HUP port49d port49-broker
        docker compose up -d --no-deps --force-recreate port49-inventory
        ```

    3. If the old key leaked, do step 5 now and then step 4. If port49d restarts in between, it waits for the first sync that works, and serves no
       logins until then. Until step 4 is through, the alert
       [port49_inventory_bundle_refused](../reference/alerts.md#port49_inventory_bundle_refused) can fire.
    4. Wait for the first devices that are signed with the new key. port49d and the broker have them when the first command prints a line,
       and the second one prints the same number three times:

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose logs port49-inventory | grep 'first one signed with the signing key'
        curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics 127.0.0.1:9051/metrics |
          grep -e '^port49_inventory_bundle_sequence' -e '^port49_inventory_published_sequence'
        ```

    5. Let port49d and the broker refuse the old key:

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose run --rm setup /usr/local/bin/setup.sh forget-old-signing-key
        docker compose kill -s HUP port49d port49-broker
        ```

    6. Save the new key as in [First sync, step 4](../install/devices/netbox-nautobot.md#4-start-it).

    Both `setup.sh` commands print which keys port49d and the broker accept before and after the SIGHUP, and the two log them as well. If the
    new key leaks too, do step 5 if you haven't, and start again at step 2.

=== "Helm"

    Put your saved `~/port49-inventory` back first. If you have none, put the token and NetBox's CA there again, as in
    [First sync](../install/devices/netbox-nautobot.md#2-put-the-files-in-place).

    1. Make the key, and save the old public key:

        ```sh title="Where you run kubectl and helm"
        mkdir -m 0700 ~/port49-inventory/signing-new
        port49d key inventory --dir ~/port49-inventory/signing-new
        kubectl -n port49 get configmap port49-port49d -o jsonpath='{.data.inventory-signing\.pub}' > ~/port49-inventory/old.pub
        ```

    2. Give the service the new key. Only the service restarts:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 create secret generic port49-inventory --dry-run=client -o yaml \
          --from-file=signing.key="$HOME/port49-inventory/signing-new/signing.key" \
          --from-file=source-token="$HOME/port49-inventory/source-token" \
          --from-file=source-ca.pem="$HOME/port49-inventory/source-ca.pem" |
          kubectl -n port49 apply --server-side --force-conflicts -f -
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
          --set-file inventoryService.backupSigningPublicKey="$HOME/port49-inventory/old.pub"
        kubectl -n port49 rollout restart statefulset/port49-inventory
        kubectl -n port49 rollout status statefulset/port49-inventory --timeout=5m
        ```

        port49d and the brokers refuse its new inventory and go on with the devices they have. The alert
        [port49_inventory_bundle_refused](../reference/alerts.md#port49_inventory_bundle_refused) can fire until step 4.

    3. Wait until this prints a line. It comes after the first sync that works:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 logs port49-inventory-0 | grep 'first one signed with the signing key'
        ```

    4. Let port49d and the brokers accept the new key only. They restart, one pod after the other, and each takes its devices from the service:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
          --set-file inventoryService.signingPublicKey="$HOME/port49-inventory/signing-new/signing.pub"
        kubectl -n port49 rollout status statefulset/port49-port49d
        kubectl -n port49 rollout status statefulset/port49-broker
        ```

        If a pod doesn't get ready, the other one goes on with logins. Its [log](index.md#read-the-log) says why.

    5. Put the new key in the place of the old one, and save it as in [First sync, step 4](../install/devices/netbox-nautobot.md#4-start-it). The old public key
       stays in the directory, in case the service's volume [comes back from a backup](inventory-key-put-back.md#service-does-not-start):

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values --set inventoryService.backupSigningPublicKey=
        rm -r ~/port49-inventory/signing
        mv ~/port49-inventory/old.pub ~/port49-inventory/old-backup.pub
        mv ~/port49-inventory/signing-new ~/port49-inventory/signing
        ```

    If the new key leaks too, finish all the steps, and then start again at step 1.

## Why the steps are like this

- **An attacker needs both keys, and the service's address.** port49d and the broker take devices only from a server with the service's certificate, and only if the list
  is signed. With both, somebody can take devices away, or change their addresses, sites and roles. They can't read or set shared keys.
- **How long a leaked signing key is accepted.** With systemd and containers, until the reload in which port49d and the broker lose the old public key. With Helm, until the restarts of
  step 4 are through, usually some minutes after you begin, because the pods can't be reloaded.
- **With Helm and NetBox down there is no quicker way.** Until a sync works, the old signing key stays accepted. Doing step 4 earlier doesn't help: the first restarted pod waits for devices, and the other one
  goes on with the old key. The new name is what shuts an attacker out in the meantime.
- **Why the order differs if both leaked.** With systemd and containers, the old signing key is out at once. Helm needs a sync for that, and the new name doesn't.
- **What was already delivered stays** until the service signs newer devices. The new signing key does that.
