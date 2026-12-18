---
title: First sync from NetBox or Nautobot
description: Set up port49-inventory, so that port49 takes its devices from NetBox or Nautobot, step by step, on a new install or a running one.
---

# First sync from NetBox or Nautobot

`port49-inventory` reads your devices from NetBox or Nautobot and gives them to port49d and the broker. You need it once, on
one host. Install port49 first, with [systemd](systemd/install.md) or [containers](containers/install.md).

If port49-inventory or NetBox is down, logins go on with the last devices.

## 1. Make a token

1. In NetBox or Nautobot, make a user for port49 with **view** permission on
   [these objects](../admin/inventory.md#token-permissions), and nothing else.
2. Make a token for that user. It needs no write access.
3. Give each device that people log in to a platform and a primary IP, the address from which it connects to port49d.

## 2. Put the files in place

**The certificate.** Issue it from etcd's CA, as a server certificate only, with the name that port49d and the broker will use in the
URL. With a client certificate from that CA, somebody could log in to etcd. port49d and the broker then trust the service without a
setting, and they show it the certificates they already have.

=== "systemd"

    The package makes the user `port49-inventory` and the directories. On the service's host you need:

    | File | Owner and mode | Holds |
    |---|---|---|
    | `/etc/port49-inventory/server.pem` | `root:root` 0644 | the service's certificate |
    | `/etc/port49-inventory/server-key.pem` | `port49-inventory:port49-inventory` 0400 | its key |
    | `/etc/port49-inventory/netbox-token` | `port49-inventory:port49-inventory` 0400 | the token |
    | `/etc/port49-inventory/netbox-ca.pem` | `root:root` 0644 | the CA of NetBox's or Nautobot's certificate, also if it is a public one |
    | `/etc/port49/etcd/ca.pem` | `root:root` 0644 | etcd's CA, the same file as for port49d |
    | `/etc/port49/policy.yaml` | `root:root` 0644 | port49d's policy. If port49d runs on other hosts, roll the file out to this one too. |

    **The firewall.** The hosts of port49d and the broker must reach port 8445 here, and this host must reach NetBox or Nautobot, usually on 443.

    **The token.** Put it in its file without showing it in the shell's history:

    ```sh
    sudo install -o port49-inventory -g port49-inventory -m 0400 /dev/stdin /etc/port49-inventory/netbox-token
    ```

    Paste the token, press Enter, then Ctrl-D.

    **The signing key.** port49d and the broker accept only devices signed with it. Make it once:

    ```sh
    sudo -u port49-inventory port49d key inventory --dir /etc/port49-inventory/signing
    sudo install -m 0644 /etc/port49-inventory/signing/signing.pub /etc/port49/inventory-signing.pub
    ```

    Copy `/etc/port49/inventory-signing.pub` to each port49d and broker host. `signing.key` stays here. Keep a safe copy of it, as of
    your other secrets.

=== "Containers"

    Run all commands from `deploy/compose/`. You need these files under `PORT49_COMPOSE_LOCAL` (`local/` by default):

    | File | Holds |
    |---|---|
    | `local/etcd/port49-inventory.pem`, `local/etcd/port49-inventory-key.pem` | the service's certificate and its key, for the name `port49-inventory` |
    | `local/inventory/netbox-token` | the token |
    | `local/inventory/netbox-ca.pem` | the CA of NetBox's or Nautobot's certificate, also if it is a public one |

    For a trial, `compose-pki` makes the certificate with the others. `setup` copies all of `local/inventory/` to `/etc/port49-inventory/`, so the
    token and CA of a second NetBox or Nautobot go there too.

    **The token.** Put it in its file without showing it in the shell's history:

    ```sh
    mkdir -p local/inventory
    install -m 0600 /dev/stdin local/inventory/netbox-token
    ```

    Paste the token, press Enter, then Ctrl-D.

    **The signing key.** port49d and the broker accept only devices signed with it. `setup` makes it at the first start, in the `inventory-etc`
    volume.

## 3. Configure the service

=== "systemd"

    ```sh
    sudo install -m 0644 /usr/share/doc/port49-server/examples/config/port49-inventory.yaml /etc/port49-inventory/
    ```

    Change `url` to your NetBox. For Nautobot, set `type: nautobot` too. The rest fits the files above:

    ```yaml
    --8<-- "deploy/systemd/config/port49-inventory.yaml"
    ```

=== "Containers"

    In `config/port49-inventory.yaml`, change `url` to your NetBox. For Nautobot, set `type: nautobot` too. The rest fits the files above:

    ```yaml
    --8<-- "deploy/compose/config/port49-inventory.yaml"
    ```

Your policy's `key_groups` must match the devices, by address, site, role or name. port49d has no shared key for a device that none of them
matches, so its logins fail.

## 4. Start it

=== "systemd"

    ```sh
    sudo -u port49-inventory port49-inventory check-config
    sudo systemctl enable --now port49-inventory
    until port49-inventory healthcheck --ready; do sleep 5; done
    sudo journalctl -u port49-inventory -b | grep 'published bundle'
    ```

    `check-config` ends with `the offline checks pass`. The `until` line waits for the first sync, usually less than a minute, and longer for
    thousands of devices. If it goes on for more than 5 minutes, stop it with Ctrl-C and read `sudo journalctl -u port49-inventory -b`. The log says
    what failed, and the service tries again after 5 minutes. To try at once, run `sudo port49-inventory sync`.

=== "Containers"

    Put this line into the file `.env` beside `compose.yaml`:

    ```sh
    COMPOSE_FILE=compose.yaml:compose.inventory.yaml
    ```

    A command with `-f compose.yaml` ignores that line, and `up` with it goes back to the file. So leave `-f` out from now on.

    If port49 runs already, start the service alone. port49d and the broker keep their devices, and a changed
    `config/policy.yaml` reaches them too:

    ```sh
    docker compose build
    docker compose run --rm setup /usr/local/bin/setup.sh inventory
    docker compose run --rm --no-deps port49-inventory check-config
    docker compose up -d --no-deps port49-inventory
    ```

    On a new install, start everything. port49d and the broker wait for the first sync:

    ```sh
    docker compose build
    docker compose run --rm setup
    docker compose run --rm --no-deps port49-inventory check-config
    docker compose up -d
    ```

    Then, in both cases:

    ```sh
    until docker compose exec port49-inventory port49-inventory healthcheck --ready; do sleep 5; done
    docker compose logs port49-inventory | grep 'published bundle'
    ```

    `check-config` ends with `the offline checks pass`. The `until` line waits for the first sync, usually less than a minute, and longer for
    thousands of devices. If it goes on for more than 5 minutes, stop it with Ctrl-C and read `docker compose logs port49-inventory`. The log says
    what failed, and the service tries again after 5 minutes. To try at once, run
    `docker compose exec port49-inventory port49-inventory sync`.

    Save the signing key with your other secrets:

    ```sh
    (umask 077; docker compose cp port49-inventory:/etc/port49-inventory/signing - > local/port49-signing.tar)
    ```

    Without it, a lost key means [a new one](#signing-key).

The log line says how many devices came:

```text
port49-inventory: sync (startup): published bundle 1 (sha256:...): first bundle: +412 device(s); 0 quarantined
```

Compare the number with the one in NetBox. To see devices that were left out, and why, run:

=== "systemd"

    ```sh
    sudo port49-inventory sync --show-left-out
    ```

=== "Containers"

    ```sh
    docker compose exec port49-inventory port49-inventory sync --show-left-out
    ```

If it prints that a platform is unknown, port49 doesn't know the name that NetBox has for it, and logins there get no privilege level. Give the
name port49's own in [`platform_aliases`](../reference/config/port49-inventory.md#sync-platform_aliases), and restart the service.

## 5. Moving from an inventory file {#moving-from-a-file}

Skip this on a new install.

1. Look for three things that a file can have and NetBox can't give port49:

    - **`key_ref` on a device.** Add a key group with the device's name to the policy: `{match: {name: edge-sw1}, key_ref: example}`.
    - **`key_groups` in the file.** Move them to the policy.
    - **`transport: tls`.** [Set the field in NetBox](../admin/inventory.md#synced-transport) first, or the device goes back to its shared key
      and its logins fail.

    With containers, run `docker compose run --rm setup /usr/local/bin/setup.sh inventory` after each change of the policy. port49d then has it
    for the comparison.

2. Compare the two lists.

    === "systemd"

        On a port49d host:

        ```sh
        sudo -u port49d port49 inventory export --service https://port49-inventory.example.com:8445 \
          --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
          --verify-key /etc/port49/inventory-signing.pub > netbox.yaml
        port49 inventory diff --policy /etc/port49/policy.yaml --config /etc/port49/port49d.yaml \
          /etc/port49/inventory.yaml netbox.yaml
        ```

    === "Containers"

        ```sh
        docker compose exec -T port49d port49 inventory export --service https://port49-inventory:8443 \
          --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
          --verify-key /etc/port49/inventory-signing.pub > local/netbox.yaml
        docker compose exec -T port49d port49 inventory diff --policy /etc/port49/policy.yaml --config /etc/port49/port49d.yaml \
          /etc/port49/inventory.yaml /dev/stdin < local/netbox.yaml
        ```

    If a device is removed in this list, its logins will stop. Add it to NetBox, or make sure that you don't need it.
    If the last line says `refused`, port49d would refuse the move too.

3. Keep your inventory file for the [way back](#going-back).

You don't have to move all hosts at once. After step 6, port49d and the broker go on with the old devices until they have compared them with the new ones. If
too many devices would go or change, they keep the old ones, the alert
[port49_inventory_bundle_refused](../reference/alerts.md#port49_inventory_bundle_refused) fires, and the log names the devices and says what
to do.

## 6. Point port49d and the broker at it

=== "systemd"

    In `/etc/port49/port49d.yaml` and `/etc/port49/port49-broker.yaml`, remove the `inventory_file` line and add:

    ```yaml
    inventory:
      service:
        url: https://port49-inventory.example.com:8445
        verify_key_files: [/etc/port49/inventory-signing.pub]
    ```

    If the file has an `inventory:` block already, put `service:` into it. If your stores are in memory, or the service's certificate comes from
    another CA, set [`ca_file`, `tls_cert_file` and `tls_key_file`](../reference/config/port49d.md#inventory-service-ca_file) too.

    Then, on one host after the other:

    ```sh
    sudo -u port49d port49d check-config
    sudo -u port49-broker port49-broker check-config
    sudo systemctl restart port49d port49-broker
    until port49d healthcheck --ready && port49-broker healthcheck --ready; do sleep 5; done
    curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep '^port49_inventory_bundle_sequence'
    ```

    The `until` line ends within about a minute. If it goes on for longer, stop it with Ctrl-C and read `sudo journalctl -u port49d -b` and
    `sudo journalctl -u port49-broker -b`.

    The last command prints a number above 0 for both when they have the devices from NetBox. That takes up to 30 seconds. On a new install,
    port49d opens its TACACS+ ports and the broker its API only then.

=== "Containers"

    ```sh
    docker compose up -d
    ```

    `setup` writes the service into its copies of both configs, in place of `inventory_file`. Your own files in `config/` stay as they are, and you can
    still set `inventory.max_removed_percent` and the other limits there. After a change of a limit, run `docker compose up -d` and then
    `docker compose kill -s HUP port49d port49-broker`.

    To check, run:

    ```sh
    docker compose ps
    curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep '^port49_inventory_bundle_sequence'
    ```

    `port49d` and the broker show `healthy` within about a minute. The last command prints a number above 0 for both when they have the devices from NetBox.
    If it doesn't, read `docker compose logs port49d` and `docker compose logs port49-broker`.

## 7. Log in

```sh
port49 ssh leaf-01 -- show version
```

Use a device that is only in NetBox, if you have one.

Then add `port49-inventory` to [Prometheus](monitoring.md#scraping). Without it, no alert tells you that a sync fails.

## Later: allow a held change {#allow-a-held-change}

If more than 3 devices get another address, shared key or transport within an hour, port49 holds them back, because a mistake in NetBox could lock
you out of all of them. They go on working as before. The alert
[port49_inventory_changes_held](../reference/alerts.md#port49_inventory_changes_held) tells you. To look at them and let them through:

=== "systemd"

    ```sh
    sudo port49-inventory sync --dry-run
    sudo port49-inventory sync --allow-changes ID
    ```

=== "Containers"

    ```sh
    docker compose exec port49-inventory port49-inventory sync --dry-run
    docker compose exec port49-inventory port49-inventory sync --allow-changes ID
    ```

The first command prints the devices and the ID. [Held changes](../admin/inventory.md#held-changes) has the details.

You need no certificate on this host. To do it from another computer, see
[Who may read and who may sync](../admin/inventory.md#who-may-sync).

## Going back to a file {#going-back}

If devices changed in NetBox since the move, save them first with `port49 inventory export` as in [step 5](#moving-from-a-file). Otherwise take your
old file.

=== "systemd"

    1. Put the file in place:

        ```sh
        sudo install -m 0644 netbox.yaml /etc/port49/inventory.yaml
        ```

    2. In both configs, remove `service:` and its lines, and set `inventory_file: /etc/port49/inventory.yaml` again.
    3. Run `check-config` for both and restart them, one host after the other.
    4. Stop the service: `sudo systemctl disable --now port49-inventory`.

=== "Containers"

    1. Put the file in place as `config/inventory.yaml`. An export from step 5 is in `local/netbox.yaml`.
    2. Take the `COMPOSE_FILE` line out of `.env`.
    3. Run `docker compose up -d --remove-orphans`. It starts port49d and the broker with the file, and removes the service's container. Its
       volumes stay.

## A lost or leaked signing key {#signing-key}

Logins go on with the devices that port49d and the broker have. Don't restart the two before you are done.

=== "systemd"

    **Lost:** put the files from your backup back into `/etc/port49-inventory/signing`, with the owner `port49-inventory` and the mode 0600 for
    `signing.key`, and restart port49-inventory.

    **Without a backup, or if the key leaked,** [replace the key](../admin/key-rotation.md#the-inventory-services-signing-key).

=== "Containers"

    **Lost:** put your backup back, and start the stack:

    ```sh
    docker compose run --rm -T setup -c 'tar x -C /vol/inventory-etc' < local/port49-signing.tar
    docker compose up -d
    ```

    **Without a backup, or if the key leaked,** make a new one:

    1. Check that the service can read NetBox: `docker compose exec port49-inventory port49-inventory sync --dry-run`. Without a sync that
       works, nothing is signed with the new key. If the service doesn't run, go on with step 2. If the key leaked, go on even if this fails:
       logins go on, and the service signs as soon as it can read NetBox.
    2. Stop the service, make the key, tell port49d and the broker, and start the service:

        ```sh
        docker compose stop port49-inventory
        docker compose run --rm setup /usr/local/bin/setup.sh new-signing-key
        docker compose kill -s HUP port49d port49-broker
        docker compose up -d --no-deps --force-recreate port49-inventory
        ```

    3. If the old key leaked, do step 5 now and then step 4. Until step 4 is through, the alert
       [port49_inventory_bundle_refused](../reference/alerts.md#port49_inventory_bundle_refused) can fire.
    4. Wait for the first devices that are signed with the new key. port49d and the broker have them when the first command prints a line,
       and the second one prints the same number three times:

        ```sh
        docker compose logs port49-inventory | grep 'first one signed with the signing key'
        curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics 127.0.0.1:9051/metrics |
          grep -e '^port49_inventory_bundle_sequence' -e '^port49_inventory_published_sequence'
        ```

    5. Let port49d and the broker refuse the old key:

        ```sh
        docker compose run --rm setup /usr/local/bin/setup.sh forget-old-signing-key
        docker compose kill -s HUP port49d port49-broker
        ```

    6. Save the new key as in [step 4 of the setup](#4-start-it).

    Both `setup.sh` commands print which keys port49d and the broker accept before and after the SIGHUP, and the two log them as well. If the
    new key leaks too, do step 5 if you haven't, and start again at step 2.

### If port49-inventory doesn't start {#service-does-not-start}

After a restored backup or a damaged disk, its log can say that it can't open its saved inventory. Logins go on with the devices that
port49d and the broker have.

1. If you have a backup of the signing key that was in use before, give the service its **public** key only. Don't put the old private key
   back: port49d and the broker would accept it again, also if it leaked.

    === "systemd"

        Put the old `signing.pub` on the host as `/etc/port49-inventory/old-signing.pub`, owner `root`, mode 0644. Add it to `port49-inventory.yaml`,
        and start the service:

        ```yaml
        verify_key_files: [/etc/port49-inventory/old-signing.pub]
        ```

    === "Containers"

        ```sh
        docker compose run --rm -T setup -c 'tar xO signing/signing.pub > /vol/inventory-etc/old-backup.pub' < local/port49-signing.tar
        docker compose up -d
        ```

2. Otherwise let the service start without its saved inventory. It then reads all devices from NetBox again. First make sure that the service can
   reach the REST API of NetBox or Nautobot.

    === "systemd"

        ```sh
        sudo systemctl stop port49-inventory
        sudo mv /var/lib/port49-inventory /var/lib/port49-inventory.old
        sudo install -d -o port49-inventory -g port49-inventory -m 0700 /var/lib/port49-inventory
        sudo systemctl start port49-inventory
        ```

    === "Containers"

        ```sh
        docker compose stop port49-inventory
        docker compose run --rm setup -c 'find /vol/inventory-state -mindepth 1 -maxdepth 1 -exec rm -rf {} +'
        docker compose up -d
        ```

        If `new-signing-key` or `forget-old-signing-key` sent you here, run it again now, with the steps of the section above.

3. The service doesn't know the old devices any more, so port49d and the broker compare its first inventory with theirs. If they refuse it because
   devices are missing, [don't raise the limit](../admin/inventory.md#missing-after-lost-state). If it's because of changed keys or addresses, see
   [changed keys and addresses](../admin/inventory.md#changed-keys).

**With containers, if the volumes `port49d-etc`, `broker-etc` and `inventory-etc` are lost** and you have no backup of the key, start afresh. port49d
then serves no logins until the first sync works:

```sh
docker compose stop port49-inventory port49d port49-broker
docker compose run --rm setup -c 'find /vol/inventory-state /vol/broker-inventory -mindepth 1 -maxdepth 1 -exec rm -rf {} +'
docker compose up -d
```

## Replacing etcd's CA {#replacing-etcds-ca}

port49-inventory checks port49d's and the broker's certificates with etcd's CA, and they check its certificate with the same one. So
port49-inventory needs the new CA before any of these certificates changes.

!!! warning "Finish before the old CA expires"
    port49d and the broker don't start while `ca.pem` has an expired CA in it, even beside a valid one.

Restart only one host, or one etcd member, at a time:

1. **Trust both CAs.** Put both certificates, the old and the new one, into `trusted-ca-file` of each etcd member and into
   `/etc/port49/etcd/ca.pem` on every port49 host (with containers, `local/etcd/ca.pem`, then
   `docker compose up -d`). Restart etcd's members, then port49-inventory, port49d and the broker.
2. **Replace the certificates** of etcd's members, port49d, the broker and port49-inventory with ones from the new CA. Restart port49d and the broker:
   they read their certificate only at the start, and would lose etcd in step 3. etcd and port49-inventory need no restart here.

    Replace the certificate of etcd's `root` user too. The [daily snapshots](backup-and-restore.md) use it, and after step 3 they would
    fail without a word in port49's logs. If they run on a host that isn't an etcd member, the file in its `ETCDCTL_CACERT` needs both CAs in
    step 1 and loses the old one in step 3.
3. **Take the old CA out** of all these files, and restart etcd's members, port49-inventory, port49d and the broker again.
