---
title: Remove many devices
description: Raise port49's limit on removed devices for one planned change, and put it back afterwards.
---

# Remove many devices

port49 refuses a new list that takes more than 10% of your devices away, because that is usually a broken filter or a half-read NetBox.
Logins go on with the old list. Here you raise the limit for one planned removal, and lower it again.

With an inventory file, a single device can always go, as long as another one stays. A sync from NetBox or Nautobot has no such
exception: it runs unattended, and could otherwise empty a small network one device at a time.

## Look at the change first

- **File:** compare the two files on **your computer**. The last line says `ok` or `refused`:

    ```sh title="On your computer, in your policy folder"
    port49 inventory diff --policy policy.yaml old.yaml new.yaml
    ```

- **NetBox or Nautobot:** make your edit there, and run [the sync with `--dry-run`](start-a-sync.md). It says how many devices would go.

Reference: [`port49 inventory diff`](../../reference/commands/port49.md#port49-inventory-diff).

## Raise the limit, remove, lower it again {#a-deliberate-large-removal}

!!! warning "Don't stop after step 3"
    While the limit is at 100, one wrong edit can take almost every device out of port49. Step 4 brings the protection back.

1. **Only with NetBox or Nautobot:** set the service's
   [`safety.max_removed_percent`](../../reference/config/port49-inventory.md#safety-max_removed_percent) to 100, and restart the service:

    === "systemd"

        Add `safety: {max_removed_percent: 100}` to `/etc/port49-inventory/port49-inventory.yaml`.

        ```sh title="On the inventory server"
        sudo systemctl restart port49-inventory
        ```

    === "Containers"

        Add `safety: {max_removed_percent: 100}` to `config/port49-inventory.yaml`.

        ```sh title="On the inventory server, in the Compose folder"
        docker compose run --rm setup
        docker compose restart port49-inventory
        ```

    === "Helm"

        Step 2 does both.

2. Set [`inventory.max_removed_percent`](../../reference/config/port49d.md#inventory-max_removed_percent) to 100 for port49d and the broker:

    === "systemd"

        Add `inventory: {max_removed_percent: 100}` to `port49d.yaml` and `port49-broker.yaml` in `/etc/port49/`. If the file has an
        `inventory:` block already, add the setting there.

        ```sh title="On the port49d and broker servers"
        sudo systemctl reload port49d port49-broker
        ```

    === "Containers"

        Add `inventory: {max_removed_percent: 100}` to `config/port49d.yaml` and `config/port49-broker.yaml`.

        ```sh title="On the port49d server, in the Compose folder"
        docker compose run --rm setup
        docker compose kill -s HUP port49d port49-broker
        ```

    === "Helm"

        ```yaml title="values.yaml"
        config:
          port49d: {inventory: {max_removed_percent: 100}}
          broker: {inventory: {max_removed_percent: 100}}
          inventory: {safety: {max_removed_percent: 100}}      # only with NetBox or Nautobot
        ```

        The pods restart one after the other, and logins go on:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        ```

    With systemd and containers the log says `inventory.max_removed_percent is now 100% (was 10%)`. Docker prints `Killed`, but the containers go on
    running.

3. Remove the devices, and [check that port49 took it](change.md#check-that-port49-took-it).
4. Do steps 1 and 2 again with `10` in place of `100`. With Helm, take the three lines out again.

## A small network with NetBox or Nautobot

With fewer than ten devices, 10% is less than one device, so every removal is refused. You can set both limits for good to the share of
one device: `20` for five devices, `34` for three. The price is that a broken source could then take one device away at each sync.

## A device that nobody can log in to {#nobody-can-log-in}

The log says `nobody can log in to mx1 any more`. The device is still on the list, but no scope that gives access matches it now, because its
platform, `site` or another field changed. Correct the field, or change the scope. If you meant it, do nothing.

Such devices count toward the limit as removed ones do. So does a device that lost its address, or that the policy now refuses.
[Every case](../../agents/inventory.md#removal-limit).
