---
title: Remove many devices
description: Approve a planned removal of many devices, or raise the limit for an inventory file and put it back afterwards.
---

# Remove many devices

**With NetBox or Nautobot,** make your edit there and [approve the list](held-changes.md#allow-a-held-change). There's no limit to raise.

**With an inventory file,** port49d refuses a new list that takes more than 10% of your devices away, because that is usually a broken edit.
Logins go on with the old list. Raise the limit for one planned removal, and lower it again. A single device can always go, as long as another
one stays.

## Look at the change first

On **your computer**, compare the two files. The last line says `ok` or `refused`:

```sh title="On your computer, in your policy folder"
port49 inventory diff --policy policy.yaml --old old.yaml --new new.yaml
```

Reference: [`port49 inventory diff`](../../reference/commands/port49.md#port49-inventory-diff).

## Raise the limit, remove, lower it again {#a-deliberate-large-removal}

!!! warning "Don't stop after step 2"
    While the limit is at 100, one wrong edit can take almost every device out of port49. Step 3 brings the protection back.

1. Set [`inventory.max_removed_percent`](../../reference/config/port49d.md#inventory-max_removed_percent) to 100 for port49d and the broker:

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
        ```

        The pods restart one after the other, and logins go on:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        ```

    With systemd and containers the log says `inventory.max_removed_percent is now 100% (was 10%)`. Docker prints `Killed`, but the containers go on
    running.

2. Remove the devices, and [check that port49 took it](change.md#check-that-port49-took-it).
3. Do step 1 again with `10` in place of `100`. With Helm, take the two lines out again.

## A device that nobody can log in to {#nobody-can-log-in}

The log says `nobody can log in to mx1 any more`. The device is still on the list, but no scope that gives access matches it now, because its
platform, `site` or another field changed. Correct the field, or change the scope. If you meant it, do nothing, or approve it if it waits.

Such devices count toward the limit as removed ones do. So does a device that lost its address, or that the policy now refuses.
[Every case](../../agents/inventory.md#removal-limit).
