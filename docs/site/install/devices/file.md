---
title: Devices from a file
description: List your devices in one YAML file that port49d reads, which suits a lab, a small fleet or CI.
---

# From a file

This page shows how to list your devices in one YAML file. At the end port49d serves those devices and re-reads the file
when you change it. If your devices live in NetBox or Nautobot, use [that route](what-the-sync-reads.md#choose-what-is-read) instead.

A device goes into the file at the step of its own [device page](../device/index.md) that adds it, not before. Until then the file
holds `devices: []`, an empty list, as the install left it ([why](index.md#set-up-later)).

## Set it up

!!! warning "List every address a device may connect from"
    TACACS+ is often sourced from a loopback or a management interface. A device that connects from an address the file
    doesn't list is closed with an `unvalidated` record whose diagnosis is `unadmitted_source`. Nothing in it points back
    at the inventory. Fix the source interface in the device's AAA configuration (`ip tacacs source-interface` or the
    platform's equivalent), so the address never changes.

!!! warning "Every device's address must fall in a `key_groups` network of the policy"
    The policy's [`key_groups`](../../reference/config/policy.md#key_groups-match-cidr) name the networks whose devices share a key. port49d refuses a device that is in none of them. If that is
    true of every device in the file, port49d refuses the whole file: `the new inventory admits none of the 2 device(s)`. The starting policy covers only an example network:
    `192.0.2.0/24` with systemd and `172.30.49.0/24` with containers. Widen it, or write your own first
    ([Write your first policy](../first-policy.md)), before you add a device.

1. Add the device to `inventory.yaml`, replacing `devices: []`. Each device needs a name, a platform and at least one address:

    ```yaml title="inventory.yaml"
    devices:
      - {name: leaf1, platform: arista_eos, addresses: [192.0.2.1], attributes: {site: east}}
      - {name: edge1, platform: cisco_iosxe, addresses: [192.0.2.21], attributes: {site: west}}
    ```

    The keys that matter:

    - [`name`](../../reference/config/inventory.md#devices-name): the device's name; required and unique
    - [`platform`](../../reference/config/inventory.md#devices-platform): which platform it is
    - [`addresses`](../../reference/config/inventory.md#devices-addresses): every address it may connect from
    - [`attributes`](../../reference/config/inventory.md#devices-attributes): free keys that policy scopes match on

2. Make sure `port49d.yaml` and `port49-broker.yaml` name the file in [`inventory_file`](../../reference/config/port49d.md#inventory_file), and leave `inventory.service` out: each takes only one of them. The shipped configs already name it: `/etc/port49/inventory.yaml` with systemd and containers. With Helm the chart writes the path itself.
3. Put the file in place for your install method, as in step 2 of [Put a policy in place](../../operate/policy/put-in-place.md). With systemd, that is a copy to `/etc/port49/` on every port49d and broker server, then `sudo systemctl reload port49d port49-broker`. With containers, edit `config/inventory.yaml` and run `docker compose up -d`, which copies it into the volumes. With Helm, `helm upgrade` with `--set-file inventory=inventory.yaml`. Look for `inventory reloaded` in the log of port49d and of the broker.

Every key is in the [inventory file reference](../../reference/config/inventory.md). port49d refuses the whole file for an
unknown key, a second YAML document, a device without a name or named twice, or one address given to two devices.

An address written as IPv4-mapped IPv6 (`::ffff:10.1.1.1`) is read as the IPv4 address. Listing both forms on two devices
is therefore the usual one-address-on-two-devices refusal. A key group `cidr` in the mapped form is refused at load.

## Attributes

`attributes:` are free keys that policy scopes match on, such as `site` and `role`. A scope that matches an attribute the
device lacks is decided by the scope's `on_missing:` ([Roles, scopes and grants](../../operate/policy/roles-scopes-grants.md)).

## Changing the file

port49d re-reads the file at SIGHUP and on the policy watch ticker. That is [`broker.policy_watch_interval`](../../reference/config/port49d.md#broker-policy_watch_interval), or
[`policy.watch_interval`](../../reference/config/port49d.md#policy-watch_interval) with no `broker:` block, 5 seconds by default. A change loads once two reads in a row agree, so
an edit takes effect within two intervals. Write the file under a new name, then rename it.

A file that doesn't load, or that a limit refuses, leaves the previous inventory serving. The alert is
[port49_inventory_file_refused](../../reference/alerts.md#port49_inventory_file_refused). The limits are
[removals](../../operate/devices/remove-many.md) and [changed keys](../../operate/devices/held-changes.md#changed-keys).

??? info "When port49 hides part of a device's name"
    A word such as `key`, `psk` or `bearer` inside a name often comes before a secret, so port49 prints what follows it
    as `«redacted»`: `PSK modem rack 1` reads `PSK «redacted» «redacted» «redacted»`. The device works as before.

    `check-config` and a start name each such device or platform and its line, ten at most. With `port49-inventory` there
    is no line, so they give the device's address. A reload names only the new ones. The policy's scopes, roles, subjects
    and privilege levels get the same notice.

    If the name holds no secret, do nothing. If it does, change that secret first, then rename the device: the log can
    still hold the whole name.

## Next

- To read devices from NetBox or Nautobot later, see [Start a sync by hand](../../operate/devices/start-a-sync.md#from-a-file-to-the-service).
- Who may edit the file matters as much as who may edit the policy: [Who may write the inventory](index.md#who-may-write-the-inventory).
