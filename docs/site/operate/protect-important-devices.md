---
title: Protect your most important devices
description: Give a crown-jewel device a key of its own, so that nobody can reach it with a shared key by editing the inventory.
---

# Protect your most important devices

Use this page for devices where a mistake costs most, such as core routers. At the end each one has a key that only it uses,
and an edit to an address or attribute in the inventory can't give another device its access. It takes about ten minutes per
device, and you change the device's key in the same window.

Why this matters: on an RFC 8907 device whose key comes from a shared address range or attribute, port49d names the
connection by its source address alone. Someone who can add or move an address could then use that device's grants from other
hardware. A key tied to the device's name closes this. See
[How port49 uses the inventory](../how-it-works/the-inventory.md).

You can instead move the device to [TLS](move-a-device-to-tls.md), where its certificate names it.

## Steps

1. Make a key for this device only, as [a new version with a new file](../admin/key-rotation-device-keys.md#add-a-version-with-a-new-file).
   Give it its own name, such as `leaf1`.
2. In your policy repository, add the key set and a key group that matches the device by name. A name match outranks every
   address and attribute group, and no attribute or address edit lifts it.

    ```yaml title="policy.yaml"
    keys:
      leaf1:
        current: {version: 1, secret_ref: "file:/etc/port49/keys/leaf1-v1"}

    key_groups:
      - {match: {name: leaf1}, key_ref: leaf1}
    ```

    The keys that matter:

    - [`keys`](../reference/config/policy.md#keys): the key sets and where each key file is
    - [`key_groups.match.name`](../reference/config/policy.md#key_groups-match-name): the device this key is for
    - [`key_groups.key_ref`](../reference/config/policy.md#key_groups-key_ref): which key set it gets

3. Check which key the device is admitted under. Command reference:
   [`port49 keys show`](../reference/commands.md#port49-keys-show).

    ```sh title="In your policy repository"
    port49 keys show --policy policy.yaml --inventory inventory.yaml leaf1
    ```

    You should see the key set `leaf1`, matched by name, and the version to put on the device.

4. Put the key on the device, then deploy the policy.

!!! warning "Set the pin in the policy, not in the inventory"
    Don't use the inventory record's `key_ref` for this. The people who can edit the inventory can change it.
