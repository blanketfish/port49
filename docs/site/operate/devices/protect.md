---
title: Protect your most important devices
description: Give a crown-jewel device a key of its own, so that nobody can reach it with a shared key by editing the inventory.
---

# Protect your most important devices

Use this page for devices where a mistake costs most, such as core routers. At the end each one has a key that only it uses,
and an edit to an address or attribute in the inventory can't give another device its access. You change the device's key
in the same change, so plan a window where you have the device's console.

Why this matters: on an RFC 8907 device whose key comes from a shared address range or attribute, port49d names the
connection by its source address alone. Someone who can add or move an address could then use that device's grants from other
hardware. A key tied to the device's name closes this. See
[How port49 uses the inventory](../../start/background/identities.md#how-port49-uses-the-inventory).

You can instead move the device to [TLS](move-to-tls.md), where its certificate names it.

## Steps

1. Make a key for this device only, as [a new version with a new file](../keys/device-key.md#add-a-version-with-a-new-file).
   Give it its own name, such as `leaf1`.
2. In your policy repository, add the key set and a key group that matches the device by name. A name match outranks every
   address and attribute group. An edit to an address or an attribute doesn't lift it. A rename does: see
   [If the device is renamed](#renamed).

    The new set also accepts the key the device uses now, as an older version that points at the same file. That is what
    lets the device go on logging in until you change it. Use the file of the shared key it has today. With systemd that is `/etc/port49/keys/example-v1`; with containers it is
    `/run/port49/keys/tacacs_v1`, and with Helm `/run/port49/keys/core_v1`.

    ```yaml title="policy.yaml"
    keys:
      leaf1:
        current: {version: 2, secret_ref: "file:/etc/port49/keys/leaf1-v2"}
        accept:
          - {version: 1, secret_ref: "file:/etc/port49/keys/example-v1", retire_after: "2027-01-31"}

    key_groups:
      - {match: {name: leaf1}, key_ref: leaf1}
    ```

    `retire_after` is the last day, in UTC, that the old key still admits the device. From midnight after that day port49d
    refuses it, so finish the change before then.

    The keys that matter:

    - [`keys`](../../reference/config/policy.md#keys-name-current-version): the key sets, their versions and where each key file is
    - [`accept`](../../reference/config/policy.md#keys-name-accept-version): the old shared key, still admitted for this device
    - [`key_groups.match.name`](../../reference/config/policy.md#key_groups-match-name): the device this key is for
    - [`key_groups.key_ref`](../../reference/config/policy.md#key_groups-key_ref): which key set it gets

3. Check which key the device is admitted under. Command reference:
   [`port49 keys show`](../../reference/commands/port49.md#port49-keys-show).

    ```sh title="In your policy repository"
    port49 keys show --policy policy.yaml --inventory inventory.yaml leaf1
    ```

    You should see the key set `leaf1`, matched by name, `provision version 2 (current)` and `also accepted: version 1`.

4. Deploy the policy first, then change the device. Deploy as in
   [Put a policy in place](../policy/put-in-place.md). The device still uses its old key, and port49d admits it
   as the old version of `leaf1`, so logins go on. Order matters: if you change the device first, its packets use a key port49d
   doesn't know yet, and port49d logs `no_known_key_matches` and doesn't answer. Logins then fall to the device's local
   accounts until port49d has the policy ([break-glass](../../install/device/index.md#break-glass)).
5. Put the new key on the device, on its console, from `leaf1-v2`. Keep the console session open. The next command in
   another session that was already open may be refused, because the device now sends the new key. We haven't tested this on every
   platform.
6. Log in through port49 ([`port49 ssh`](../../reference/commands/port49.md#port49-ssh)) from another terminal before you close the console session:

    ```sh title="On your workstation"
    port49 ssh leaf1
    ```

    You should get a session. Then check which version the device uses. Command reference:
    [`port49 keys status`](../../reference/commands/port49.md#port49-keys-status).

    ```sh title="In your policy repository"
    port49 keys status --policy policy.yaml --inventory inventory.yaml --since 1h decisions.jsonl
    ```

    `decisions.jsonl` is port49d's decision log, copied from the server. You should see `leaf1` on version 2. If the login fails, put the old key back on the device, and read the log: a
    `no_known_key_matches` line means the key you typed isn't the one in the file.
7. Remove the old version from `accept:` ([retire it](../keys/device-key.md)), so the shared key no longer
   admits this device.

## If the device is renamed {#renamed}

The name match is on the inventory name. If someone renames `leaf1` in NetBox or Nautobot, the name `leaf1` no longer
matches, and the device falls to the address or attribute group, with the shared key. The device still has its own key, so
port49d doesn't accept its packets and its logins fall to the local accounts. What warns you:

- the log has `no_known_key_matches` for that device;
- the sync counts the change as `key_ref_changed`, which raises the ticket alert
  [port49_inventory_privilege_changes](../../reference/alerts.md#port49_inventory_privilege_changes);

Change the key group to the new name in the same merge as the rename.

!!! warning "Set the pin in the policy, not in the inventory"
    Don't use the inventory record's `key_ref` for this. The people who can edit the inventory can change it.
