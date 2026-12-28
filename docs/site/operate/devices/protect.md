---
title: Protect your most important devices
description: Give a device a TACACS+ key of its own, so that an edit in NetBox or a reused address can't open it to the wrong people.
---

# Protect your most important devices

Give each of your core routers a TACACS+ key that no other device has. If devices share a TACACS+ key, port49 tells them apart only by their address. Someone who
can edit addresses in NetBox could then make another box pass for that router.

Moving the device to [TLS](move-to-tls.md) protects it as well, because its certificate names it.

You need the device's console, or a session you keep open, and its local account.

## Give the device its own TACACS+ key {#give-the-device-its-own-key}

1. On **every port49d server**, [make a new TACACS+ key](../keys/device-key.md#add-a-version-with-a-new-file) for this device alone, such as `leaf1-v2`.
2. Add a key set and a key group with the device's name to your policy. A group with a name wins over every group with a network:

    ```yaml title="policy.yaml"
    keys:
      leaf1:
        current: {version: 2, secret_ref: "file:/etc/port49/keys/leaf1-v2"}
        accept:
          - {version: 1, secret_ref: "file:/etc/port49/keys/example-v1", retire_after: "2027-01-31"}
    key_groups:
      - {match: {name: leaf1}, key_ref: leaf1}
    ```

    [`accept`](../../reference/config/policy.md#keys-name-accept-version) is the TACACS+ key the device has today. It works until the end of
    `retire_after`, in UTC. The files are in `/etc/port49/keys/` with all three installs, such as `tacacs_v1` with containers and `core_v1` with Helm.
    Reference: [`keys`](../../reference/config/policy.md#keys-name-current-version),
    [`key_groups`](../../reference/config/policy.md#key_groups-match-name).

3. Check it:

    ```sh title="On your computer, in your policy folder"
    port49 keys show --policy policy.yaml --inventory inventory.yaml leaf1
    ```

    You should see `leaf1`, `provision version 2 (current)` and `also accepted: version 1`.

    !!! warning "Policy first, device second"
        If you change the device before port49d has the policy, port49d doesn't answer it, and only its local accounts work.

4. [Put the policy in place](../policy/put-in-place.md). Logins go on with the old TACACS+ key.
5. On **the device**, put in the new TACACS+ key. Keep that session open.
6. Log in from another terminal with [`port49 ssh`](../../reference/commands/port49.md#port49-ssh). If it fails, put the old one back on the device. A log line
   `no_known_key_matches` means that the TACACS+ key on the device isn't the one in the file.
7. Remove the `accept:` lines from the policy. Until then this device still accepts the old TACACS+ key.

Reference: [`port49 keys show`](../../reference/commands/port49.md#port49-keys-show). With NetBox or Nautobot, get `inventory.yaml` with
[`port49 inventory export`](../../reference/commands/port49.md#port49-inventory-export).

## If the device is renamed {#renamed}

The group matches the name. After a rename in NetBox, port49d expects the TACACS+ key of the device's network group
again. The device doesn't have that one, so nobody can log in to it through port49. Add the new name to the policy before the rename.

!!! warning "Set the TACACS+ key in the policy, not on the device's inventory entry"
    `key_ref` in an inventory file would do it too, but whoever can edit that file could then change it.
