---
title: Add, change or remove a device
description: Add a device to port49, give it a new address or name, replace it or take it out, and see that port49 took the change.
---

# Add, change or remove a device

Change the list where it lives, in NetBox, Nautobot or your inventory file. Then [check that port49 has
it](#check-that-port49-took-it).

## Add a device

1. Set the device up on its [platform page](../../install/device/index.md). It says when to do step 2. Too early, and port49 can
   lock you out in the middle of the setup.
2. Add it to the list:
    - **NetBox or Nautobot:** port49 picks up a device when it:
        - is **active**
        - has the tag **`port49`**
        - has a **primary IP**, the address it connects to port49d from
        - has a [**platform** port49 knows](../../install/devices/what-the-sync-reads.md#platform-aliases)
        - has a **name** of its own, with no spaces or accents
    - **File:** [add an entry](../../install/devices/file.md#set-it-up).
3. [Check it](#check-that-port49-took-it), and log in with [`port49 ssh`](../../reference/commands/port49.md#port49-ssh).

If it doesn't appear, see [Devices port49 leaves out](../../troubleshoot/devices-left-out.md).

## Give a device a new address

!!! warning "Logins fail while the device and the list have different addresses"
    port49 knows a device by the address it connects from. If you can, keep one address the same, or add the new one before you remove the old.

1. Have the device's local account ready.
2. Change the address in the list, in one save: NetBox and Nautobot are also read every ten minutes, and would pass on half an edit.
3. Change the address on the device.
4. [Check it](#check-that-port49-took-it), and log in.

If more than three devices get a new address within an hour, port49 [needs your approval](held-changes.md) first.

## Rename a device {#rename-a-device}

1. If your policy names the device, add the new name there, in a [policy change](../policy/put-in-place.md) that goes first. Under
   [`key_groups`](protect.md#renamed) too: a device with a key of its own loses it otherwise.
2. If the device uses TLS, give it a certificate with the new name first
   ([how a device is identified](../../install/tls.md#how-a-device-is-identified)).
3. Change the name in the list, and [check it](#check-that-port49-took-it).
4. Take the old name out of the policy.

## Replace a device

1. Set the new one up on its [platform page](../../install/device/index.md).
2. If it has another name, and your policy names the old one, change the policy as for a rename. Rules for `leaf-07`, also the ones that
   deny, don't cover `leaf-07b`.
3. In one save, add the new device and remove the old one, or edit the old entry. A removal can hit [the limit](#remove-a-device).
4. [Check it](#check-that-port49-took-it), and log in.

An alert, [`port49_inventory_privilege_changes`](../../reference/alerts.md#port49_inventory_privilege_changes), opens a ticket for a new
name at an old address. That is expected here.

## Remove a device {#remove-a-device}

1. Make sure you know a local account on the device. After step 2 port49 doesn't answer it.
2. Remove it from the list, or take its tag away in NetBox or Nautobot.
3. [Check it](#check-that-port49-took-it).
4. Take the TACACS+ lines off the device last, as "Turn it off again" on its [platform page](../../install/device/index.md) says.

port49 limits how many devices can go at once:

- **File:** one device can always go, as long as another one stays. More than one can go if they are at most 10% of the list.
- **NetBox or Nautobot:** up to 10% of a source's devices can go in an hour. For more, and with fewer than ten devices for each one, port49
  [needs your approval](held-changes.md#allow-a-held-change). Until then the devices stay in port49, also a stolen one.
- **The last device** can't be removed. To take it off port49, stop port49d. The device then uses its local accounts.

Someone who is logged in when the device goes keeps the session, and the device alone decides what they can do in it.

## Check that port49 took it

1. **NetBox or Nautobot:** [start a sync](start-a-sync.md), or wait up to ten minutes. The answer is `published bundle` and a number. If it
   says `Waiting for approval` or `refused`, go to [When port49 needs your approval](held-changes.md).

    **File:** [put it in place](../policy/put-in-place.md) on every port49d and broker server.
2. Within 30 seconds, or a few seconds with a file, port49d's and the broker's [log](../../troubleshoot/index.md#read-the-log) says
   `inventory reloaded`. With Helm and a file, it can take two minutes.

To see what a file would change before you use it, on **your computer**:

```sh title="On your computer, in your policy folder"
port49 inventory diff --policy policy.yaml --old old.yaml --new new.yaml
```

A line that starts with `!` needs your attention, and the last line says whether port49d would take the file. For NetBox or Nautobot, use
the sync's `--dry-run`. Reference: [`port49 inventory diff`](../../reference/commands/port49.md#port49-inventory-diff).
