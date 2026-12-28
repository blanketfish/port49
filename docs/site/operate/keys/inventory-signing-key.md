---
title: Rotate the inventory signing key
description: Give port49-inventory a new signing key, while port49d and the broker accept both until the switch is done.
---

# Rotate the inventory signing key {#the-inventory-services-signing-key}

Replace the key that port49-inventory signs each device list with. You have one only if your devices come from NetBox or Nautobot. port49d
and the broker take only lists signed with a key they know. Logins go on.

## If it leaked {#leaked}

Whoever has it can give port49 a false device list. Don't use the steps in the next section: they accept the old key for a while.

1. **Close the access that leaked it,** or the new one leaks too.
2. **Shut the old key out.** Follow [Make a new signing key](../../troubleshoot/inventory-key.md#new-signing-key), the way for a key that leaked.
3. **Look at what was done with it.** [Export the inventory](../../install/devices/move-from-a-file.md#moving-from-a-file), and look for devices and addresses that NetBox or Nautobot doesn't have.

## Change it {#change-it}

port49d and the broker name the public keys they accept in
[`inventory.service.verify_key_files`](../../reference/config/port49d.md#inventory-service-verify_key_files). During the change there are two.

1. Check that a sync works now: port49-inventory uses the new key only after a sync that succeeds. Run
   [`port49-inventory sync --dry-run`](../../reference/commands/port49-inventory.md#port49-inventory-sync), which changes nothing.
2. Follow [Make a new signing key](../../troubleshoot/inventory-key.md#new-signing-key) for systemd, containers or Helm. Where the page asks, take the way for a key
   that is only **lost**: port49 then accepts both keys until the new one is in use.
3. If you set a [`mirror_dir`](../../reference/config/port49-inventory.md#mirror_dir), a spare copy of the list, wait before the step that takes the old
   key away. The metric `port49_inventory_mirror_behind` on port49-inventory must be 0.
4. Save a copy of the new key with your other secrets.

## Check it

port49-inventory logs a line with `first one signed with the signing key`. If port49d logs `which no verify key holds`, a list was signed with a key that
it doesn't accept. It goes on with the devices it has.

If you later restore port49-inventory from a backup older than this change, don't add the old key to port49d again. Give the service its new key.
