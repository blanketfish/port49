---
title: Rotate the inventory signing key
description: Give port49-inventory a new signing key, while port49d and the broker accept both until the switch is done.
---

# Rotate the inventory signing key {#the-inventory-services-signing-key}

This page is for you only if you run port49-inventory, which reads your devices from NetBox or Nautobot. It signs each device list, and port49d
and the broker take only lists signed with a key they know. At the end it signs with a new key, and only that one is accepted. Logins go on.

!!! warning "If the key leaked"
    Whoever has it can give port49 a false device list. Don't use the steps below: they accept the old key for a while. Follow
    [Make a new signing key](../../troubleshoot/inventory-key.md#new-signing-key), the way for a key that leaked.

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
