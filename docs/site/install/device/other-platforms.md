---
title: Other platforms
description: What to expect from a TACACS+ client port49 has not been qualified against, and how the generic adapter serves it.
---

# Other platforms

port49 still serves a device it has no adapter for, as long as the device is in your inventory, so its source address is known. It uses the platform set's **generic adapter**. The generic adapter permits the login and sends no attribute, so the device gets no privilege level. Some devices then refuse the login: SR Linux did. This page says what port49 does. What your device makes of it is not known until you test it.

## What the generic adapter does

- It answers the `shell` service alone, with a permit that carries no `priv-lvl`. A device that asks for another service is refused, and so is the login on a device that needs a privilege level from the server.
- It does not assume the device asks port49 about each command (`supports: [session]`). If the device asks, the policy's command rules answer. If it never asks, they have no effect there.
- It does not know the device's dialect: whether commands end in `<cr>`, whether a denial's message is displayed, which attributes the device treats as privilege. Those defaults come from the generic adapter and are unmeasured for your device.
- It raises an alarm that does not go away until you fix the inventory.

## What you see

| Where | What |
|---|---|
| The decision log | One `generic_platform` record per such device per bundle, at start and at each bundle swap, with the reason `platform_unknown`. It carries no verdict ([decision log](../../reference/decision-log.md)). |
| The start and reload lines, and [`port49 devices check-config`](../../reference/commands/port49.md#port49-devices-check-config) | `platform "arista" (2 devices) is unknown, so port49 sends no privilege level and answers only the shell service. Some logins fail. Did you mean arista_eos? If so, correct the inventory; if not, define it under platforms: in the policy`. With no near name, the line lists the platforms port49 knows. It names no device: the decision log's records do. |
| A metric | `port49_devices_generic_platform` (devices the bundle in force serves with the generic adapter), and `port49_inventory_generic_platform_devices` from the inventory service ([metrics](../../reference/metrics.md)). |
| An alert | [`port49_devices_generic_platform`](../../reference/alerts.md#port49_devices_generic_platform), severity ticket, after 5 minutes. |

Treat a nonzero count as a mapping to fix, not a state to live in: [File or NetBox?](../devices/index.md) says how a platform slug is translated, and `platform_aliases:` maps the slugs your source reports onto the ones port49 knows.

## What to do

1. Check whether the device is one of the [qualified platforms](index.md#qualified-platforms) under another name. If it is, map its slug in the inventory and the count falls to zero.
2. If it is not, keep the true name: a wrong label makes port49 send another vendor's attributes. Define its adapter in your policy file's [`platforms:`](../../reference/config/policy.md#platforms) block, as [Nokia SR Linux](nokia-sr-linux.md) and [Cisco IOS XR](cisco-ios-xr.md) do for `priv-lvl` ([Move to a newer platform set](../../operate/policy/platform-sets.md) says how platform sets and blocks work).

    If the device runs Junos, write `based_on: juniper_junos` in the block. Junos asks for the service `junos-exec`, and a platform defined from nothing accepts only `shell`, so every login would be refused. [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) and [`port49 devices check-config`](../../reference/commands/port49.md#port49-devices-check-config) report this as `junos_logins_refused`. If your policy uses platform set 1.1.0 or newer, read [Junos and the platform set](../../agents/platform-sets-junos.md#junos-from-1-0-0) first: the devices then get other replies.

    If Oxidized backs up the device with [our example script](https://github.com/blanketfish/port49/blob/main/examples/oxidized/README.md#5b-a-platform-of-your-own), tell the script about the new name **before you change the device's platform**. Otherwise the script skips the device, and it isn't backed up. Set `OXIDIZED_MODELS` in the cron job's environment, with the platform's name and the Oxidized model. This one is for a platform named `junos_trial`:

    ```text title="Where your agent runs"
    OXIDIZED_MODELS="junos_trial=junos"
    ```

    The name is the one port49 has for the device: from NetBox the platform's slug, from Nautobot its network driver (after any [`platform_aliases`](../../reference/config/port49-inventory.md#sync-platform_aliases)).

    The run names each device it skips in one line on stderr. When it ends, its last line says how many it skipped (other lines may name more). It then exits 1.
3. Test a login and a denied command on the device before you rely on the policy, and read the device's own AAA debug if a login is refused.
4. If you can measure the device, [qualification](https://github.com/blanketfish/port49/blob/main/docs/qualification.md) says how to add it to the list.

!!! warning "Unmeasured: an unqualified device"
    What port49 does for a device that is not on the qualified list is unknown until someone runs it. The generic adapter can't tell you three things. Does the device's TACACS+ client honor single-connect? Does it fall to its local method when port49 answers ERROR? Does it send command authorization at all?

## Lab evidence

--8<-- "docs/site/_snippets/evidence/other-platforms.md"
