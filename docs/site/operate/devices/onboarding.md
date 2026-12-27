---
title: Recommended onboarding for NetBox and Nautobot
description: Add a new device to NetBox or Nautobot, configure it, and let port49 take over its logins within half a minute.
---

# Recommended onboarding for NetBox and Nautobot

Add new devices in this order, by hand or in an onboarding pipeline. The tag comes last: from then on port49 answers the device's logins, and its local
account is refused.

## Set up once

- [Devices come from NetBox or Nautobot](../../install/devices/netbox-nautobot.md).
- [A webhook](start-a-sync.md#webhook), so port49 knows about a new device within half a minute. Without one it can take ten minutes, or you
  [start a sync](start-a-sync.md) at the end of each batch.
- The new device's network is in [`key_groups`](../../reference/config/policy.md#key_groups) in the policy. Otherwise port49 has no TACACS+ key for it.

## For each device

1. In **NetBox** or **Nautobot**, create the device with its name, platform and primary IP. **Leave out the tag `port49`.** port49 doesn't know the device yet.
2. On **the device**, log in with a local account and do all of its setup. Put the port49 lines from its [setup page](../../install/device/index.md) in last, and
   save the config.
3. In **NetBox** or **Nautobot**, set the device to active and add the tag `port49`. NetBox or Nautobot tells port49.
4. On **your computer**, check that port49 has it. In a pipeline, try again every few seconds, for at least a minute:

    ```sh title="On your computer"
    port49 explain --device <device>
    ```

    [`port49 explain`](../../reference/commands/port49.md#port49-explain) names the grant that lets you in.
5. Log in through port49 with [`port49 ssh`](../../reference/commands/port49.md#port49-ssh), and check that you may do what you should:

    ```sh title="On your computer"
    port49 ssh <device>
    ```

Several devices at once are fine. port49 reads the whole list at most once in 30 seconds, and a sync picks up everything that changed.

**It isn't there after a minute?** The device has no platform or no primary IP, or the sync failed.
[A device is left out](../../troubleshoot/devices-left-out.md) shows how to find out.

## Take a device back out

In **NetBox** or **Nautobot**, take the tag off. After the next sync its local account works again, because port49d no longer answers it.

!!! warning "With fewer than 10 devices, port49 doesn't remove one by itself"
    One device is then more than 10% of the list, and port49 keeps the whole old list. New devices don't get in either, until you put the tag back or
    [allow the removal](remove-many.md). The last device can't be removed at all.
