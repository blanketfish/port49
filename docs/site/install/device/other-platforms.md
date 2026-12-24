---
title: Other platforms
description: What to expect from a TACACS+ client port49 has not been qualified against, and how the generic adapter serves it.
---

# Other platforms

port49 answers any device in your inventory, also one of a platform it doesn't know. It then sends the least it can, and some of those
devices refuse the login. This page gets such a device to work, or shows you that it doesn't.

We have tested none of this on a platform outside [the list](index.md). Keep a way in that doesn't need port49 until you have.

## What port49 does for an unknown platform

- It permits the login but sends no privilege level. SR Linux refused every login for that reason. IOS XR let people in and refused every
  command.
- It answers only the TACACS+ service `shell`. A device that asks for another service is refused.
- If the device asks about each command, your policy's command rules count. If it doesn't ask, they do nothing.

You notice it here:

- [`port49 devices check-config`](../../reference/commands/port49.md#port49-devices-check-config) and port49d's log at each start and reload
  say `platform "..." (2 devices) is unknown`, and name the platform you may have meant.
- The [`port49_devices_generic_platform`](../../reference/alerts.md#port49_devices_generic_platform) alert opens a ticket after 5 minutes.
- The [decision log](../../reference/decision-log.md) has one `generic_platform` record for each such device.

## Make it known

1. **Is it a platform from the list under another name?** Then correct the name in your inventory file, or map it with
   [`platform_aliases`](../devices/what-the-sync-reads.md#platform-aliases) if the devices come from NetBox or Nautobot. You are done, and
   its setup page applies.
2. **If it isn't, keep its true name.** With a wrong one, port49 sends it another vendor's attributes. Describe the platform in your policy
   under [`platforms:`](../../reference/config/policy.md#platforms). [Nokia SR Linux](nokia-sr-linux.md#policy-block) has an example.
    - If it runs Junos, write `based_on: juniper_junos` in the block, or every login is refused. Then check for
      [replies over 255 bytes](juniper-junos.md#junos-reply-size).
    - If Oxidized backs it up with our example script,
      [tell the script the new name first](https://github.com/blanketfish/port49/blob/main/examples/oxidized/README.md#5b-a-platform-of-your-own).
      Otherwise the backup skips the device.
3. Configure TACACS+ on one device that nobody depends on, with a second session open. Follow the order the platform pages share:
   break-glass account first, command authorization last, and the device out of the inventory until the end.
4. Test before you rely on it:
    - a login, and a command your policy denies
    - break-glass while port49d answers, and while it is stopped

    If a login is refused, read port49's log and the device's own AAA debug output.

If it works, you can [help add it to the list](https://github.com/blanketfish/port49/blob/main/docs/qualification.md).

Next: [Set up admin access](../admin-access.md).
