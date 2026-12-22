---
title: How port49 uses the inventory
description: Why port49d names a device by its source address, why write access to the inventory is a privilege, and what quarantine means.
---

# How port49 uses the inventory

This page explains why the inventory matters for access. It has no steps. For steps, see [Inventory](../admin/inventory.md).

## A device is named by where it connects from

port49d finds out which device is calling from the connection's source address, looked up in the inventory. It never trusts
anything the device sends. A device that isn't in the list gets no answer at all (`device_unknown`). So the inventory
controls access, as the policy does.

On an RFC 8907 device whose key comes from a shared CIDR or attribute key group, the source address is all port49d has. A
shared key plus inventory write access then lets anyone who can add or move an address use any in-range device's grants from
other hardware. That is why a name pin or TLS is the answer for crown-jewel devices
([Who may write the inventory](../admin/inventory.md#who-may-write-the-inventory)).

## Quarantine {#quarantine}

Some checks need both the policy and the inventory: a privilege level a platform can't number, a session reply or role
above the grant's ceiling, and `enable: auto` on a platform whose enable exchange carries no principal. A device racked
tomorrow with a new platform can fail them against a policy that was valid today.

Refusing the whole bundle would block every inventory change fleet-wide. So port49 **quarantines the device**: it is
published with `admission: quarantined` and the reason, and the rest of the fleet moves on.

- A mint for the device is refused (`device_quarantined`), and its connection is closed without a reply, as for
  `device_unknown`. The device then uses its local login, so break-glass works ([device pages](../admin/devices/index.md)).
- port49d's reload line counts them (`inventory reloaded (...): ...; N device(s) quarantined now, M before; ...`), and
  each is logged with its cause at start and at every reload that loads. `port49_devices_quarantined` is the count in
  force. [`port49 policy test`](../reference/commands.md#port49-policy-test) ends with `... 0 quarantined, 0 projection refusals`.

Quarantine means port49 can't compute a correct policy for the device. It doesn't mean the device is suspect. The way out
is the change the cause names: a policy edit, an adapter or platform-set change, or a corrected attribute in the source.
Don't weaken a ceiling to make the check pass.
