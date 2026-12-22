---
title: How port49 uses the inventory
description: Why port49d names a device by its source address, why write access to the inventory is a privilege, and what quarantine means.
---

# How port49 uses the inventory

This page explains why the inventory matters for access. It has no steps. For steps, see [Inventory](../install/devices/index.md).

## A device is named by where it connects from

port49d finds out which device is calling from the connection's source address, looked up in the inventory. It never trusts
anything the device sends. A device that isn't in the list gets no answer at all (`device_unknown`). So the inventory
controls access, as the policy does.

On an RFC 8907 device whose key comes from a shared CIDR or attribute key group, the source address is all port49d has. A
shared key plus inventory write access then lets anyone who can add or move an address use any in-range device's grants from
other hardware. That is why a name pin or TLS is the answer for crown-jewel devices
([Who may write the inventory](../install/devices/index.md#who-may-write-the-inventory)).

## Quarantine {#quarantine}

Some checks need both the policy and the inventory. Examples are a privilege level a platform has no number for, and a
session reply that is longer than the grant allows. A device racked tomorrow with a new platform can fail a check against a
policy that was valid today.

Refusing the whole inventory would block every change for the whole fleet. So port49 **quarantines the device**: the rest
of the fleet moves on, and logins to that device get no answer, so it uses its local login. Quarantine means port49 can't
compute a correct policy for the device. It doesn't mean the device is suspect. What to do when it happens is on
[A device is quarantined](../fix/devices-left-out.md#quarantine).
