---
title: Devices port49 leaves out
description: Why a device is not served, and what to do about devices that are left out, share a name, or are quarantined.
---

# Devices port49 leaves out

Use this page when a device you expect isn't served, or port49-inventory's [log](index.md#read-the-log) says devices are left out or share a name. At the end you
know which devices need a fix and which you can ignore.

## Devices port49 can't serve {#left-out-devices}

port49 finds a device by its address and needs its platform. A device without a platform, or with a name port49 can't print
safely, is left out. A device without an address is kept, but no login on it can work. The service's log has one line for
each reason. It appears once after each restart, and again when the devices change:

```text title="You should see"
source netbox: 500 devices have no address, so port49 can't serve them: pdu-001, pdu-002, pdu-003 and 497 more (port49-inventory sync --show-left-out lists them). Ignore the ones nobody needs to log in to. Give each of the others a primary IP
```

1. To see every device, run [`port49-inventory sync --show-left-out`](../reference/commands/port49-inventory.md#port49-inventory-sync) on the service's host.
2. Ignore the ones nobody logs in to, such as PDUs. To keep them out for good, [tag the devices you serve](../install/devices/what-the-sync-reads.md#filter-devices).
3. Fix the rest: give each a primary IP, a platform, or a name port49 can print.

When a device that port49 served loses its address or is left out, the log names it and the ticket alert
[port49_inventory_served_device_lost](../reference/alerts.md#port49_inventory_served_device_lost) fires.

**Finding a device by ID.** A device whose name can't be printed is shown by its ID: a number in NetBox, such as `ID 1234`, and
a longer one in Nautobot, such as `ID 2f1c7a3e-0000-4000-8000-00000000000a`. To find it, open `dcim/devices/<ID>/` under the
source's `url`. For `ID 7 (virtual machine)`, open `virtualization/virtual-machines/7/` instead. A device from a file
source is shown by its place in the file, counted from 0, such as `#3`.

## Two devices with the same name or address {#duplicates}

port49 tells devices apart by name and address, and who may log in depends on the name. If two devices share one, the sync
publishes nothing, and every device stays as it was. NetBox allows both: the same name in two sites, and the same address in
two VRFs. The log names them in one line:

```text title="You should see"
source netbox: 2 device names are there more than once, so port49 can't tell the devices apart: pdu-1 (ID 12, site dc1; ID 57, site dc2, no address), sw-1 (ID 8, site dc1; ID 31, site dc2). Give each device its own name. ...
```

A longer list is cut. [`port49-inventory sync --show-left-out`](../reference/commands/port49-inventory.md#port49-inventory-sync) on the service's host lists every one. Then:

- **Someone logs in to both.** Rename one, or give it its own address.
    - If your policy names the device you rename, change it there too.
    - If port49 serves that device already, the new name at the old address raises
      [an alert](../reference/alerts.md#port49_inventory_address_moved).
    - For a device on TLS, look at its certificate first. It must have
      [the device's name or address](../install/tls.md#how-a-device-is-identified). If it has only the one you change,
      port49d refuses the device until it has a new certificate.
- **Nobody logs in to one of them.** Keep it out with [`filter.tags`](../install/devices/what-the-sync-reads.md#filter-devices). First tag every
  device that port49 should serve.
- **It is one device in two sources.** Take it out of one.

Devices that share a name and all have no address don't stop the sync. They are left out, and listed like the others above.
As soon as one gets an address, the sync stops until each has its own name.

## A device is quarantined {#quarantine}

What you see: logins to one device get no answer, and the device uses its local login. A mint for it is refused with
`device_quarantined`. port49d's reload line counts them (`inventory reloaded (...): ...; N device(s) quarantined now, M
before; ...`), the log names each device and its cause at start and at every reload that loads, and `port49_devices_quarantined`
is the count in force. [`port49 policy test`](../reference/commands/port49.md#port49-policy-test) ends with `... 0 quarantined, 0 projection refusals`.

Why: the policy and the inventory don't fit for this device. For example its platform has no privilege level the policy
asks for, or a role's reply is above the grant's ceiling, or `enable: auto` is set on a platform whose enable exchange
carries no person's name. The device itself is not suspect.

What to do:

1. Read the cause in port49d's log. It names the device and the check.
2. Make the change the cause names: edit the policy, change the platform set, or correct the device's attribute in NetBox or
   Nautobot.
3. Don't weaken a ceiling just to make the check pass.
4. Run the check on your workstation. You should see `0 quarantined`:

    ```sh title="In your policy repository"
    port49 policy test --policy policy.yaml --inventory inventory.yaml --config port49d.yaml
    ```

    `port49d.yaml` is a copy of the file port49d reads (`/etc/port49/port49d.yaml` with systemd).

    Command reference: [`port49 policy test`](../reference/commands/port49.md#port49-policy-test).
