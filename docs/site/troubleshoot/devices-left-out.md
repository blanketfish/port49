---
title: Devices port49 leaves out
description: What to do when a device from NetBox or Nautobot isn't in port49, shares a name or address, or is quarantined.
---

# Devices port49 leaves out

A device you expect isn't in port49, or gets no answer. The service's [log](index.md#read-the-log) says which of these it is.

| The log says | Go to |
|---|---|
| devices `have no address`, no platform, or a name port49 can't use | [A device lacks something](#left-out-devices) |
| names or addresses `are there more than once` | [Two devices with one name or address](#duplicates) |
| `quarantined`, in port49d's log | [A device is quarantined](#quarantine) |
| nothing about the device | It isn't active in NetBox or Nautobot, or it lacks [your tag](../install/devices/what-the-sync-reads.md#filter-devices) |

Run the commands on **your computer**.

## A device lacks something {#left-out-devices}

port49 picks up a device when it is **active**, has the tag **`port49`**, a **primary IP**, a **platform** port49 knows, and a **name** of its own with no spaces
or accents.

1. List the devices with [`port49-inventory sync --show-left-out`](../operate/devices/start-a-sync.md).
2. Give each one that people log in to what it lacks: a primary IP, a platform, or a name without spaces and accents.
3. Ignore the others, such as PDUs. To keep them out for good, [choose devices by tag](../install/devices/what-the-sync-reads.md#filter-devices).

A device with an unusable name is shown by its ID, such as `ID 1234`. Open `/dcim/devices/1234/` in NetBox or Nautobot, or for a virtual machine
`/virtualization/virtual-machines/1234/`.

If a device that port49 already served loses its address,
[an alert](../reference/alerts.md#port49_inventory_served_device_lost) opens a ticket.

## Two devices with one name or address {#duplicates}

port49 tells devices apart by name and address. If two share one, the whole sync stops, and every device stays as it was. NetBox allows it, for
example with the same name in two sites, so port49 has to ask you:

- **People log in to both:** give one another name or address. Do it as in [Rename a device](../operate/devices/change.md#rename-a-device), so that it
  keeps its key and its certificate.
- **Nobody logs in to one of them:** keep it out [by tag](../install/devices/what-the-sync-reads.md#filter-devices). Tag every device port49 serves first.
- **It is one device in two sources:** take it out of one.

`--show-left-out` lists all of them if the log cuts the list.

## A device is quarantined {#quarantine}

port49d doesn't answer the device, so it uses its local accounts, and people get `device_quarantined`. Nothing is wrong with the device itself. Your
policy asks for something this device can't have, such as a privilege level its platform doesn't know.

1. Find the cause in port49d's [log](index.md#read-the-log). It names the device and the check.
2. Correct what it names: the policy, or the device's platform in NetBox, Nautobot or your file.

    !!! warning "Don't raise a grant's ceiling only to get rid of this"
        People could then get more rights on every device of that grant.

3. Check it. The last line must say `0 quarantined`:

    ```sh title="On your computer, in your policy folder"
    port49 policy test --policy policy.yaml --inventory inventory.yaml --config port49d.yaml
    ```

4. [Put the policy in place](../operate/policy/put-in-place.md).

Reference: [`port49 policy test`](../reference/commands/port49.md#port49-policy-test),
[`port49-inventory sync`](../reference/commands/port49-inventory.md#port49-inventory-sync).
