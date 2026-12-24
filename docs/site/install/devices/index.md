---
title: Tell port49 about your devices
description: Telling port49 which devices exist, from NetBox, Nautobot or a file, and who may change that list.
---

# File or NetBox?

The inventory is the list of your devices: each one's name, platform, the addresses it connects from, and the
attributes your policy can match, such as `site`. This page helps you choose where the list comes from and who may edit it.

A device that isn't in the list gets no answer at all (`device_unknown`), so the inventory controls access, as the policy
does. [How port49 uses the inventory](../../start/background/identities.md#how-port49-uses-the-inventory) explains why. The policy is a separate file
([Roles, scopes and grants](../../operate/policy/roles-scopes-grants.md)).

port49 supports NetBox 4.x and Nautobot 2.x and 3.x.

## Where should the list come from?

| Your situation | Use | Start here |
|---|---|---|
| NetBox or Nautobot holds your devices | The inventory service, which reads them | [From NetBox or Nautobot](netbox-nautobot.md) |
| A lab, a small fleet, or CI | One YAML file | [Devices from a file](file.md) |

Both need a policy. port49d takes exactly one of them: `inventory_file`, or `inventory.service` with no `inventory_file`. Naming both is refused at start. The
[inventory service](../../operate/devices/start-a-sync.md) page says what the service does and how to start a sync.

## Pages

| I want to | Page |
|---|---|
| Read my devices from NetBox or Nautobot | [From NetBox or Nautobot](netbox-nautobot.md) |
| Choose which NetBox devices the sync reads | [Choose what is read](what-the-sync-reads.md#choose-what-is-read) |
| Know which settings need a custom field | [What the sync reads](what-the-sync-reads.md) |
| Use the site above a room, or a NetBox region | [Site, region and room](what-the-sync-reads.md#site-region-and-room) |
| Log in to virtual firewalls and routers | [Virtual machines](what-the-sync-reads.md#virtual-machines) |
| Move devices from a shared key to TLS | [Move devices from NetBox or Nautobot to TLS](../../operate/devices/move-to-tls.md#synced-transport) |
| Put devices in a file | [Devices from a file](file.md) |
| Start a sync, or see what the service does | [Start a sync by hand](../../operate/devices/start-a-sync.md) |
| Fix a sync that fails or a device that is missing | [A sync fails](../../fix/sync-fails.md), [Devices port49 leaves out](../../fix/devices-left-out.md) |
| Remove many devices at once | [Remove many devices](../../operate/devices/remove-many.md) |
| Let through a changed key, transport or address | [A sync is held or refused](../../operate/devices/held-changes.md) |

## Keep a device out until you set it up {#set-up-later}

A device that is in the inventory is answered by port49d as soon as it asks. A device you are about to set up asks while you paste its
configuration, and port49d then refuses break-glass in the middle of the paste. So a device stays out of the inventory until the step of its
[device page](../device/index.md) that adds it.

- **A file:** leave `devices:` empty. The shipped file is empty. For the first policy's tests, write the two devices into a test copy of the file.
- **NetBox or Nautobot:** make a tag, and name it in
  [`filter.tags`](../../reference/config/port49-inventory.md#sync-filter-tags) ([how](what-the-sync-reads.md#filter-devices)). Give the tag to a device at its page's
  [adding step](../device/index.md#add-to-the-inventory). A device without the tag stays out. On a new install, port49d and the broker keep reading
  `inventory_file` until your first device has its tag ([From NetBox or Nautobot](netbox-nautobot.md#point-at-service)).

## Who may write the inventory

!!! warning "Inventory write access is a privilege"
    Write access to the inventory, or to the source of truth behind it (NetBox, Nautobot), grants access. Scopes match on
    device attributes and names. Whoever edits those moves a device into or out of a scope with no policy change. Give write
    access only to people you would let change the policy.

To limit the risk:

1. [Protect your most important devices](../../operate/devices/protect.md) with a key of their own.
2. Give the connector's token **view** permission only, and only on what the source uses
   ([the list](what-the-sync-reads.md#token-permissions)). A webhook's secret lets its holder trigger a sync and nothing else.
3. Watch the alerts. An edit that gives a known device another key, platform or address, or puts it in a scope that gives
   access, opens a ticket
   ([`port49_inventory_privilege_changes`](../../reference/alerts.md#port49_inventory_privilege_changes)). An address that moves
   between devices pages (`port49_inventory_address_moved`).
4. Review `port49 inventory diff` for every change ([Add, change or remove a device](../../operate/devices/change.md)).
5. Keep the file private. port49d refuses `inventory_file`, at start and at every reload, if anyone but its own user or root
   could have written the file or its directory.

[Trust domains](../../start/background/identities.md#trust-domains) explains how this reaches each kind of grant.

??? info "More about the alerts"
    A new device opens no ticket, unless another device had its address in the last 30 days. So replacing a switch under a
    new name at its old address opens one: it may be the old switch, renamed. A device removed and added again within 30 days
    is compared with its old record.

    An edit that arrives with a restart is compared with the bundle that process last had in force (kept beside the
    accounting spool, or in `broker.state_dir`). A process's first start has nothing to compare with. A restore from backup
    brings an older copy back, so the first start after it reports the changes since the backup again. A baseline copied from
    another install reports that fleet's differences, so don't copy one.

If a device is quarantined (it gets no answer and uses its local login), see
[what quarantine means](../../start/background/identities.md#quarantine).
