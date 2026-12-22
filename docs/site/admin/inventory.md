---
title: Inventory
description: Telling port49 which devices exist, from NetBox, Nautobot or a file, and who may change that list.
---

# Inventory

The inventory is the list of your devices: each one's name, platform, the addresses it connects from, and the
attributes your policy can match, such as `site`. This page helps you choose where the list comes from and who may edit it.

A device that isn't in the list gets no answer at all (`device_unknown`), so the inventory controls access, as the policy
does. [How port49 uses the inventory](../how-it-works/the-inventory.md) explains why. The policy is a separate file
([Policy](policy.md)).

port49 supports NetBox 4.x and Nautobot 2.x and 3.x.

## Where should the list come from?

| Your situation | Use | Start here |
|---|---|---|
| NetBox or Nautobot holds your devices | The inventory service, which reads them | [Devices from NetBox or Nautobot](inventory-netbox.md) |
| A lab, a small fleet, or CI | One YAML file | [Devices in a file](inventory-file.md) |

Both need a policy. port49d takes exactly one of them: `inventory_file`, or `inventory.service` with no `inventory_file`. Naming both is refused at start. The
[inventory service](inventory-service.md) page says what the service does and how to start a sync.

## Pages

| I want to | Page |
|---|---|
| Read my devices from NetBox or Nautobot | [Devices from NetBox or Nautobot](inventory-netbox.md) |
| Know which settings need a custom field | [Settings that need a custom field](inventory-fields.md) |
| Use the site above a room, or a NetBox region | [Site, region and room](inventory-site-region.md) |
| Log in to virtual firewalls and routers | [Virtual machines](inventory-virtual-machines.md) |
| Move devices from a shared key to TLS | [Moving synced devices to TLS](inventory-tls.md) |
| Put devices in a file | [Devices in a file](inventory-file.md) |
| Start a sync, or see what the service does | [The inventory service](inventory-service.md) |
| Fix a sync that fails or a device that is missing | [When a sync fails](inventory-sync-problems.md), [Devices port49 leaves out](inventory-left-out.md) |
| Remove many devices at once | [Large removals](inventory-removals.md) |
| Let through a changed key, transport or address | [Held changes](inventory-held-changes.md) |

## Who may write the inventory

!!! warning "Inventory write access is a privilege"
    Write access to the inventory, or to the source of truth behind it (NetBox, Nautobot), grants access. Scopes match on
    device attributes and names, and a record can pin a key.

    Whoever can edit those moves a device into or out of a scope with no policy change. Give write access only to people you
    would let change the policy. [Trust domains](../concepts/trust-domains.md) explains how this reaches each kind of grant.

To limit the risk:

- **Pin crown-jewel devices to their own key.** Use `transport: tls` ([TLS](../operate/tls.md)), or pin the device with a
  policy key group that matches its name (`match: {name: leaf1}`). A name pin outranks every CIDR and attribute group, and no
  attribute or address edit lifts it. Set it in the policy, not in the inventory record's `key_ref`, which the same writers
  can change.
    - Why: on an RFC 8907 device whose key comes from a shared CIDR or attribute key group, port49d names the connection by
      its source address alone. A shared key plus inventory write access then lets anyone who can add or move an address
      use any in-range device's grants from other hardware.
- **Give a connector's token view permission only,** and only on what the source uses
  ([the list](inventory-netbox.md#token-permissions)). A webhook's secret lets its holder trigger a sync and nothing else.
- **Watch the alerts.** An edit that gives a known device another key, platform or address, or puts it in a scope that
  gives access, opens a ticket:
  [port49_inventory_privilege_changes](../reference/alerts.md#port49_inventory_privilege_changes).
    - A new device opens none, unless another device had its address in the last 30 days.
    - So replacing a switch under a new name at its old address opens one: it may be the old switch, renamed.
    - A device removed and added again within 30 days is compared with its old record.
- **Review [`port49 inventory diff`](../reference/commands.md#port49-inventory-diff) for every change.** It shows scope changes and added addresses. An address that moves
  between devices pages as `port49_inventory_address_moved`.
- **Keep the file private.** port49d refuses `inventory_file`, at start and at every reload, if anyone but its own user
  or root could have written the file or its directory.

??? info "Edits that arrive with a restart"
    A restart is compared with the bundle that process last had in force. It is kept beside the accounting spool, or in
    [`broker.state_dir`](../reference/config/port49d.md#broker-state_dir). So an edit that arrives with `systemctl restart` or a new pod pages too.

    - A process's first start has nothing to compare with.
    - A restore from backup brings an older copy back, so the first start after it reports the changes since the backup again.
    - A baseline copied from another install reports that fleet's differences, so don't copy one.

## Verifying a change before it lands

[`port49 policy test --policy FILE --inventory FILE`](../reference/commands.md#port49-policy-test) reports quarantines and refusals. The rest is in
[Policy review](policy-review.md). [`port49 inventory export --service URL ... --verify-key FILE`](../reference/commands.md#port49-inventory-export) writes a verified copy of
the published bundle. Without `--from` it accepts an older genuine bundle, so read the header's sequence first.

## A device that port49 quarantines

If a device is quarantined, a login to it gets no answer and the device uses its local login. The cause is a mismatch
between the policy and the inventory, and the fix is the change the log names. [Why this happens](../how-it-works/the-inventory.md#quarantine).
