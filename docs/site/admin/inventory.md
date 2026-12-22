---
title: Inventory
description: Telling port49 which devices exist, from NetBox, Nautobot or a file, and who may change that list.
---

# Inventory

The inventory is the list of your devices: each one's name, platform, the addresses it connects from, and the
attributes your policy can match, such as `site`. This page helps you choose where the list comes from and who may edit it.

port49d finds out which device is calling from the connection's source address, looked up in the inventory. It never trusts
anything the device sends. A device that isn't in the list gets no answer at all (`device_unknown`). So the inventory
controls access, as the policy does. The policy is a separate file ([Policy](policy.md)).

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

## Quarantine

Some checks need both the policy and the inventory: a privilege level a platform can't number, a session reply or role
above the grant's ceiling, and `enable: auto` on a platform whose enable exchange carries no principal. A device racked
tomorrow with a new platform can fail them against a policy that was valid today.

Refusing the whole bundle would block every inventory change fleet-wide. So port49 **quarantines the device**: it is
published with `admission: quarantined` and the reason, and the rest of the fleet moves on.

- A mint for the device is refused (`device_quarantined`), and its connection is closed without a reply, as for
  `device_unknown`. The device then uses its local login, so break-glass works ([device pages](devices/index.md)).
- port49d's reload line counts them (`inventory reloaded (...): ...; N device(s) quarantined now, M before; ...`), and
  each is logged with its cause at start and at every reload that loads. `port49_devices_quarantined` is the count in
  force. [`port49 policy test`](../reference/commands.md#port49-policy-test) ends with `... 0 quarantined, 0 projection refusals`.

Quarantine means port49 can't compute a correct policy for the device. It doesn't mean the device is suspect. The way out
is the change the cause names: a policy edit, an adapter or platform-set change, or a corrected attribute in the source.
Don't weaken a ceiling to make the check pass.

## Moved sections

These headings used to be on this page. Links to them still work.

<a id="two-ways-to-supply-it"></a>
<a id="the-inventory-file"></a>
<a id="the-inventory-service"></a>

- <a id="who-may-sync"></a>Who may start a sync: [The inventory service](inventory-service.md#who-may-sync)
- <a id="when-a-sync-fails"></a>When a source fails: [When a sync fails](inventory-sync-problems.md#when-a-sync-fails)
- <a id="token-permissions"></a>The token's permissions: [Devices from NetBox or Nautobot](inventory-netbox.md#token-permissions)
- <a id="left-out-devices"></a>Devices port49 can't serve: [Devices port49 leaves out](inventory-left-out.md#left-out-devices)
- <a id="filter-devices"></a>Keeping PDUs out: [Devices from NetBox or Nautobot](inventory-netbox.md#filter-devices)
- <a id="duplicates"></a>Two devices with one name or address: [Devices port49 leaves out](inventory-left-out.md#duplicates)
- <a id="custom-fields"></a>Do I need a custom field: [Settings that need a custom field](inventory-fields.md#custom-fields)
- <a id="own-field"></a>A field of your own: [Settings that need a custom field](inventory-fields.md#own-field)
- <a id="tenant"></a>The tenant: [Settings that need a custom field](inventory-fields.md#tenant)
- <a id="site-above-a-room"></a>The site above a room: [Site, region and room](inventory-site-region.md#site-above-a-room)
- <a id="region"></a>The region and site group: [Site, region and room](inventory-site-region.md#region)
- <a id="virtual-machines"></a>Virtual machines: [Virtual machines](inventory-virtual-machines.md#virtual-machines)
- <a id="synced-transport"></a>TLS for synced devices: [Moving synced devices to TLS](inventory-tls.md#synced-transport)
- <a id="move-one-device"></a>Move one device: [Moving synced devices to TLS](inventory-tls.md#move-one-device)
- <a id="transport-field-values"></a>What port49 does with the field: [Moving synced devices to TLS](inventory-tls.md#transport-field-values)
- <a id="the-removal-bound-max_removed_percent"></a><a id="nobody-can-log-in"></a><a id="a-deliberate-large-removal"></a>The removal limit and large removals: [Large removals](inventory-removals.md)
- <a id="held-changes"></a>Held changes: [Held changes](inventory-held-changes.md#held-changes)
- <a id="changed-keys"></a>Changed keys and addresses in port49d: [Held changes](inventory-held-changes.md#changed-keys)
- <a id="missing-after-lost-state"></a>Devices missing after lost state: [Held changes](inventory-held-changes.md#missing-after-lost-state)
