---
title: What the NetBox and Nautobot sync reads
description: "Which fields port49 reads from NetBox or Nautobot, when you need a custom field, and how to read sites, regions and virtual machines."
---

# What the sync reads

Most networks need no setting here. Add one when your policy needs a field that port49 doesn't read by itself, when a
platform has another name, or when you log in to virtual machines.

The settings go under your source in [`port49-inventory.yaml`](../../reference/config/port49-inventory.md). Restart the service after
a change (with Helm, `helm upgrade` does it). Try a change with
[`port49-inventory sync --dry-run`](../../operate/devices/start-a-sync.md) first.

You change the config on **the inventory server**.

## What comes from where {#custom-fields}

| port49 needs | NetBox | Nautobot | Custom field? |
|---|---|---|---|
| Name | name | name | No |
| Address | primary IP | primary IP | No |
| Platform | platform slug | the platform's network driver, which you set there | No |
| `site`, `role` | site and role slugs | names of the location and the role | No |
| `tenant` | `tenant.slug` | `tenant.name` | No, add it to `map` |
| Region, or the site above a room | [`site.region.top`](#site-region-and-room) | [`location_type.Site`](#site-region-and-room) | No, add it to `map` |
| Anything else your policy uses, such as `pci` | `custom_fields.pci` | `custom_fields.pci` | [**Yes**](#own-field) |
| TLS for one device | [`transport_field`](../../operate/devices/move-to-tls.md#synced-transport) | the same | **Yes**, a text field |
| TACACS+ key | never read | never read | No. Set it in the policy's [`key_groups`](../../reference/config/policy.md#key_groups-match-name). |

If a device connects from another address, such as a loopback, name that interface in
[`addresses.interfaces`](../../reference/config/port49-inventory.md#sync-addresses-interfaces). For a device behind NAT, see
[every case](../../agents/inventory.md#nat).

!!! warning "Nautobot: two rooms with one name are one site to port49"
    If two sites each have a "Room 1", whoever may log in to one may log in to both. Read [the site above the
    room](#site-region-and-room).

## Choose the devices {#filter-devices}

port49 reads devices that are **active** and have the tag **`port49`**.

| To read | Set in `port49-inventory.yaml` |
|---|---|
| active devices with the tag `port49` | nothing |
| active devices with another tag | [`filter: {tags: [your-tag]}`](../../reference/config/port49-inventory.md#sync-filter-tags). Write the tag's slug, or its name in Nautobot. With several tags, a device needs them all. |
| every active device | `filter: {tags: []}` |

!!! warning "A working device without the tag loses its logins"
    Before you change the tag on a running port49, tag every device port49 serves. Then do a dry run. It says how many devices
    would go, and that must be only the ones you mean.

Don't set `has_primary_ip: true`. A device that loses its address would then disappear without an alert.

## Read a field of your own {#own-field}

1. Make the custom field:

    === "NetBox"

        Under **Customization > Custom Fields**, for the object type **device**. Use its **Name** below, not its label.

    === "Nautobot"

        Under **Extensibility > Custom Fields**, for the content type **dcim | device**. Use its **Key** below, not its label.

    Text, numbers and true/false work. Lists and links to other objects don't.

2. Name it in [`map`](../../reference/config/port49-inventory.md#sync-map). Your `map` adds to the built-in one, so write only this line:

    === "NetBox"

        ```yaml title="port49-inventory.yaml"
        sync:
          - name: netbox
            map:
              pci: custom_fields.pci
        ```

    === "Nautobot"

        ```yaml title="port49-inventory.yaml"
        sync:
          - name: nautobot
            map:
              pci: custom_fields.pci
        ```

3. Use it in a [scope](../../operate/policy/roles-scopes-grants.md) of your policy, such as `match: {pci: true}`. Values must match exactly.
   On a device where the field is empty, the scope's `on_missing` decides.

Whoever can edit the field can now change who gets in.

## Platform names {#platform-aliases}

port49 knows `arista_eos`, `cisco_iosxe`, `cisco_nxos` and `juniper_junos`, and common other spellings such as `eos`, `ios-xe`, `nxos` and
`junos`. For IOS XR and SR Linux, use the name in your policy's `platforms:` block. Translate any other name:

```yaml title="port49-inventory.yaml"
sync:
  - name: netbox
    platform_aliases: {cisco_ios: cisco_iosxe}
```

Do this only if every device on that platform runs IOS XE. Without a translation, port49 can't give people their privilege level there.
Reference: [`platform_aliases`](../../reference/config/port49-inventory.md#sync-platform_aliases).

## Site, region and room {#site-region-and-room}

!!! warning "Don't change where `site` comes from on a running port49"
    Your policy still has the old values, so people lose access and devices can get another TACACS+ key. Add the new value under a name of
    its own, as below, and move your scopes to it. [The safe order](../../agents/inventory.md#change-site).

=== "NetBox"

    Add `region: site.region.top` to `map` for the outermost region, or `site.region.path` for the whole path, such as
    `emea/netherlands/amsterdam`. `site.group.top` and `site.group.path` read the site group.

=== "Nautobot"

    Add `main_site: location_type.Site` to `map`. port49 goes up from the device's location to the nearest one of the type `Site`. Use your
    own type's name, with the same capitals.

## Virtual machines {#virtual-machines}

port49 reads virtual firewalls and routers only if you ask. Tag them in NetBox or Nautobot, then add:

```yaml title="port49-inventory.yaml"
sync:
  - name: netbox
    virtual_machines: {}
```

This reads the virtual machines that have the tag `port49`. To use other tags, write `virtual_machines: {filter: {tags: [firewall]}}`.

Each needs a name, a platform and a primary IP, as a device does. Keep ordinary servers out: with many of them, the
[limit on removed devices](../../operate/devices/remove-many.md) no longer protects your network devices. In Nautobot, the tag must allow
virtual machines among its content types. Reference:
[`virtual_machines`](../../reference/config/port49-inventory.md#sync-virtual_machines-filter-tags).

## The token's permissions {#token-permissions}

Give the token's user **view** permission on these for all objects, and nothing else:

| For | NetBox | Nautobot |
|---|---|---|
| Every source | `dcim.device`, `dcim.platform`, `dcim.devicerole`, `dcim.site`, `ipam.ipaddress` | `dcim.device`, `dcim.platform`, `extras.role`, `extras.status`, `dcim.location`, `ipam.ipaddress` |
| Tags | `extras.tag` | `extras.tag` |
| Tenant | `tenancy.tenant` | `tenancy.tenant` |
| Region, site above a room | `dcim.region`, `dcim.sitegroup` | `dcim.locationtype` |
| Other interfaces | `dcim.interface` | `dcim.interface` |
| Virtual machines | `virtualization.virtualmachine` | `virtualization.virtualmachine`, `virtualization.cluster` |
| Their other interfaces | `virtualization.vminterface` | `virtualization.vminterface` |

If one is missing, the sync fails and the log names it. port49 can't notice devices that the token can't see at all, so compare
the number of devices once.

The service uses `HTTPS_PROXY` and `NO_PROXY` if they are set for it.
