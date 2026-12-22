---
title: Settings that need a custom field
description: Which port49 settings come from NetBox or Nautobot as they are, and which need a custom field you add yourself.
---

# Settings that need a custom field {#custom-fields}

Most fleets need no custom field. This page says which settings do, and shows how to read a tenant or a field of your own.
At the end you know what to add in NetBox or Nautobot, if anything.

You need a custom field in only two cases:

- Your policy matches on something port49 can't read from a built-in field, such as `pci` or a rack.
- You move devices from a shared key to TLS one by one.

## The table

The name, address, platform, site, role and tenant need none. On NetBox the region and site group need none, and on
Nautobot the site above a room needs none. The same holds for virtual machines.

| What port49 needs | Where it comes from | Custom field? |
|---|---|---|
| Name | The device's name | No |
| Address | The primary IP. Set [`addresses.interfaces`](../../reference/config/port49-inventory.md#sync-addresses-interfaces) if devices connect from another interface, such as a loopback. | No |
| Platform | NetBox: the platform's slug. Nautobot: the platform's network driver. | No. In Nautobot, set the network driver on each platform. If your platform names have no spaces, you can map `platform: platform.name` instead. Use [`platform_aliases`](../../reference/config/port49-inventory.md#sync-platform_aliases) if your name differs from port49's. |
| `site` and `role`, for policy scopes | NetBox: the site and role slugs. Nautobot: the role's name, and the name of the location the device is in, not its parent. | No |
| The site above a room or a building (Nautobot) | The nearest location of a type you name, with `location_type.Site` in [`map`](../../reference/config/port49-inventory.md#sync-map) ([how](site-region-room.md#site-above-a-room)) | No |
| The tenant | NetBox: `tenant.slug` in `map`. Nautobot: `tenant.name` ([how](#tenant)) | No |
| NetBox's region or site group | The outermost one or the whole path, with `site.region.top`, `site.region.path`, `site.group.top` or `site.group.path` in `map` ([how](site-region-room.md#region)). Nautobot has none: use `location_type.<type>` or a custom field. | No |
| Anything else a policy scope matches, such as `pci` | A custom field you name in `map` ([how](#own-field)) | **Yes** |
| Shared key | Never from the source. Set it in the policy's `key_groups:`, by address range, attribute or device name. | No |
| TLS instead of a shared key | `transport: tls` on the source, or a field you name in [`transport_field`](../../reference/config/port49-inventory.md#sync-transport_field) ([how](../../operate/devices/move-synced-to-tls.md)) | No, or one text field if you move over gradually |

!!! warning "Nautobot: two locations with the same name are one `site`"
    If two sites each have a location named "Room 1", devices in both get `site: Room 1`. A scope for that `site` then
    gives access to both rooms. [Read the site above the room](site-region-room.md#site-above-a-room) instead, or give
    each room its own name.

Custom fields decide access here, so limit who can edit them
([Who may write the inventory](index.md#who-may-write-the-inventory)).

## The tenant {#tenant}

1. In the source in `port49-inventory.yaml`, add the tenant to [`map`](../../reference/config/port49-inventory.md#sync-map), beside `url`. A `map` replaces the built-in one, so
   name the others too:

    ```yaml title="port49-inventory.yaml"
    sync:
      - name: netbox
        type: netbox              # or nautobot
        url: https://netbox.example.com
        ca_file: /etc/port49-inventory/source-ca.pem
        token_secret_ref: file:/etc/port49-inventory/source-token
        map:
          platform: platform.slug   # Nautobot: platform.network_driver
          site: site.slug           # Nautobot: location.name
          role: role.slug           # Nautobot: role.name
          tenant: tenant.slug       # Nautobot: tenant.name
    ```

    The keys that matter:

    - [`map`](../../reference/config/port49-inventory.md#sync-map): which source field becomes which attribute; it replaces the built-in one

2. Restart port49-inventory.
3. Match it in a policy scope:

    ```yaml title="policy.yaml"
    scopes:
      - name: blue_devices
        match: {tenant: blue}
        on_missing: exclude
    ```

    The keys that matter:

    - [`match`](../../reference/config/policy.md#scopes-match): which devices the scope selects
    - [`on_missing`](../../reference/config/policy.md#scopes-on_missing): what to do with a device that has no tenant

A device without a tenant is not in this scope. The token must be allowed to view tenants
([permissions](what-is-read.md#token-permissions)).

## A field of your own {#own-field}

1. In NetBox or Nautobot, make a custom field on devices. It can be text, a number or true/false.
2. Add its key to the source's [`map`](../../reference/config/port49-inventory.md#sync-map). The `map` must have `platform`, and `site` and `role` too if your policy uses them:

    ```yaml title="port49-inventory.yaml"
    sync:
      - name: netbox
        type: netbox              # or nautobot
        url: https://netbox.example.com
        ca_file: /etc/port49-inventory/source-ca.pem
        token_secret_ref: file:/etc/port49-inventory/source-token
        map:
          platform: platform.slug   # Nautobot: platform.network_driver
          site: site.slug           # Nautobot: location.name
          role: role.slug           # Nautobot: role.name
          pci: custom_fields.pci
    ```

    The keys that matter:

    - [`map`](../../reference/config/port49-inventory.md#sync-map): adds the custom field `pci` as an attribute

3. Restart the service. A policy scope can now match `pci`.

Rules for the field:

- Use the field's key, not its label. NetBox calls the key "Name", and Nautobot calls it "Key". If no device has a field with
  that key, the log says so once, and the attribute is never set:

    ```text title="You should see"
    no device has a custom field pcl, so the attribute pci is never set there. Compare map.pci in port49-inventory.yaml with the
    field's Key in Nautobot, which is not its label, and check that the field is for devices
    ```

- Values must match exactly, including upper and lower case. For a true/false field, write `pci: true` or `pci: false` in
  the policy.
- Fields that hold a list or link to another record don't work.
- If the field is empty on a device, the attribute is unset there, and the scope's `on_missing:` decides
  ([Policy](../../operate/policy/index.md)).

## When your platform names differ {#platform-aliases}

If your names differ from port49's, translate them. For example, your IOS XE devices have the platform `cisco_ios`,
which port49 doesn't take for IOS XE:

```yaml title="port49-inventory.yaml"
sync:
  - name: netbox
    type: netbox              # or nautobot
    url: https://netbox.example.com
    ca_file: /etc/port49-inventory/source-ca.pem
    token_secret_ref: file:/etc/port49-inventory/source-token
    platform_aliases:
      cisco_ios: cisco_iosxe
```

The keys that matter:

- [`platform_aliases`](../../reference/config/port49-inventory.md#sync-platform_aliases): your platform name on the left, port49's on the right

Do this only if every device on that platform runs IOS XE. If some run classic IOS, give the IOS XE devices their own
platform in NetBox or Nautobot instead. Without the translation, port49 sends those devices no privilege level, and a scope
that matches `cisco_iosxe` leaves them out.

Restart the service after you change its configuration.
