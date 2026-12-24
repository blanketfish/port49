---
title: Site, region and room
description: Read the site above a room on Nautobot, or the region and site group on NetBox, instead of the default location.
---

# Site, region and room

Use this page when the default `site` isn't what your policy means. On Nautobot, devices in rooms get the room's name
as `site`. On NetBox you may want the region or site group. At the end a scope can match the value you chose.

## The site above a room (Nautobot) {#site-above-a-room}

By default `site` is the location the device is in. If your devices are in rooms or buildings, name the type of location
you want as the site.

1. In `port49-inventory.yaml`, add a [`map`](../../reference/config/port49-inventory.md#sync-map) to the source, beside `url`. A `map` replaces the built-in one, so name
   `platform`, `site` and `role` too:

    ```yaml title="port49-inventory.yaml"
    sync:
      - name: netbox
        type: netbox              # or nautobot
        url: https://netbox.example.com
        ca_file: /etc/port49-inventory/source-ca.pem
        token_secret_ref: file:/etc/port49-inventory/source-token
        map:
          platform: platform.network_driver
          site: location_type.Site
          role: role.name
    ```

    The keys that matter:

    - [`map`](../../reference/config/port49-inventory.md#sync-map): which source field becomes `site`; `location_type.Site` is the nearest location of that type

2. Give the token two more permissions: every location, and the location types
   ([permissions](what-is-read.md#token-permissions)).
3. Restart port49-inventory.

port49 starts at the device's own location and goes up to the nearest one of the type `Site`. Use the type's name as
Nautobot shows it, with the same upper and lower case.

| The device is in | `site: location.name` (default) | `site: location_type.Site` |
|---|---|---|
| `Room 1`, in `Building A`, in the site `dc1` | `Room 1` | `dc1` |
| `Room 1`, in `Building B`, in the site `dc2` | `Room 1`: **the same site as the line above** | `dc2` |
| the site `dc1` itself | `dc1` | `dc1` |
| the region `emea` | `emea` | not set |

A policy scope can then name the real site:

```yaml title="policy.yaml"
scopes:
  - name: dc1_switches
    match: {site: dc1}
    on_missing: exclude
```

The keys that matter:

- [`match`](../../reference/config/policy.md#scopes-match): selects the devices by the real site
- [`on_missing`](../../reference/config/policy.md#scopes-on_missing): what to do with a device that has no site

- The last device in the table has no site above it. The log names such devices, and the scope's `on_missing:` decides
  about them ([Policy](../../operate/policy/rules.md#on_missing)).
- If Nautobot has no type of that name, the sync fails, and the log lists the types there are.
- Two sites with the same name are still one `site`.

### On a running system, don't change `site` first

Scopes and key groups that match the old values stop matching. People lose access, a deny on such a scope no longer
holds, and devices can get another shared key, so their logins fail. Do this instead:

1. Add the new value under another name, such as `main_site: location_type.Site`, and **keep `site` as it is**. Restart
   port49-inventory.
2. Run [`port49-inventory sync`](../../operate/devices/inventory-service.md#who-may-sync), and wait until every port49d uses the inventory it
   names ([`port49_inventory_bundle_sequence`](../../reference/metrics.md)). If the policy changes before that, its scopes
   match no device. Then save the inventory with
   [`port49 inventory export --service URL ... --verify-key FILE --out inventory.yaml`](../../reference/commands/port49.md#port49-inventory-export).
3. In a copy of the policy, change the scopes to match `main_site`. If the rooms of a scope are in two sites, name both:
   `main_site: [dc1, dc2]`. **Leave `key_groups:` as they are.** They go on matching `site`, and the devices keep their keys.
4. Check the copy with both commands before you use it:

    Command reference: [`port49 policy diff`](../../reference/commands/port49.md#port49-policy-diff), [`port49 inventory diff`](../../reference/commands/port49.md#port49-inventory-diff).

    ```sh title="In your policy repository"
    port49 policy diff --old policy.yaml --new policy-new.yaml --inventory inventory.yaml
    port49 inventory diff --policy policy.yaml --new-policy policy-new.yaml inventory.yaml inventory.yaml
    ```

    The first lists who gains or loses access. A site is wider than a room, so people can gain devices: read the lines that
    begin with `access:`, since a gain there doesn't make the command fail. The second must not say `key_ref_changed`:
    such a device would get another shared key, and its logins would fail.

If you change `site` directly anyway and more than 3 devices would get another key, port49-inventory
[holds those devices](../../operate/devices/held-changes.md).

## The region and site group (NetBox) {#region}

A NetBox device is in a region and a site group through its site, and both are trees. Name the value you want in [`map`](../../reference/config/port49-inventory.md#sync-map),
beside `platform`, and restart port49-inventory:

```yaml title="port49-inventory.yaml"
sync:
  - name: netbox
    type: netbox              # or nautobot
    url: https://netbox.example.com
    ca_file: /etc/port49-inventory/source-ca.pem
    token_secret_ref: file:/etc/port49-inventory/source-token
    map:
      platform: platform.slug
      site: site.slug
      region: site.region.top
      area: site.region.path
```

The keys that matter:

- [`map`](../../reference/config/port49-inventory.md#sync-map): `site.region.top` and `site.region.path` read the region

For a site in the region `amsterdam`, inside `netherlands`, inside `emea`:

| In `map` | The device gets |
|---|---|
| `site.region.top` | `emea` |
| `site.region.path` | `emea/netherlands/amsterdam` |
| a site directly in `emea`, either one | `emea` |
| a site in no region, either one | not set |

`site.group.top` and `site.group.path` do the same for the site group. A virtual machine is read the same way, through its
site. One with no site has no region.

- **`site.region.slug` is refused.** NetBox lets two regions have one slug under different parents, so a scope for it could
  give access to both. Use `top`, or `path`.
- A device with no value is counted in the log, and the scope's `on_missing:` decides about it
  ([Policy](../../operate/policy/rules.md#on_missing)).
- The token needs `dcim.region`, or `dcim.sitegroup`, **for every one**. If it can't see a region above a device's site,
  the sync fails and names the permission. Nothing is published with an empty value, and the last good inventory stays in
  use. A device removed from NetBox stays in port49 until you add the permission.
- Changing a value on a running system changes every device's value. Don't change `region` from `top` to `path` in place.
  Add the new one under another name first, as [for `site`](#on-a-running-system-dont-change-site-first). port49 refuses
  the change if it leaves many devices that nobody can log in to ([why](../../operate/devices/remove-many.md#nobody-can-log-in)).
- **Nautobot has no regions or site groups** beyond its tree of locations. `location_type.Region` is the nearest location
  of that type, the innermost one, not the outermost. For a site group, use a location type if the tree has a level for it,
  or a custom field.

??? info "Rare cases"
    - A region renamed in NetBox, a site that moves to another region, and a region that moves under another parent change
      no device, so no device webhook fires. The next scheduled sync picks them up. For an immediate sync, add `dcim.site`,
      `dcim.region` and `dcim.sitegroup` to the webhook's object types.
    - `site.region.path` must fit in 255 bytes. NetBox allows 100 characters in a slug, so three long levels can go over.
      Then the sync fails and names the devices, since leaving the value unset would switch off a deny scope on it. Map
      `site.region.top` instead, or shorten the slugs.
    - The sync fails the same way for a slug that is empty or holds anything but letters, digits, `-` and `_`. A `/` in
      one would give two regions one path.
    - To go back to an older port49-inventory, take these `map` entries out first. It refuses to start with a path it
      doesn't read.
