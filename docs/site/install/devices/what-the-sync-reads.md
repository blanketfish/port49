---
title: What the NetBox and Nautobot sync reads
description: "What port49-inventory reads from NetBox or Nautobot: which devices, which fields, the site and room, and virtual machines."
---

# What the sync reads {#custom-fields}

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
| The site above a room or a building (Nautobot) | The nearest location of a type you name, with `location_type.Site` in [`map`](../../reference/config/port49-inventory.md#sync-map) ([how](#site-above-a-room)) | No |
| The tenant | NetBox: `tenant.slug` in `map`. Nautobot: `tenant.name` ([how](#tenant)) | No |
| NetBox's region or site group | The outermost one or the whole path, with `site.region.top`, `site.region.path`, `site.group.top` or `site.group.path` in `map` ([how](#region)). Nautobot has none: use `location_type.<type>` or a custom field. | No |
| Anything else a policy scope matches, such as `pci` | A custom field you name in `map` ([how](#own-field)) | **Yes** |
| Shared key | Never from the source. Set it in the policy's `key_groups:`, by address range, attribute or device name. | No |
| TLS instead of a shared key | `transport: tls` on the source, or a field you name in [`transport_field`](../../reference/config/port49-inventory.md#sync-transport_field) ([how](../../operate/devices/move-to-tls.md#synced-transport)) | No, or one text field if you move over gradually |

!!! warning "Nautobot: two locations with the same name are one `site`"
    If two sites each have a location named "Room 1", devices in both get `site: Room 1`. A scope for that `site` then
    gives access to both rooms. [Read the site above the room](#site-above-a-room) instead, or give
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
([permissions](#token-permissions)).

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
  ([Roles, scopes and grants](../../operate/policy/roles-scopes-grants.md)).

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

## Choose what is read

This page is for after your first sync. The setup steps (token, certificates, config, start) are in
[From NetBox or Nautobot](netbox-nautobot.md), and a first successful sync needs nothing else. Come back
here to decide which devices port49 reads, to give the token the right permissions, and to check the result. Most fleets
need no custom field: [see which settings do](what-the-sync-reads.md).

The source in `port49-inventory.yaml` looks like this. [From NetBox or Nautobot](netbox-nautobot.md) explains each key.

```yaml title="port49-inventory.yaml"
sync:
  - name: netbox
    type: netbox              # or nautobot
    url: https://netbox.example.com
    ca_file: /etc/port49-inventory/source-ca.pem
    token_secret_ref: file:/etc/port49-inventory/source-token
```

The keys that matter:

- [`type`](../../reference/config/port49-inventory.md#sync-type): `netbox` or `nautobot`
- [`url`](../../reference/config/port49-inventory.md#sync-url): where the source is
- [`ca_file`](../../reference/config/port49-inventory.md#sync-ca_file): the CA that signs its certificate
- [`token_secret_ref`](../../reference/config/port49-inventory.md#sync-token_secret_ref): where the API token is stored

port49 reads only active devices unless you set [`filter.status`](../../reference/config/port49-inventory.md#sync-filter-status).
The service honors `HTTPS_PROXY` and `NO_PROXY` for each source. After an edit, check the file on the inventory sync server:

```sh title="On the inventory sync server"
sudo -u port49-inventory port49-inventory check-config
```

Command reference: [`port49-inventory check-config`](../../reference/commands/port49-inventory.md#port49-inventory-check-config).

### Check your devices first

Each device needs a name without spaces, a platform and a primary IP.

- A device without a usable name or platform is left out, and one without an address can't log in.
  [Devices port49 leaves out](../../fix/devices-left-out.md) shows how to see them.
- Two devices with the same name or the same address [stop the whole sync](../../fix/devices-left-out.md#duplicates). Nothing
  changes until you fix it.
- **Devices behind NAT** work only if each has its own fixed address that port49 sees. If your source doesn't hold that
  address, list the device in a `type: file` source with it. [`port49 ssh`](../../reference/commands/port49.md#port49-ssh) connects to the same address, so the device must
  accept SSH there. One name in two sources stops the sync, so keep that device out of the synced source with a tag
  filter (below).
- **Virtual firewalls and routers** are often kept as virtual machines. port49 reads those only if you ask
  ([how](#virtual-machines)).

### Keep PDUs and other devices out {#filter-devices}

For PDUs and other devices nobody logs in to, the "no address" line in the log is normal and you can ignore it. To keep
them out of port49, tag every device that port49 should serve, and name that tag in [`filter.tags`](../../reference/config/port49-inventory.md#sync-filter-tags). Use the tag's slug, or
its name on Nautobot.

!!! warning "A filter can take working devices out"
    - **A device without the tag is removed.** A working device you forgot to tag loses its logins, and the log doesn't
      name it. The steps below help you find it first.
    - **`filter.has_primary_ip: true` hides a loss.** A device that loses its primary IP is then removed by the filter.
      The log doesn't name it, and the alert for lost devices doesn't fire. port49 also can't see then that a name is
      there [twice](../../fix/devices-left-out.md#duplicates).

1. Tag the devices, set `filter.tags` and restart the service, with the limits as they are.
2. If the sync is refused, its log line says how many devices the filter would remove, such as `removes 500 of 2500
   devices`. If that is more than the devices you want out, some are missing the tag. Find them before you go on.
   Everything keeps working meanwhile, but no other change arrives.
3. Raise both limits ([how](../../operate/devices/remove-many.md#a-deliberate-large-removal)), and lower them again after the sync.
4. Run [`port49 inventory diff --service URL ... --from SEQUENCE`](../../reference/commands/port49.md#port49-inventory-diff) with the sequence from before. It lists each removed
   device.

If the sync isn't refused in step 1, go straight to step 4.

### The token's permissions {#token-permissions}

Give the token's user **view** permission on these, and nothing else:

| For | NetBox | Nautobot |
|---|---|---|
| Every source | `dcim.device`, `dcim.platform`, `dcim.devicerole`, `dcim.site`, `ipam.ipaddress` | `dcim.device`, `dcim.platform`, `extras.role`, `extras.status`, `dcim.location`, `ipam.ipaddress` |
| [`addresses.interfaces`](../../reference/config/port49-inventory.md#sync-addresses-interfaces) or [`addresses.all_interfaces`](../../reference/config/port49-inventory.md#sync-addresses-all_interfaces) | `dcim.interface` | `dcim.interface` |
| [`filter.tags`](../../reference/config/port49-inventory.md#sync-filter-tags) | `extras.tag` | `extras.tag` |
| `virtual_machines` | `virtualization.virtualmachine` | `virtualization.virtualmachine`, `virtualization.cluster` |
| `virtual_machines` with interface addresses | `virtualization.vminterface` | `virtualization.vminterface` |
| The tenant in [`map`](../../reference/config/port49-inventory.md#sync-map) | `tenancy.tenant` | `tenancy.tenant` |
| `location_type.` in `map` | none | `dcim.locationtype`, and `dcim.location` for every location |
| `site.region.` in `map` | `dcim.region`, for every region | none (use `location_type.`) |
| `site.group.` in `map` | `dcim.sitegroup`, for every site group | none (use `location_type.`) |

If a permission is missing, NetBox and Nautobot mostly answer with an empty value and no error. port49 checks for that at
every sync. If the token can't see something that the source's `map`, `filter` or `addresses` uses, the sync fails. The log
names the field, some of the devices and the permission to add. Logins go on with the last inventory.

!!! warning "While a sync fails, a removed device stays"
    A device that you remove from NetBox or Nautobot stays in port49 until the sync works again. Fix the token soon.

If you don't need an attribute such as `role`, leave it out of `map`, and you don't need its permission. What the log says,
and what port49 does for a few new devices the token can't see, is on [A sync fails](../../fix/sync-fails.md#token-cant-see).

### Check after the first sync

port49 can't notice these, so check them yourself:

- **Devices that the token may not see at all**, for example because its permission is limited to one site. Compare the
  number of devices in port49 with the number in NetBox or Nautobot.
- **Interfaces, or addresses on them, hidden on some devices only.** If no device has any, the log says so. If some had
  them before, the sync fails. If you removed them on purpose and the devices have other addresses, restart
  `port49-inventory`.
- **On Nautobot, a new device's IPv6 address hidden while its IPv4 address is visible,** or the other way round. This
  needs a permission that is limited to some addresses.

### Next

- [What the sync reads](what-the-sync-reads.md)
- [Virtual machines](#virtual-machines)
- [Move devices from NetBox or Nautobot to TLS](../../operate/devices/move-to-tls.md#synced-transport)
- [A sync fails](../../fix/sync-fails.md)

## Site, region and room

Use this page when the default `site` isn't what your policy means. On Nautobot, devices in rooms get the room's name
as `site`. On NetBox you may want the region or site group. At the end a scope can match the value you chose.

### The site above a room (Nautobot) {#site-above-a-room}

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
   ([permissions](#token-permissions)).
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
  about them ([Roles, scopes and grants](../../operate/policy/roles-scopes-grants.md#on_missing)).
- If Nautobot has no type of that name, the sync fails, and the log lists the types there are.
- Two sites with the same name are still one `site`.

#### On a running system, don't change `site` first

Scopes and key groups that match the old values stop matching. People lose access, a deny on such a scope no longer
holds, and devices can get another shared key, so their logins fail. Do this instead:

1. Add the new value under another name, such as `main_site: location_type.Site`, and **keep `site` as it is**. Restart
   port49-inventory.
2. Run [`port49-inventory sync`](../../operate/devices/start-a-sync.md#who-may-sync), and wait until every port49d uses the inventory it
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

### The region and site group (NetBox) {#region}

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
  ([Roles, scopes and grants](../../operate/policy/roles-scopes-grants.md#on_missing)).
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

## Virtual machines

Use this page to log in to a virtual firewall or router that NetBox or Nautobot holds as a virtual machine. At the end port49
serves those machines like devices. port49 reads virtual machines only if you ask, because most are servers it has nothing
to do with.

### Turn it on

1. In NetBox or Nautobot, tag each machine you log in to through port49.
2. Filter the list of virtual machines there by the same tag. It must show only the machines you log in to through port49.
3. In the source in `port49-inventory.yaml`, add:

    ```yaml title="port49-inventory.yaml"
    sync:
      - name: netbox
        type: netbox              # or nautobot
        url: https://netbox.example.com
        ca_file: /etc/port49-inventory/source-ca.pem
        token_secret_ref: file:/etc/port49-inventory/source-token
        virtual_machines:
          filter:
            tags: [port49]
    ```

    The keys that matter:

    - [`virtual_machines.filter.tags`](../../reference/config/port49-inventory.md#sync-virtual_machines-filter-tags): only machines with these tags are read
    - [`virtual_machines.filter.status`](../../reference/config/port49-inventory.md#sync-virtual_machines-filter-status): only machines with this status
    - [`virtual_machines.filter.has_primary_ip`](../../reference/config/port49-inventory.md#sync-virtual_machines-filter-has_primary_ip): only machines with a primary IP

4. Give the token the [extra permissions](#token-permissions), and restart port49-inventory.

The tags are required. `tags: []` reads every machine. `status` and `has_primary_ip` work as in the source's `filter`, which is
for devices only.

!!! warning "Keep ordinary servers out"
    [`max_removed_percent`](../../reference/config/port49-inventory.md#safety-max_removed_percent) is a share of everything the source gives. With 3,000 servers beside 100 network devices, a sync
    that loses all 100 devices isn't refused. Taking the servers out again is refused until you
    [raise the limits](../../operate/devices/remove-many.md#a-deliberate-large-removal).

### What to know

- Each machine needs a name without spaces, a platform and a primary IP, as a device does. The source's [`map`](../../reference/config/port49-inventory.md#sync-map), `addresses`,
  [`platform_aliases`](../../reference/config/port49-inventory.md#sync-platform_aliases) and transport settings apply to machines too. No custom field is needed.
- `site` comes from the virtual machine on NetBox, which fills it in from the cluster. On Nautobot it is the location of
  the cluster. A machine in a cluster without one has no `site`.
- A custom field in `map` must be made for virtual machines as well as for devices.
- If a device and a virtual machine have the same name and the filters keep both, the sync fails and nothing changes.
  Rename one, or take the tag off.
- If the list of virtual machines can't be read, the whole source fails, so that they don't look removed.
- For changes to arrive at once, the webhook in NetBox or Nautobot must also cover virtual machines.
- With `api: rest` on Nautobot, `site: location.name` can't be read for virtual machines. Use `site: location_type.Site`, or
  leave [`api`](../../reference/config/port49-inventory.md#sync-api) at its default.
- In Nautobot, a tag is made for certain content types. Virtual machines need a tag that has them among its content types.
  With another tag Nautobot gives no error, so port49 finds no machine. The log then says `virtual_machines.filter keeps
  no virtual machine`. The sync goes on, so you can also tag the first machine later.

### If you listed the machines in a file source

Do these in order:

1. Compare each machine's address, platform, `site`, `role` and transport in the file with what port49 will read. If a
   value that `key_groups` matches on differs, the machine would get another shared key and its logins would fail. Name it
   in the policy's `key_groups:` with the key it has now, such as `{match: {name: fw-01}, key_ref: dc1_key}`. Do this for
   port49d and for port49-inventory.
2. Turn `virtual_machines` on. The sync then stops, because each name is there twice, and logins go on.
3. Take them out of the file. If you do this before step 2, they lose their logins in between.
