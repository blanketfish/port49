---
title: What the NetBox and Nautobot sync reads
description: "What your policy can use from NetBox or Nautobot, which devices port49 takes, and how to add a field of your own."
---

# What the sync reads

Most networks need no setting here. Add one when your policy needs something port49 doesn't read, a platform has another name, or you log in to virtual routers and firewalls.

## What your policy can use {#custom-fields}

| In your policy | What it is | From NetBox | From Nautobot | What you set up |
|---|---|---|---|---|
| `name` | the device's name | name | name | nothing |
| `platform` | its operating system | platform slug | the platform's network driver, which you set there | nothing |
| `site` | the site it is in | site slug | the location of the type `Site` above it | nothing |
| `location` | the room, floor or building inside the site | location slug | the device's own location | nothing |
| `role` | its device role | role slug | role name | nothing |
| `tenant` | who it belongs to | `tenant.slug` | `tenant.name` | [a line in `map`](#map) |
| `region` | the region its site is in | `site.region.top` | `location_type.Region` | [a line in `map`](#map) |
| a name you choose, such as `pci` | anything else | `custom_fields.pci` | `custom_fields.pci` | [a custom field, and a line in `map`](#own-field) |

A room name can repeat in two sites, so write both: `match: {site: denver, location: room-1}`. `location` is empty for a device that sits directly at
its site.

port49 also reads the primary IP, the address the device connects from. If a device connects from another address, such as a loopback, name that interface in
[`addresses.interfaces`](../../reference/config/port49-inventory.md#sync-addresses-interfaces). For a device behind NAT, see
[every case](../../agents/inventory.md#nat). Moving devices to TLS has [a field of its own](../../operate/devices/move-to-tls.md#synced-transport). TACACS+ keys are never read:
set them in the policy's [`key_groups`](../../reference/config/policy.md#key_groups-match-name).

[Another first address is a change.](../../operate/devices/held-changes.md)

## Where the settings are {#where}

Every setting on this page is in port49's inventory settings, on **the inventory server**. NetBox and Nautobot only get tags and custom fields.

| Installed with | File |
|---|---|
| systemd | `/etc/port49-inventory/port49-inventory.yaml` |
| Containers | `config/port49-inventory.yaml` in the Compose folder |
| Helm | `values.yaml`, with `sync:` under `inventoryService:` |

A change is in force after a restart of the inventory service. Its [log](../../troubleshoot/index.md#read-the-log) then says what changed.

### Try a change first {#try-a-change}

=== "systemd"

    1. On **the inventory server**, edit the file, and see what it would do. Nothing changes yet:

        ```sh title="On the inventory server"
        sudo port49-inventory sync --dry-run
        ```

    2. If that is what you want, restart the service:

        ```sh title="On the inventory server"
        sudo systemctl restart port49-inventory
        ```

    Don't want the change? Undo it in the file now, or the next restart uses it.

=== "Containers"

    1. In **the Compose folder**, edit the file, and see what it would do. This also puts your `policy.yaml`, tokens, CAs and certificate (from `local/`) in place, so finish or undo an edit there first:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose run --rm setup /usr/local/bin/setup.sh inventory
        docker compose exec port49-inventory port49-inventory sync --dry-run
        ```

    2. If that is what you want, restart the service:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose restart port49-inventory
        ```

    Don't want the change? Undo it in the file, and run the `setup` line again. Otherwise the next restart uses it.

=== "Helm"

    1. **Where you run kubectl and helm**, edit `values.yaml`, and give the running service the file. Nothing restarts. This also puts in the `policy` of
       `values.yaml`, so finish or undo an edit there first:

        ```sh title="Where you run kubectl and helm"
        helm template port49 deploy/helm/port49 -n port49 -f values.yaml --show-only templates/configmaps.yaml |
          kubectl -n port49 apply --server-side --force-conflicts --field-manager=helm -l app.kubernetes.io/component=inventory -f -
        ```

    2. Wait two minutes, then see what it would do:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --dry-run
        ```

    3. If that is what you want, restart the service:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        ```

    Don't want the change? Undo it in `values.yaml`, and run step 1 again. Otherwise the next restart uses it.

The dry run starts with `port49-inventory.yaml or a secret it names has changed since the service started`. If it says `can't be loaded now`, correct the file. Reference:
[`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync).

## Choose the devices {#filter-devices}

port49 reads devices that are **active** and have the tag **`port49`**.

| To read | Set in `port49-inventory.yaml` |
|---|---|
| active devices with the tag `port49` | nothing |
| active devices with another tag | [`filter: {tags: [your-tag]}`](../../reference/config/port49-inventory.md#sync-filter-tags). Write the tag's slug, or its name in Nautobot. With several tags, a device needs them all. |
| every active device | `filter: {tags: []}` |

!!! warning "A working device without the tag loses its logins"
    Before you change the tag on a running port49, put the new tag on every device port49 serves. Then list the devices with that tag in NetBox or
    Nautobot, and check that none is missing: port49 removes a few without asking. [Try the change](#try-a-change) too: it shows the devices that would go.

Don't set `has_primary_ip: true`. A device that loses its address would then disappear without an alert.

## Add a line to `map` {#map}

[`map`](../../reference/config/port49-inventory.md#sync-map) tells port49 which NetBox or Nautobot field to use for what. On the left is the name you use in your policy, on the
right the field it comes from. port49 does `platform`, `site`, `location` and `role` by itself. Your lines add to them:

=== "NetBox"

    ```yaml title="port49-inventory.yaml"
    sync:
      - name: netbox
        type: netbox
        url: https://netbox.example.com
        # ... the lines you have ...
        map:                              # new
          tenant: tenant.slug             # new
          region: site.region.top         # new
    ```

    `site.region.top` is the outermost region. `site.region.path` is the whole path, such as `emea/netherlands/amsterdam`. `site.group.top` and
    `site.group.path` read the site group.

=== "Nautobot"

    ```yaml title="port49-inventory.yaml"
    sync:
      - name: nautobot
        type: nautobot
        url: https://nautobot.example.com
        # ... the lines you have ...
        map:                              # new
          tenant: tenant.name             # new
          region: location_type.Region    # new
    ```

    `location_type.Region` is the nearest location of the type `Region`, going up from the device. Use your own type's name, with the same capitals.

Then your policy can say `match: {tenant: acme}`.

## Use your own field in the policy {#own-field}

If your policy needs something NetBox or Nautobot doesn't have, such as which devices handle card payments, add a custom field for it.

!!! warning "Whoever can edit the field can change who gets in"
    Check who may edit devices in NetBox or Nautobot before your policy depends on it.

1. Make the custom field:

    === "NetBox"

        Under **Customization > Custom Fields**, for the object type **device**. Use its **Name** below, not its label.

    === "Nautobot"

        Under **Extensibility > Custom Fields**, for the content type **dcim | device**. Use its **Key** below, not its label.

    | Type of field | Works |
    |---|---|
    | text, number, true/false | yes |
    | a choice of one value | we haven't tested it |
    | a choice of several values, or a link to another object | no |

2. Add its line to [`map`](#map), [try the change](#try-a-change), and restart the service:

    ```yaml title="port49-inventory.yaml"
    sync:
      - name: netbox
        # ... the lines you have ...
        map:
          pci: custom_fields.pci        # new
    ```

3. Use it in a [scope](../../operate/policy/roles-scopes-grants.md#scopes) of your policy. Values must match exactly:

    ```yaml title="policy.yaml"
    scopes:
      - {name: payment_devices, match: {pci: true}}   # the custom field pci
    ```

    On a device where the field is empty, the scope's [`on_missing`](../../operate/policy/roles-scopes-grants.md#on_missing) decides.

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

## If the sync stops because of `site` {#site-region-and-room}

port49 stops a change that could give people the wrong devices. In the first two rows it refuses the whole list: until you fix it,
everyone on the last list keeps their access, new devices don't arrive, and a stolen device you removed stays in. On a new install, no device is
served yet. The log and `sync --dry-run` say which of these it is:

| What happened | What to do |
|---|---|
| **Nautobot has no location type `Site`,** or the token can't see it | The message lists the types it sees. If your sites have the type `Campus`, add `site: location_type.Campus` to `map`. If `Site` is there, give the token [its permission](#token-permissions). |
| **Two sites have one name** (Nautobot) | Rename one. |
| **Many devices would lose a value that your policy uses,** such as `site` | A line in `map` is wrong, or says `none`: correct it. Until then these devices stay as they were, and the rest of the sync goes through. If you mean it, [approve it](../../operate/devices/held-changes.md#allow-a-held-change). |

After you correct `map`, [try the change](#try-a-change) before you restart.

!!! warning "Changing `site` on a running port49 can lock people out"
    Your policy still has the old values, so rules stop matching, and devices can get another TACACS+ key. Follow
    [the safe order](../../agents/inventory.md#change-site).

## Virtual routers and firewalls {#virtual-machines}

NetBox and Nautobot list virtual machines separately from devices. If you run virtual routers or firewalls, tag them `port49` and add the last line:

```yaml title="port49-inventory.yaml"
sync:
  - name: netbox
    # ... the lines you have ...
    virtual_machines: {}
```

Leave ordinary servers out: with many of them, the [limit on removed devices](../../operate/devices/held-changes.md) no longer protects your network devices.
Each machine needs a name, a platform and a primary IP, as a device does. To use another tag, write
[`virtual_machines: {filter: {tags: [firewall]}}`](../../reference/config/port49-inventory.md#sync-virtual_machines-filter-tags). In Nautobot, the tag must allow virtual machines among its content types.

## Switch stacks and firewall pairs {#stacks-and-pairs}

They are normal devices, and need no setting:

| You have | What port49 does |
|---|---|
| a switch stack (virtual chassis) | Each member is a device. port49 serves every member that has a primary IP, usually one. It lists the others as `no address`, which is right. |
| a pair of firewalls, each with its own address | It serves both. Tag both. |

## The token's permissions {#token-permissions}

Give the token's user **view** permission on these for all objects, and nothing else:

| For | NetBox | Nautobot |
|---|---|---|
| Every source | `dcim.device`, `dcim.platform`, `dcim.devicerole`, `dcim.site`, `dcim.location`, `ipam.ipaddress` | `dcim.device`, `dcim.platform`, `extras.role`, `extras.status`, `dcim.location`, `dcim.locationtype`, `ipam.ipaddress` |
| Tags | `extras.tag` | `extras.tag` |
| Tenant | `tenancy.tenant` | `tenancy.tenant` |
| Region, site group | `dcim.region`, `dcim.sitegroup` | nothing more |
| Other interfaces | `dcim.interface` | `dcim.interface` |
| Virtual machines | `virtualization.virtualmachine` | `virtualization.virtualmachine`, `virtualization.cluster` |
| Their other interfaces | `virtualization.vminterface` | `virtualization.vminterface` |

If one is missing, the sync fails and the log names it. port49 can't notice devices that the token can't see at all, so compare
the number of devices once.

The service uses `HTTPS_PROXY` and `NO_PROXY` if they are set for it.
