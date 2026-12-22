---
title: Virtual machines in the inventory
description: Let port49 read virtual firewalls and routers that NetBox or Nautobot keeps as virtual machines.
---

# Virtual machines in the inventory {#virtual-machines}

Use this page to log in to a virtual firewall or router that NetBox or Nautobot holds as a virtual machine. At the end port49
serves those machines like devices. port49 reads virtual machines only if you ask, because most are servers it has nothing
to do with.

## Turn it on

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

4. Give the token the [extra permissions](what-is-read.md#token-permissions), and restart port49-inventory.

The tags are required. `tags: []` reads every machine. `status` and `has_primary_ip` work as in the source's `filter`, which is
for devices only.

!!! warning "Keep ordinary servers out"
    [`max_removed_percent`](../../reference/config/port49-inventory.md#safety-max_removed_percent) is a share of everything the source gives. With 3,000 servers beside 100 network devices, a sync
    that loses all 100 devices isn't refused. Taking the servers out again is refused until you
    [raise the limits](../../operate/devices/remove-many.md#a-deliberate-large-removal).

## What to know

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

## If you listed the machines in a file source

Do these in order:

1. Compare each machine's address, platform, `site`, `role` and transport in the file with what port49 will read. If a
   value that `key_groups` matches on differs, the machine would get another shared key and its logins would fail. Name it
   in the policy's `key_groups:` with the key it has now, such as `{match: {name: fw-01}, key_ref: dc1_key}`. Do this for
   port49d and for port49-inventory.
2. Turn `virtual_machines` on. The sync then stops, because each name is there twice, and logins go on.
3. Take them out of the file. If you do this before step 2, they lose their logins in between.
