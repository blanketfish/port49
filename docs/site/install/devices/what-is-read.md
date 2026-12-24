---
title: Choose what is read
description: Connect port49 to NetBox or Nautobot so it reads your devices, with the token permissions it needs.
---

# Choose what is read

This page is for after your first sync. The setup steps (token, certificates, config, start) are in
[First sync from NetBox or Nautobot](netbox-nautobot.md), and a first successful sync needs nothing else. Come back
here to decide which devices port49 reads, to give the token the right permissions, and to check the result. Most fleets
need no custom field: [see which settings do](custom-fields.md).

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

## Check your devices first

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
  ([how](virtual-machines.md)).

## Keep PDUs and other devices out {#filter-devices}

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

## The token's permissions {#token-permissions}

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
and what port49 does for a few new devices the token can't see, is on [When a sync fails](../../fix/sync-fails.md#token-cant-see).

## Check after the first sync

port49 can't notice these, so check them yourself:

- **Devices that the token may not see at all**, for example because its permission is limited to one site. Compare the
  number of devices in port49 with the number in NetBox or Nautobot.
- **Interfaces, or addresses on them, hidden on some devices only.** If no device has any, the log says so. If some had
  them before, the sync fails. If you removed them on purpose and the devices have other addresses, restart
  `port49-inventory`.
- **On Nautobot, a new device's IPv6 address hidden while its IPv4 address is visible,** or the other way round. This
  needs a permission that is limited to some addresses.

## Next

- [Settings that need a custom field](custom-fields.md)
- [Virtual machines](virtual-machines.md)
- [Move devices from NetBox or Nautobot to TLS](../../operate/devices/move-synced-to-tls.md)
- [When a sync fails](../../fix/sync-fails.md)
