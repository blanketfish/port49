---
title: Inventory
description: Telling port49 which devices exist, from a file or from an inventory connector, and the bounds that stop a bad source from taking the fleet off the air.
---

# Inventory

port49d names a device from the connection's source address, looked up in the inventory, and never from anything the
device sends. The inventory says which devices exist, what platform each is, which addresses it connects from and what
attributes policy scopes can match. A device that is not in it gets no answer at all (`device_unknown`), so the
inventory is as much an access control as the policy is. The policy is a separate file ([Policy](policy.md)); the keys
a device is admitted under are in the policy's `key_groups:` ([Key rotation](key-rotation.md#device-keys)).

port49 supports NetBox 4.x and Nautobot 2.x and 3.x.

## Who may write the inventory

!!! warning "Inventory write access is a privilege"
    Write access to the inventory, or to the source of truth behind it (NetBox, Nautobot), grants access. Scopes match on
    device attributes and names, the [mint](../concepts/index.md#glossary) hands a device's addresses to SSH clients, and a record
    can pin a key. Whoever can edit those moves a device into or out of a scope with no policy change. Give write access
    only to people you would let change the policy. [Trust domains](../concepts/trust-domains.md) explains how this
    reaches each kind of grant.

How to limit the risk:

- On an RFC 8907 device whose key comes from a shared CIDR or attribute key group, port49d names the connection by its
  source address alone. So a shared key plus inventory write access lets anyone who can add or move an address use any
  in-range device's grants from other hardware.
- For crown-jewel devices, use `transport: tls` ([TLS](../operate/tls.md)), or pin the device to its own key with a
  policy key group that matches its name (`match: {name: leaf1}`). A name pin outranks every CIDR and attribute group,
  and no attribute or address edit lifts it. Set it in the policy, not in the inventory record's `key_ref`, which the
  same writers can change.
- Give a connector's token view permission only, and only on what the source uses. [The token's
  permissions](#token-permissions) lists them. A webhook's secret lets its holder trigger a sync and nothing else.
- An edit that gives a known device another key, platform or address, or puts it in a scope that gives access, opens a
  ticket: [port49_inventory_privilege_changes](../reference/alerts.md#port49_inventory_privilege_changes). A new device
  opens none, unless another device had its address in the last 30 days. Replacing a switch under a new name at its old
  address therefore opens one: it may as well be the old switch, renamed to give other people access. If a device is
  removed and added again within 30 days, port49 compares it with its old record.
- Review `port49 inventory diff` for every change. It shows scope changes and added addresses. An address that moves
  between devices pages as `port49_inventory_address_moved`. This also covers edits that arrive with a restart:
    - A restart is compared with the bundle that process last had in force (kept beside its accounting spool, or in
      `broker.state_dir`), so an edit that arrives with `systemctl restart` or a new pod pages too.
    - A process's first start has nothing to compare with.
    - A restore from backup brings an older copy back, so the first start after it reports the changes since the
      backup again.
    - A baseline copied from another install reports that fleet's differences, so do not copy one.
- port49d refuses `inventory_file`, at start and at every reload, if anyone but its own user or root could have written
  the file or its directory.

## Two ways to supply it

| | `inventory_file` | `inventory.service` |
|---|---|---|
| What it is | one YAML file read by port49d | `port49-inventory`, a service that syncs sources and publishes a signed bundle |
| Sources | the file | files, NetBox, Nautobot, each at its own `interval` |
| Use it for | a lab, a small fleet, CI, `port49 explain` against a device that does not exist | a fleet whose source of truth is a NetBox or a Nautobot |
| A bad source | the previous inventory keeps serving | the service keeps publishing the last good bundle, and port49d keeps the one it holds |

**Moving from the file to the service:** after the restart, port49d and port49-broker go on with the devices of your old
file until the service answers. They compare its first inventory with them, under the limits on
[removed devices](#a-deliberate-large-removal) and [changed keys and addresses](#changed-keys). Over a limit they keep
the old devices and raise `port49_inventory_bundle_refused`. The log names the devices and says how to allow the change. On
a first installation there is nothing to compare, and the service's inventory applies at once.

The move is done when `port49_inventory_bundle_sequence` is above 0 on port49d and on the broker. Until then, a device that you
remove in NetBox or Nautobot stays in port49. If you allow a change by its ID, set it in `port49d.yaml` and in `port49-broker.yaml`: both check the
same list.

port49d takes exactly one: `inventory_file`, or `inventory.service` with no `inventory_file`. Naming both is refused at
start. Both need a policy: the bundle port49d serves is built from the inventory and the policy together.

## The inventory file

```yaml
devices:
  - {name: leaf1, platform: arista_eos, addresses: [192.0.2.1], attributes: {site: east}}
  - {name: edge1, platform: cisco_iosxe, addresses: [192.0.2.21], attributes: {site: west}}
```

Every key is in the [inventory file reference](../reference/config/inventory.md). An unknown key, a second YAML
document, a device named twice or without a name, or one address given to two devices refuses the whole file.

!!! warning "List every address a device may connect from"
    TACACS+ is often sourced from a loopback or a management interface. A device that connects from an address the file
    does not list is closed with an `unvalidated` record whose diagnosis is `unadmitted_source`, and nothing in it
    points back at the inventory. Fix the source interface in the device's AAA configuration (`ip tacacs
    source-interface` or the platform's equivalent), so the address never changes.

An address written as IPv4-mapped IPv6 (`::ffff:10.1.1.1`) is read as the IPv4 address. Listing both forms on two
devices is therefore the usual one-address-on-two-devices refusal, and a key group `cidr` in the mapped form is refused
at load.

`attributes:` are the free keys that policy scopes match on, such as `site` and `role`. A scope that matches an
attribute the device lacks is decided by the scope's `on_missing:` ([Policy](policy.md)).

??? info "When port49 hides part of a device's name"
    A word such as `key`, `psk` or `bearer` inside a name often comes before a secret, so port49 prints what follows it
    as `«redacted»`: `PSK modem rack 1` reads `PSK «redacted» «redacted» «redacted»`. The device works as before.
    `check-config` and a start name each such device or platform and its line, ten at most. With `port49-inventory` there
    is no line, so they give the device's address. A reload names only the new ones. The policy's scopes, roles, subjects
    and privilege levels get the same notice.

    If the name holds no secret, do nothing. If it does, change that secret first, then rename the device: the log can
    still hold the whole name.

port49d re-reads the file at SIGHUP and on the policy watch ticker (`broker.policy_watch_interval`, or
`policy.watch_interval` with no `broker:` block; 5s by default). A change loads once two reads in a row agree, so an
edit takes effect within two intervals. Write the file to a new name, then rename it. A file that does not load, or is
refused by one of the limits below ([removals](#the-removal-bound-max_removed_percent), [changed keys](#changed-keys)), leaves
the previous inventory serving and raises [port49_inventory_file_refused](../reference/alerts.md#port49_inventory_file_refused).

## The inventory service

`port49-inventory` reads one or more sources, checks the result against the policy and publishes a bundle signed with an
Ed25519 key. port49d polls it (`inventory.service.poll_interval`, 30 seconds by default), verifies every bundle against
`inventory.service.verify_key_files` and applies one only when it is newer than the one in force. It re-reads its configuration only at a restart; a SIGHUP starts a sync. After an edit and before the restart, check it:

```sh
sudo -u port49-inventory port49-inventory check-config
```

### Who may read and who may sync {#who-may-sync}

| Who | Certificate | May |
|---|---|---|
| port49d and port49-broker | the one they have for etcd, from `client_ca_file` | read the inventory |
| You, on the service's host | none | start a sync, [allow a held change](#held-changes) |
| People and automation elsewhere | one from `syncer_ca_file`, with their name under `syncers` | the same as you |

**On the service's host,** run `port49-inventory sync` as root:

```sh
sudo port49-inventory sync
```

With containers, run `docker compose exec port49-inventory port49-inventory sync`. With Helm, run `kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync`. Whoever may run `kubectl exec` in that pod can also allow held changes.

The service's user can run it too, and nobody else. The log names the caller as `local`, with the number of the user. With `sudo`
that is 0, and `sudo`'s own log has the person.

**From another computer,** use `port49 inventory sync --service URL --ca FILE --cert FILE --key FILE`. For that, set two keys in
`port49-inventory.yaml` and restart the service:

```yaml
syncer_ca_file: /etc/port49-inventory/people-ca.pem
syncers: ["user:alice@example.com"]
```

`syncer_ca_file` is the CA that issues people's certificates. Names are exact: `user:<email>` in lower case, or a certificate's URI
SAN such as `spiffe://...`. `*` is not a wildcard. Whoever is in `syncers` can allow a held change, so check which automation accounts are there.

!!! danger "Never issue a person's certificate from etcd's CA"
    etcd takes every certificate of its CA as a client. One with the common name `root` could act as its root user. The
    service refuses to start if both keys name the same CA, or if one CA signed the other.

A source is synced at its `interval` (default `10m`, `1m` to `24h`, on the service or on one source), at the service's
start (which refuses to serve with no snapshot at all), when NetBox or Nautobot sends a webhook for a source that names
a `webhook_secret_ref`, and on demand with [`port49-inventory sync`](#who-may-sync). When `policy_file` changes, the service publishes
the devices it has with the new policy. It doesn't read NetBox or Nautobot for that, so it works while they are down.

**Size `interval` to how long a change may wait.** No measured NetBox or Nautobot release sends a refused delivery again
at its defaults ([NetBox](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L33-netbox.md),
[Nautobot](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L33-nautobot.md)). When a webhook is lost,
a newly racked device cannot be admitted for up to one `interval`.

### When a source fails {#when-a-sync-fails}

If a source fails, port49-inventory reads it again after 5 minutes, or at its `interval` if that is shorter, until it
works again. It doesn't read the other sources more often. If a sync is refused, it reads all sources again that soon,
because a device may have moved from one to another. If devices share a name or an address, it reads only their sources.
With 20,000 devices and the default `page_size`, one read of NetBox or Nautobot is about 44 requests. Virtual machines are
a second list, with requests of its own.

**If NetBox, Nautobot or a proxy limits requests,** it answers 429 or 503 and can say how long to wait (`Retry-After`).
port49-inventory then leaves that source alone for that long, at most one hour. The log says until when the first time, and not for each further wait. A webhook waits too, and its
change is read afterwards. `port49-inventory sync` reads the source at once.

**If one of several sources fails,** port49 keeps the devices it last read from that source and goes on updating from the
others. Logins go on, and
[port49_inventory_sync_failing](../reference/alerts.md#port49_inventory_sync_failing) stays at 1. This also holds after a
restart of port49-inventory, if it last read the source less than 24 hours before.

!!! warning "A device that you remove from the failing source stays in port49"
    This includes a stolen one. port49 learns of the removal when the source answers.

**Don't restart port49-inventory during a long outage.** If the last good read is more than 24 hours old at a start,
port49-inventory publishes no change from any source until the failing one answers. The log says from when on that would happen.
It also waits for the failing source if:

- port49 has no device from that source yet
- `source_reads.json` or `connection_changes.json` in `state_dir` is missing or damaged, for example after an update from a version without them

Logins still go on. Get the source working again. If it is gone for good, take it out of `port49-inventory.yaml`. That removes
its devices from port49, so it needs a [`safety.max_removed_percent`](../reference/config/port49-inventory.md#safety-max_removed_percent)
of 100 in port49-inventory, and enough in each port49d's own limit. Set both back afterwards.

**`port49-inventory sync` goes on without a source that fails.** If you took a stolen device out of a file while NetBox is
down, run it, and the removal is published. It names each source that it has no answer from and exits 3. If a device moved from the failing source
to another one, the sync is refused, and the message says how to let the other changes through. `--dry-run` and
`--allow-changes` need an answer from every source.

??? info "If you run the command from a script or a schedule"
    Exit code 3 isn't a crash. Running the command again doesn't help for a source that is down: port49-inventory reads that one
    again by itself. If the output says that a source was not read because another one used up `sync_timeout`, run it again.

    - **systemd:** set `SuccessExitStatus=3`, as long as you use the alert
      [port49_inventory_sync_failing](../reference/alerts.md#port49_inventory_sync_failing).
    - **Kubernetes:** a Job takes every code but 0 as a failure and starts again, up to `backoffLimit`, 6 by default. Set
      `backoffLimit: 0`, or a `podFailurePolicy` for 3.

### The token's permissions {#token-permissions}

Give the token's user **view** permission on these, and nothing else:

| For | NetBox | Nautobot |
|---|---|---|
| Every source | `dcim.device`, `dcim.platform`, `dcim.devicerole`, `dcim.site`, `ipam.ipaddress` | `dcim.device`, `dcim.platform`, `extras.role`, `extras.status`, `dcim.location`, `ipam.ipaddress` |
| `addresses.interfaces` or `addresses.all_interfaces` | `dcim.interface` | `dcim.interface` |
| `filter.tags` | `extras.tag` | `extras.tag` |
| `virtual_machines` | `virtualization.virtualmachine` | `virtualization.virtualmachine`, `virtualization.cluster` |
| `virtual_machines` with interface addresses | `virtualization.vminterface` | `virtualization.vminterface` |
| The tenant in `map` | `tenancy.tenant` | `tenancy.tenant` |
| `location_type.` in `map` | none | `dcim.locationtype`, and `dcim.location` for every location |
| `site.region.` in `map` | `dcim.region`, for every region | none (use `location_type.`) |
| `site.group.` in `map` | `dcim.sitegroup`, for every site group | none (use `location_type.`) |

If one is missing, NetBox and Nautobot mostly answer with an empty value and no error. port49 compares the number
of empty values with a second count at every sync. If the token can't see something that the source's `map`, `filter` or
`addresses` uses, the sync fails, even for one device that port49 serves. The log names the field, some of the devices and the
permission to add:

```text
the token can't see the platform of 412 devices (leaf-01, leaf-02, leaf-03 and 409 more). If port49 went on, it could not
serve these devices, so this sync changed nothing. A device removed from NetBox also stays in port49 until this is fixed.
In NetBox, give the token's user view permission on dcim.platform.
```

- Logins go on with the last inventory. Fix the token soon: **while the sync fails, a device that you remove from NetBox or
  Nautobot stays in port49 too.**
- If you can't change the token now and the devices are new, keep them out with the source's `filter`, for example by
  status. The next sync then goes on, and removals work again. This doesn't help with `role` and `site` on NetBox: it
  refuses the whole list, whatever the filter says.
- If you don't need an attribute such as `role`, you can leave it out of `map` and don't need its permission.

**Up to 3 new devices don't stop the sync.** If someone adds a switch whose platform the token can't see, for example because its
permission is limited to some platforms, port49 leaves that device out and goes on with the rest:

```text
source netbox: 1 device is left out, because the token can't see its platform: sw-junos-1. Its logins through port49 fail. The token's user may not see every platform: in NetBox, widen the permission on dcim.platform so that it covers this one. The other devices go on as usual
```

The ticket alert [port49_inventory_devices_hidden](../reference/alerts.md#port49_inventory_devices_hidden) fires after 10 minutes.
The limit is for each source, virtual machines included. The sync still fails:

- at the first sync;
- if the filter reads the field;
- for `role` and `site` of devices on NetBox;
- on Nautobot, for a device below a location that the token can't see, if `map` uses `location_type.`;
- if port49 serves the device's name or address now, such as a switch that was replaced and renamed.

**If port49 can't check,** because NetBox or Nautobot doesn't answer that question, the sync goes on. New devices with an empty
platform or attribute are left out until a check works, however many they are. Otherwise a deny that matches on the tenant
could miss a device whose tenant is hidden. The sync fails if such a device has the address of a device that port49 serves, or
if no device would be left.

The log gives the reason, such as `HTTP 403`. If it doesn't go away, make sure that nothing between `port49-inventory` and
NetBox or Nautobot blocks requests to `/api/dcim/devices/` and, for virtual machines,
`/api/virtualization/virtual-machines/`. If you don't need an attribute such as `tenant`, you can leave it out of `map`, and
port49 doesn't check it.

port49 can't notice these, so check them after the first sync:

- **Devices that the token may not see at all**, for example because its permission is limited to one site. Compare the
  number of devices in port49 with the number in NetBox or Nautobot.
- **Interfaces, or addresses on them, that are hidden on some devices only.** If no device has any, the log says so. If
  some had them before, the sync fails. If you removed them on purpose and the devices have other addresses, restart
  `port49-inventory`.
- **On Nautobot, a new device's IPv6 address that is hidden while its IPv4 address is visible**, or the other way round.
  This needs a permission that is limited to some addresses.

### Devices port49 can't serve {#left-out-devices}

port49 finds a device by its address and needs its platform. A device without a platform, or with a name port49 can't
print safely, is left out of the inventory. A device without an address is kept, but no login on it can work. The
service's log has one line for each reason. It appears once after each restart, and again when the devices change:

```text
source netbox: 500 devices have no address, so port49 can't serve them: pdu-001, pdu-002, pdu-003 and 497 more (port49-inventory sync --show-left-out lists them). Ignore the ones nobody needs to log in to. Give each of the others a primary IP
```

When devices are added to the list, the line names the new ones. To see every device, run
`port49-inventory sync --show-left-out` on the service's host.

A device whose name can't be printed is shown by its ID: a number in NetBox, such as `ID 1234`, and a longer one in
Nautobot, such as `ID 2f1c7a3e-0000-4000-8000-00000000000a`. To find it, open `dcim/devices/<ID>/` under the source's
`url`. For `ID 7 (virtual machine)`, open `virtualization/virtual-machines/7/` instead. A device from a file source is
shown by its place in the file, counted from 0, such as `#3`.

When a device that port49 served loses its address or is left out, the log names it and the ticket alert
[port49_inventory_served_device_lost](../reference/alerts.md#port49_inventory_served_device_lost) fires.

#### Keeping PDUs out of port49 {#filter-devices}

For PDUs and other devices nobody logs in to, the line is normal, and you can ignore it. To keep them out of port49, tag
every device that port49 should serve and name that tag in `filter.tags`: the tag's slug, or its name on Nautobot.

!!! warning "A filter can take working devices out"
    - **A device without the tag is removed.** A working device you forgot to tag loses its logins, and the log doesn't
      name it. The steps below help you find it first.
    - **`filter.has_primary_ip: true` hides a loss.** A device that loses its primary IP is then removed by the filter.
      The log doesn't name it, and the alert above doesn't fire. port49 also can't see then that a name is there
      [twice](#duplicates).

1. Tag the devices, set `filter.tags` and restart the service, with the limits as they are.
2. If the sync is refused, its line in the log says how many devices the filter would remove, such as `removes 500 of
   2500 devices`. If that is more than the devices you want out, some are missing the tag. Find them before you go on.
   Everything keeps working meanwhile, but no other change arrives.
3. Raise both limits ([how](#a-deliberate-large-removal)), and lower them again after the sync.
4. Run `port49 inventory diff --service URL ... --from SEQUENCE` with the sequence from before. It lists each removed
   device.

If the sync isn't refused in step 1, go straight to step 4.

### Two devices with the same name or address {#duplicates}

port49 tells devices apart by name and address, and who may log in depends on the name. If two devices share one, the sync
publishes nothing, and every device stays as it was. NetBox allows both: the same name in two sites, and the same address
in two VRFs. The log names them in one line:

```text
source netbox: 2 device names are there more than once, so port49 can't tell the devices apart: pdu-1 (ID 12, site dc1; ID 57, site dc2, no address), sw-1 (ID 8, site dc1; ID 31, site dc2). Give each device its own name. ...
```

A longer list is cut. `port49-inventory sync --show-left-out` on the service's host lists every one.

- **Someone logs in to both:** rename one, or give it its own address. If your policy names the device you rename, change
  it there too. If port49 serves that device already, the new name at the old address raises
  [an alert](../reference/alerts.md#port49_inventory_address_moved).
  For a device on TLS, look at its certificate first: it must have
  [the device's name or address](../operate/tls.md#how-a-device-is-identified). If it has only the one you change, port49d
  refuses the device until it has a new certificate.
- **Nobody logs in to one of them:** keep it out with [`filter.tags`](#filter-devices). First tag every device that port49
  should serve.
- **It is one device in two sources:** take it out of one.

Devices that share a name and all have no address don't stop the sync. They are left out, and listed with
[the others](#left-out-devices). As soon as one gets an address, the sync stops until each has its own name.

### A NetBox or Nautobot source

Most fleets need no custom fields. This is enough to start:

```yaml
sync:
  - name: netbox
    type: netbox              # or nautobot
    url: https://netbox.example.com
    ca_file: /etc/port49-inventory/source-ca.pem
    token_secret_ref: file:/etc/port49-inventory/source-token
```

port49 reads only active devices unless you set `filter.status`. The service honors `HTTPS_PROXY` and `NO_PROXY`
for each source. Every key is in the [service reference](../reference/config/port49-inventory.md).

#### Do I need a custom field? {#custom-fields}

Only in two cases:

- Your policy matches on something port49 can't read from a built-in field, such as `pci` or a rack.
- You move devices from a shared key to TLS one by one.

The name, address, platform, site, role and tenant, on NetBox the region and site group, and on Nautobot the site above a room, need none. The same
holds for virtual machines:

| What port49 needs | Where it comes from | Custom field? |
|---|---|---|
| Name | The device's name | No |
| Address | The primary IP. Set `addresses.interfaces` if devices connect from another interface, such as a loopback. | No |
| Platform | NetBox: the platform's slug. Nautobot: the platform's network driver. | No. In Nautobot, set the network driver on each platform. If your platform names have no spaces, you can map `platform: platform.name` instead. Use `platform_aliases` if your name differs from port49's. |
| `site` and `role`, for policy scopes | NetBox: the site and role slugs. Nautobot: the role's name, and the name of the location the device is in, not its parent. | No |
| The site above a room or a building (Nautobot) | The nearest location of a type you name, with `location_type.Site` in `map` ([how](#site-above-a-room)) | No |
| The tenant | NetBox: `tenant.slug` in `map`. Nautobot: `tenant.name` ([how](#tenant)) | No |
| NetBox's region or site group | The outermost one or the whole path, with `site.region.top`, `site.region.path`, `site.group.top` or `site.group.path` in `map` ([how](#region)). Nautobot has none: use `location_type.<type>` or a custom field. | No |
| Anything else a policy scope matches, such as `pci` | A custom field you name in `map` ([how](#own-field)) | **Yes** |
| Shared key | Never from the source. Set it in the policy's `key_groups:`, by address range, attribute or device name. | No |
| TLS instead of a shared key | `transport: tls` on the source, or a field you name in `transport_field` ([how](#synced-transport)) | No, or one text field if you move over gradually |

!!! warning "Nautobot: two locations with the same name are one `site`"
    If two sites each have a location named "Room 1", devices in both get `site: Room 1`. A scope for that `site` then
    gives access to both rooms. [Read the site above the room](#site-above-a-room) instead, or give each room its own
    name.

**Check these first.** Each device needs a name without spaces, a platform and a primary IP.

- A device without a usable name or platform is left out, and one without an address can't log in. The service's log
  [says how many there are](#left-out-devices), and `port49-inventory sync --show-left-out` lists them.
- Two devices with the same name or the same address [stop the whole sync](#duplicates). Nothing changes until you fix it.

To read only your network devices, tag them and set `filter.tags`. A device you forget to tag
[loses its logins](#filter-devices).

**Virtual firewalls and routers** are often kept as virtual machines. port49 reads those only if you ask for them
([how](#virtual-machines)).

**Devices behind NAT** work only if each one has its own fixed address that port49 sees. If your source doesn't hold that
address, list the device in a `type: file` source with it. `port49 ssh` connects to the same address, so the device must
accept SSH there.

One name in two sources stops the sync, so keep that device out of the synced source. A filter can only choose what to
keep: give a tag to every device you want synced, leave it off this one, and set `filter.tags`.

##### The site above a room (Nautobot) {#site-above-a-room}

By default `site` is the location the device is in. If your devices are in rooms or buildings, name the type of location
you want as the site. In `port49-inventory.yaml`, add a `map` to the source, beside its `url`, and restart
port49-inventory. A `map` replaces the built-in one, so name `platform`, `site` and `role` too:

```yaml
    map:
      platform: platform.network_driver
      site: location_type.Site
      role: role.name
```

port49 starts at the device's own location and goes up to the nearest one of the type `Site`. Use the type's name as
Nautobot shows it, with the same upper and lower case. Example:

| The device is in | `site: location.name` (default) | `site: location_type.Site` |
|---|---|---|
| `Room 1`, in `Building A`, in the site `dc1` | `Room 1` | `dc1` |
| `Room 1`, in `Building B`, in the site `dc2` | `Room 1`: **the same site as the line above** | `dc2` |
| the site `dc1` itself | `dc1` | `dc1` |
| the region `emea` | `emea` | not set |

A policy scope can then name the real site:

```yaml
scopes:
  - name: dc1_switches
    match: {site: dc1}
    on_missing: exclude
```

- The last device in the table has no site above it. The log names such devices, and the scope's `on_missing:` decides
  about them ([Policy](policy-rules.md#on_missing)).
- If Nautobot has no type of that name, the sync fails, and the log lists the types there are.
- Two sites with the same name are still one `site`.
- The token needs two more permissions: every location, and the location types
  ([The token's permissions](#token-permissions)).

**On a running system, don't change `site` first.** Scopes and key groups that match the old values stop matching. People
lose access, a deny on such a scope no longer holds, and devices can get another shared key, so their logins fail. Do this
instead:

1. Add the new value under another name, such as `main_site: location_type.Site`, and **keep `site` as it is**. Restart
   port49-inventory.
2. Run [`port49-inventory sync`](#who-may-sync), and wait until every port49d uses the inventory it
   names ([`port49_inventory_bundle_sequence`](../reference/metrics.md)). If the policy changes before that, its scopes
   match no device. Then save the inventory with
   `port49 inventory export --service URL ... --verify-key FILE --out inventory.yaml`.
3. In a copy of the policy, change the scopes to match `main_site`. If the rooms of a scope are in two sites, name both:
   `main_site: [dc1, dc2]`. **Leave `key_groups:` as they are:** they go on matching `site`, and the devices keep their
   keys.
4. Check the copy with both commands before you use it:

    ```sh
    port49 policy diff --old policy.yaml --new policy-new.yaml --inventory inventory.yaml
    port49 inventory diff --policy policy.yaml --new-policy policy-new.yaml inventory.yaml inventory.yaml
    ```

    The first lists who gains or loses access. A site is wider than a room, so people can gain devices: read the lines that
    begin with `access:`, since a gain there doesn't make the command fail. The second must not say `key_ref_changed`: such
    a device would get another shared key, and its logins would fail.

If you change `site` directly anyway and more than 3 devices would get another key, port49-inventory
[holds those devices](#held-changes).

##### The region and site group (NetBox) {#region}

A device is in a region and a site group through its site, and both are trees. Name the value you want in `map`, beside
`platform`, and restart port49-inventory:

```yaml
    map:
      platform: platform.slug
      site: site.slug
      region: site.region.top
      area: site.region.path
```

Example, for a site in the region `amsterdam`, inside `netherlands`, inside `emea`:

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
  ([Policy](policy-rules.md#on_missing)).
- The token needs `dcim.region`, or `dcim.sitegroup`, **for every one**. If it can't see a region above a device's site, the
  sync fails and names the permission. Nothing is published with an empty value, the last good inventory stays in use, and a
  device removed from NetBox stays in port49 until you fix it. Add the permission.
- A region renamed in NetBox, a site that moves to another region, and a region that moves under another parent change no
  device, so no device webhook fires: the next scheduled sync picks them up. For an immediate sync, add `dcim.site`,
  `dcim.region` and `dcim.sitegroup` to the webhook's object types.
- `site.region.path` must fit in 255 bytes. NetBox allows 100 characters in a slug, so three long levels can go over. Then
  the sync fails and names the devices, since leaving the value unset would switch off a deny scope on it. Map
  `site.region.top` instead, or shorten the slugs. The sync fails the same way for a slug that is empty or holds anything
  but letters, digits, `-` and `_`, since a `/` in one would give two regions one path.
- Changing a value on a running system changes every device's value. Don't change `region` from `top` to `path` in place:
  add the new one under another name first, as [for `site`](#site-above-a-room). port49 refuses the change if it leaves
  many devices that nobody can log in to ([why](#nobody-can-log-in)).
- To go back to an older port49-inventory, take these `map` entries out first: it refuses to start with a path it doesn't
  read.
- **Nautobot has no regions or site groups** beyond its tree of locations. `location_type.Region` is the nearest location
  of that type, the innermost one, not the outermost. For a site group, use a location type if the tree has a level for it,
  or a custom field.

##### The tenant {#tenant}

Add the tenant to the source's `map`, beside its `url` in `port49-inventory.yaml`, and restart port49-inventory. A `map`
replaces the built-in one, so name the others too:

```yaml
    map:
      platform: platform.slug   # Nautobot: platform.network_driver
      site: site.slug           # Nautobot: location.name
      role: role.slug           # Nautobot: role.name
      tenant: tenant.slug       # Nautobot: tenant.name
```

```yaml
scopes:
  - name: blue_devices
    match: {tenant: blue}
    on_missing: exclude
```

A device without a tenant is not in this scope. The token must be allowed to view tenants
([The token's permissions](#token-permissions)).

##### Virtual machines {#virtual-machines}

To log in to a virtual firewall or router that NetBox or Nautobot holds as a virtual machine, tag it and add:

```yaml
    virtual_machines:
      filter:
        tags: [port49]
```

Before you restart port49-inventory, filter the list of virtual machines in NetBox or Nautobot by the same tag. It must
show only the machines you log in to through port49.

- **The tags are required**, because most virtual machines are servers that port49 has nothing to do with. `tags: []` reads
  every one. `status` and `has_primary_ip` work as in the source's `filter`, which is for devices only.
- **Keep ordinary servers out.** `max_removed_percent` is a share of everything the source gives. With 3,000 servers beside
  100 network devices, a sync that loses all 100 devices isn't refused. Taking the servers out again is refused until you
  [raise the limits](#a-deliberate-large-removal).
- In Nautobot, a tag is made for certain content types. Virtual machines need one that has them among its content types.
  With another tag Nautobot gives no error, so port49 finds no machine. The log then says `virtual_machines.filter keeps no
  virtual machine`. The sync goes on, so you can also tag the first machine later.
- The source's `map`, `addresses`, `platform_aliases` and transport settings apply to virtual machines too. Each one needs
  a name without spaces, a platform and a primary IP, as a device does. No custom field is needed.
- `site` comes from the virtual machine on NetBox, which fills it in from the cluster. On Nautobot it is the location of the
  cluster. A virtual machine in a cluster without one has no `site`.
- A custom field in `map` must be made for virtual machines as well as for devices.
- If a device and a virtual machine have the same name and the filters keep both, the sync fails and nothing changes.
  Rename one, or take the tag off.
- If the list of virtual machines can't be read, the whole source fails, so that they don't look removed.
- If you listed virtual machines in a `type: file` source:
    1. Compare each one's address, platform, `site`, `role` and transport in the file with what port49 will read. If a
       value that `key_groups` matches on differs, the virtual machine would get another shared key and its logins would
       fail. Name it in the policy's `key_groups:` with the key it has now, such as
       `{match: {name: fw-01}, key_ref: dc1_key}`, for port49d and for port49-inventory.
    2. Turn `virtual_machines` on. The sync then stops, because each name is there twice, and logins go on.
    3. Take them out of the file. If you do this before step 2, they lose their logins in between.
- The token needs more permissions ([The token's permissions](#token-permissions)).
- For changes to arrive at once, the webhook in NetBox or Nautobot must also cover virtual machines.
- With `api: rest` on Nautobot, `site: location.name` can't be read for virtual machines. Use
  `site: location_type.Site`, or leave `api` at its default.

##### A field of your own {#own-field}

Make a custom field on devices in NetBox or Nautobot (text, number or
true/false), then add its key to `map`. A `map` replaces the built-in one. It must have `platform`, and `site` and
`role` too if your policy uses them:

```yaml
    map:
      platform: platform.slug   # Nautobot: platform.network_driver
      site: site.slug           # Nautobot: location.name
      role: role.slug           # Nautobot: role.name
      pci: custom_fields.pci
```

- Use the field's key, not its label. NetBox calls it Name, and Nautobot calls it Key. If no device has a field with that
  key, the log says so once, and the attribute is never set:

    ```text
    no device has a custom field pcl, so the attribute pci is never set there. Compare map.pci in port49-inventory.yaml with the
    field's Key in Nautobot, which is not its label, and check that the field is for devices
    ```

- Values must match exactly, including upper and lower case. For a true/false field, write `pci: true` or `pci: false`
  in the policy.
- Fields that hold a list or link to another record don't work.

A policy scope can then match `pci`. If the field is empty on a device, the attribute is unset there, and the scope's
`on_missing:` decides ([Policy](policy.md)).

**If your platform names differ,** translate them. For example, if your IOS XE devices have the platform `cisco_ios`,
which port49 does not take for IOS XE:

```yaml
    platform_aliases:
      cisco_ios: cisco_iosxe
```

Do this only if every device on that platform runs IOS XE. If some run classic IOS, give the IOS XE devices their own
platform in NetBox or Nautobot instead. Without the translation, port49 sends those devices no privilege level, and a
scope that matches `cisco_iosxe` leaves them out.

Restart the service after you change its configuration.

Custom fields decide access here, so limit who can edit them
([Who may write the inventory](#who-may-write-the-inventory)).

#### TLS for synced devices {#synced-transport}

Synced devices use a shared key unless you say otherwise. To move a fleet to [TLS](../operate/tls.md) one device at a
time:

1. In NetBox or Nautobot, make a **text** custom field on devices, such as `tacacs_transport`. Leave it empty.
   port49 has not been tested with a selection field.
2. Name it in the source, and restart `port49-inventory`:

    ```yaml
        transport_field: custom_fields.tacacs_transport
    ```

    Nothing changes yet. The service's log says `no device has a value in custom_fields.tacacs_transport`, which is
    expected while the field is empty everywhere.

3. Move one device, as described [below](#move-one-device). Every device with an empty field stays on its shared key.
4. When nearly all have moved, add `transport: tls` to the source. Empty then means TLS. First write `tcp` on each device
   that must keep its shared key. More than 3 devices are held until you [allow the change](#held-changes).

A fleet that is all on TLS needs only `transport: tls`, with no custom field.

##### Move one device {#move-one-device}

Logins to the device can fail during the move, so keep a local account and the console at hand. On IOS XR the console
[refuses that account too](devices/cisco-ios-xr-details.md#break-glass-while-port49d-answers) while port49d answers. What a device does when
one of its two servers declines it, and whether it tries the other, has not been measured for this move.

1. Give the device its certificate, start the TLS listener, and add the TLS server on the device beside the old one, as in
   [steps 1 to 3 of the TLS page](../operate/tls.md#migrating-a-device-from-tcp-to-tls). Until step 3 below is done,
   port49d declines the device on the TLS port.
2. Write `tls` in the device's field.
3. Wait for the next sync, which can take up to
   [`interval`](../reference/config/port49-inventory.md#interval) (10 minutes by default), and then for port49d's next
   poll (30 seconds by default). To start the sync at once, run
   [`port49-inventory sync`](#who-may-sync). From then on port49d declines the device on the old port, and the
   [`transport_changed`](../reference/alerts.md#port49_inventory_transport_changed) alert opens a ticket for the move.
4. Log in. The login's record in the decision log names the device and has `device.transport: tls`. Then remove the old
   server, and log in once more before you close the console.

If the device stays on its shared key, check the spelling of the field's key in `transport_field`. The service's log says
`no device has a value in` once after each start, so a misspelled key shows no new line when you write `tls`.

##### What port49 does with the field {#transport-field-values}

| The field says | The device |
|---|---|
| `tls` or `tcp`, in lower case | uses that |
| nothing | uses the source's `transport`, which is `tcp` unless you set it |
| nothing, but the device was on TLS and the source's `transport` is `tcp` | is refused until you write `tls` or `tcp` |
| anything else | is refused until you write `tls` or `tcp` |

Spaces around the value are ignored.

Emptying the field never moves a device off TLS, since that would replace its certificate with a shared key. Neither does
removing `transport: tls` or `transport_field` from the configuration. Only a written `tcp` does. While a device is
refused, its logins through port49 fail. The service's log and port49d's name the device and what to write.

If one sync would refuse more devices than [`max_removed_percent`](#the-removal-bound-max_removed_percent) allows, the
sync is refused and they all keep working. While a sync is refused, no other change arrives either. While only a few
devices are on TLS, the limit isn't reached, and all of them are refused.

Once the source's `transport` is `tls`, deleting the field, or removing `transport_field`, would move every device that said
`tcp` to TLS. A bulk edit that writes `tls` does the same. If more than 3 devices would move,
[port49-inventory holds them](#held-changes) and they go on working.

!!! warning "When a device can still move off TLS with an empty field"
    In the first three cases port49 can't tell that the device was on TLS, because it compares with the last inventory it
    published:

    - **The service lost its state,** both `state_dir` and `mirror_dir`, or got a copy back from before the device moved.
      port49d still has the old inventory, so it records `transport_changed` and its
      [alert](../reference/alerts.md#port49_inventory_transport_changed) fires.
    - **You renamed the device and emptied its field.** port49d sees a new device at an old address, so the
      [address moved](../reference/alerts.md#port49_inventory_address_moved) alert pages, and nothing says
      `transport_changed`.
    - **The device left the inventory and came back** with an empty field.
    - **You moved the device to a file source.** There, an entry without `transport` means `tcp`.
    - **You wrote `transport: tcp` and removed `transport_field`.** That moves every device of the source, and more
      than 3 of them are [held](#held-changes) until someone allows it. Leave `transport: tcp` out of the file: without it, losing
      `transport_field` can't move a device off TLS.

    A field that says `tls` is safe in the first three cases, so write it on every TLS device while the source's
    `transport` is `tcp`.

### Setting it up

[First sync](../operate/first-sync.md) has the steps: the token, the certificate and the signing key, the configs, and the move from a file.

port49d and the broker save the last inventory they applied in [`state_dir`](../reference/config/port49d.md#inventory-service-state_dir), so a
restart needs no service. A file `sequence_went_back` there means that the service
[was restored or lost its state](#changed-keys). port49d removes it.

If the service is down, no device is refused: the fleet keeps authenticating on the bundle in force. The
[alerts](../reference/alerts.md#inventory) tell you the service is failing, its bundle is refused or its snapshot is
stale.

## The removal bound: `max_removed_percent`

A partly available source, a mistyped filter or a short NetBox page would otherwise silently deauthorize the fleet. So
every sync, and every inventory reload in port49d, is **refused** when it takes more than `max_removed_percent` of the
devices in force out of service: removed, newly refused admission, left with no address, or [left with no scope that a
grant uses](#nobody-can-log-in). The default is **10**, on
the service (`safety.max_removed_percent`, or a source's own `safety:`) and in port49d (`inventory.max_removed_percent`).
`0` refuses every removal and `100` turns the bound off.

It doesn't count a device that gets another shared key, transport or address. Those are [held](#held-changes).

### A device that nobody can log in to {#nobody-can-log-in}

A device can lose every grant without leaving the inventory. Its platform or an attribute such as `site` or `region`
changes in NetBox or Nautobot, and no scope that a grant uses selects it any more. Nothing is wrong with the device, but nobody can
log in to it through port49. port49 says so, once for the change:

```text
! nobody can log in to mx1 any more: no scope with a grant selects it now. Check its platform and attributes in the source, or change the scope
```

The line is in `port49 inventory diff`, in the log of port49-inventory and of port49d, and in the answer of
`port49 inventory sync` (`no_access` in `--json`). With many devices it counts them and names the first ten.

A few devices are published. Many are refused, as a removal is: such a device counts toward `max_removed_percent`, on the
service and in port49d, each device under one reason only. The refusal names them:

```text
the new inventory removes 12 of 400 devices and refuses 0 more, and nobody could log in to 40 more (13%), more than inventory.max_removed_percent (10%); nobody could log in to: mx01, mx02, mx03, mx04, mx05 and 35 more, because no scope with a grant selects them now; ...
```

What to do: check the device's platform and attributes in the source of truth. If the change is a mistake, fix it
there. If you took the device out of every scope on purpose, nothing more is needed.

These never count:

- a device that had no grant before;
- a device port49d could not serve, because it was refused or had no address;
- a device whose grant expired;
- a device that a policy edit alone left without a grant. `port49 policy diff` shows those.

A refused change keeps the last good snapshot serving and raises `port49_inventory_sync_refused` on the service, or
`port49_inventory_file_refused` or `port49_inventory_bundle_refused` in port49d. An empty inventory, and one the policy
admits no device of, are refused whatever the bound says.

`port49 inventory diff` runs the same check offline, on a workstation or in CI, so you can see a refusal before the
change ships. For a ten-device `old.yaml` and a `new.yaml` without the last two devices:

```sh
port49 inventory diff --policy policy.yaml old.yaml new.yaml
```

Look for the final `refused:` line, and a nonzero exit:

```text
bundle sha256:<digest> → sha256:<digest>: +0 device(s), -2, 0 changed
  device removed edge1 (cisco_iosxe)
  device removed edge2 (cisco_iosxe)
  scope all_devices: edge1 left
  scope all_devices: edge2 left
refused: the new inventory removes 2 of 10 devices and refuses 0 more (20%), more than inventory.max_removed_percent (10%); fix the file, or, if the change is meant, raise inventory.max_removed_percent in port49d.yaml and send SIGHUP, which re-reads it with the reload
```

It exits 1 on a refusal. With `--max-removed-percent 20` the same files end with `ok: port49d would take the new
inventory (inventory.max_removed_percent 20%)` and exit 0.

### A deliberate large removal

Decommissioning more than a tenth of the fleet is a planned change. Raise **both** bounds, in this order:

1. If the devices come from the service, raise `safety.max_removed_percent` (or the source's own) in
   `port49-inventory.yaml` and restart the service.
2. In `port49d.yaml`, raise `inventory.max_removed_percent` and send SIGHUP to port49d. This bound is also the only
   check on what port49d's own policy edit does to admission, so it applies to a policy edit that newly refuses or
   quarantines devices.
3. Make the change, watch it apply, and **lower both back**.

Keep the default at 10, not 100. A service's first sync after its state is lost has no earlier bundle to compare to, so
port49d's bound is then the only thing between a partial NetBox page and most of the fleet leaving admission. Do a
deliberate removal in daytime, with the source's owner reachable.

## Held changes of a key, transport or address {#held-changes}

A device that gets another shared key, moves between TCP and TLS, or gets another address can't log in until you change the device too.
One edit in NetBox or Nautobot can do that to many devices, for example a new `site` that a key group matches, or wrong primary IPs. So port49-inventory
lets 3 devices through in an hour
([`safety.max_connection_changes`](../reference/config/port49-inventory.md#safety-max_connection_changes)) and holds the change if more would come:

- **A held device goes on working.** It keeps its old key, transport, platform and attributes, and the same people may log in
  to it. If only its address changed, it keeps the old address, and the rest of the edit applies at once.
- Everything else is published at once, also the removal of a stolen device.
- All the devices of such a change are held, the first 3 too. They stay held until someone allows or undoes the change,
  however long that takes, and later changes are held with them.

`port49-inventory sync --dry-run` lists the devices. The service's log counts them, and the ticket alert
[port49_inventory_changes_held](../reference/alerts.md#port49_inventory_changes_held) fires after 10 minutes.

!!! warning "A held device also keeps its old access"
    If the edit also changes the key or transport and should take people's access away, they keep it while the device is held.
    If the new `site` has a deny, it doesn't apply yet either. To cut access at once, change the policy, or run `port49 revoke` for a person.

!!! danger "A held address that another device has now"
    Three or fewer such changes in an hour go straight through, so you can swap two devices as usual. While a change is held, the address stays with the old device. If `edge-09` has the old address of the held
    `leaf-01` now, port49 still treats it as `leaf-01`: with the same shared key, whoever may log in to `leaf-01` gets into `edge-09`. The page
    [port49_inventory_held_address_claimed](../reference/alerts.md#port49_inventory_held_address_claimed) fires at once. Allow or undo such a
    change first.

**If nobody planned it,** undo the edit in NetBox or Nautobot. The next sync ends the hold.

**If it is planned:**

1. Look at it, on the host of port49-inventory. This publishes nothing:

    ```sh
    sudo port49-inventory sync --dry-run
    ```

2. It prints one line for each held device. Compare them with what you planned. Moves from TLS to the
   shared key come first, because they are less secure.
3. Run the same command with `--allow-changes ID` and the ID from step 1. Only the changes on that list go through. An edit
   that someone made since stays held, with a new ID.
4. Change the devices. **Their logins through port49 fail between step 3 and this step,** so keep the batch small and have the
   local login ready. For TLS, leave the old server on the device until the new one works.

To do this from another computer, use `port49 inventory sync` with the same flags ([who may sync](#who-may-sync)).

A script that changes a device before step 3 locks port49 out of it until then. With `--json`, the ID is in `allow_id`.

**Example: move 40 switches to TLS.** The switches trust port49's CA and have certificates
([Migrating a device](../operate/tls.md#migrating-a-device-from-tcp-to-tls)).

1. Add the TLS server to each switch, and keep the old server.
2. Set the [transport field](#synced-transport) of the 40 switches to `tls` in NetBox or Nautobot. After the next sync they are
   held, and nothing has changed for anyone.
3. See whether the list has your 40 switches and no other, let it through, and log in to one of them:

    ```sh
    sudo port49-inventory sync --dry-run
    sudo port49-inventory sync --allow-changes ID
    port49 ssh leaf-01
    ```

4. Remove the old server from each switch whose login works.

**One urgent device behind many held ones:** add `--device NAME` in step 3. Only that device's change goes through. Or undo the
big edit, or allow all of it.

**If a device stays held although you named it,** its new address still belongs to another held device. The command names every
device to allow with it, and exits 1.

**Example: renumber 200 devices.** If you can, give port49 both addresses first, for example with `addresses.interfaces`: a device
that keeps one of its addresses isn't held, so nobody loses a login. Otherwise the 200 are held. Let a few through with
`--device`, change them, and go on with the next. A range that moves within itself goes through as a whole, or from its free end.

**Keep the key groups for the old values** until the change is allowed or undone, and don't delete them from the policy first.
If one is gone, port49-inventory can't hold that device any longer. It then
publishes the new record, and the log names the device. If another group matches the old values, for example
by address range, the devices get that group's key, and their logins fail. port49-inventory logs these devices, and port49d
[refuses that policy](policy.md#changed-keys) if there are more than 3.

**Not counted:** a new version of the same key, and a key set that accepts every key of the old one under the same
`secret_ref`. So you can move a site without failed logins: list the old key under `accept` in the new key set first
([Key rotation](key-rotation.md#device-keys)).

**After a restore:** if `state_dir` comes back from an old backup, port49-inventory compares with the inventory of that day. A
change that was allowed since is held again, **with the key the devices had then**. port49d
[refuses that inventory](#changed-keys) if it would give more than 3 devices an old key, and logins go on. Run
`--dry-run`, and allow the list if the devices have the new keys. Do it at once: a port49d that was
down during the restore, or starts without its own saved inventory, can take the old keys.

Start port49-inventory after a restore only when every source can be read. If one can't be, and the backup is less than 24 hours
old, port49-inventory uses that source's devices from the backup, with any that you removed since. port49d refuses that inventory
and keeps its own until the source answers. But a port49d that was down during the restore, or starts without its own saved inventory,
takes the removed devices back until then.

**If both `state_dir` and the copy in `mirror_dir` are lost,** port49-inventory no longer knows which devices port49d serves. If it
also [can't check what the token may see](#token-permissions) at that first sync, it leaves out every device with an empty field
that `map` uses, such as a router that has no tenant. Logins through port49 fail on these devices until a check works. The log
names them and the reason, and the alert `port49_inventory_devices_hidden` fires after 10 minutes. So before you start the
service again, make sure that it can reach the REST API of NetBox or Nautobot.

<a id="missing-after-lost-state"></a>If more devices are missing than `inventory.max_removed_percent` allows, 10% by default, port49d refuses that inventory, and logins go
on with the one it has. Its log offers to raise the limit. **Don't raise it here:** port49d would then take the inventory, and these logins
would fail. Make the check work, and the next sync brings the devices back.

**In the first hour without `connection_changes.json`** in `state_dir`, for example after the first update, every change of a
key, transport or address is held, even of one device. It stays held until you allow it with `--allow-changes`.

An edit of `key_groups:` in the policy can change many keys too. This limit doesn't count it, but `port49 policy diff` and port49d
[refuse it](policy.md#changed-keys).

**When an address counts:** a device had IPv4 addresses and keeps none of them, or the same for IPv6. So if someone added
wrong IPv6 addresses to devices with IPv4, taking them away again is held too, and needs the ID. Two cases don't count, so check
them yourself before a bulk edit:

- The device keeps an address, but loses the one it connects from. Its logins fail. port49 can't tell which of its addresses a
  device connects from, so it can't warn you.
- The device gets one more address that sorts before the others. `port49 ssh` then connects to that one.

## Changed keys and addresses in port49d: `max_connection_changes` {#changed-keys}

A device that gets another shared key, moves between TCP and TLS, or gets another address can't log in until you change the device too. So port49d
refuses a reload that does this to more than 3 devices
([`inventory.max_connection_changes`](../reference/config/port49d.md#inventory-max_connection_changes)). Logins go on with the
previous inventory.

!!! warning "Removals wait too"
    port49d refuses the whole inventory. While it does, a stolen device that you remove stays in port49. To let the removal
    through, undo the change, or allow it.

If the refused inventory gives a device's address to another one, port49d still treats whoever connects from there as the old device. The page
[port49_inventory_held_address_claimed](../reference/alerts.md#port49_inventory_held_address_claimed) fires at once, and the log names both.

**With `inventory_file`,** port49d checks every reload. If nobody planned the change, undo the edit. If it is planned:

1. Compare the list with what you planned:

    ```sh
    port49 inventory diff --policy policy.yaml --config port49d.yaml old.yaml new.yaml
    ```

2. Write the ID that it prints into `port49d.yaml`, and send SIGHUP to port49d:

    ```yaml
    inventory:
      allow_changes: 7f3a91c2d4e5b608
    ```

3. Change the devices. **Their logins through port49 fail between step 2 and this step,** so keep the batch small and have the
   local login ready.

If it was wrong, put the old file back. For 24 hours port49d takes it without an ID.

`port49 inventory diff` exits 1 for such a change, also in a CI job that passed before. Give the job `--config port49d.yaml`,
so that it uses your limit and the ID in `inventory.allow_changes`.

The ID fits only that list of devices. After another edit, port49d prints a new one. You can leave an old ID in the file. If
you change the policy and the inventory together, use the ID from port49d's log line: `port49 inventory diff` checks one after
the other, and can print a different one.

After a restart, port49d goes on with the previous inventory if the file on disk is still exactly the one it refused. If the file changed
while port49d was down, port49d takes it as it is. It then logs the devices, and
[port49_connection_changes_unconfirmed](../reference/alerts.md#port49_connection_changes_unconfirmed) fires.

**With `inventory.service`,** port49d checks this only when it can't rely on the service's own count. Its log line says which case
it is:

- **The service's sequence went back.** It lost its state, or someone restored it from an old copy. Its new inventory can then
  give devices **a key or an address they no longer have**. On its host, run `port49-inventory sync --dry-run`. If that shows
  [held changes](#held-changes), let them through with `port49-inventory sync --allow-changes ID`. Only if it holds nothing, or
  you can't use the service, compare port49d's list with the devices. If the new values are right, use
  `inventory.allow_changes` as above.
- **The service's sequence went back and one of its sources can't be read.** A device that you removed since the backup may be back
  in its inventory, so port49d refuses it, and changes from every source wait. Get the source working again, and it ends by itself.
- **It is the first inventory after an `inventory_file`.** The service had nothing to compare it with. If the new values are right, use
  `inventory.allow_changes` as above. If not, correct them in the source of truth.
- **port49d and the service have different policies.** Give both the same one. port49d then tries the inventory again.

What isn't counted is [the same as in the service](#held-changes).

## Quarantine

Some checks need both the policy and the inventory: a privilege level a platform cannot number, a session reply or role
above the grant's ceiling, and `enable: auto` on a platform whose enable exchange carries no principal. A device racked
tomorrow with a new platform can fail them against a policy that was valid today. Refusing the whole bundle would block
every inventory change fleet-wide, so port49 **quarantines the device**: it is published with
`admission: quarantined` and the reason, and the rest of the fleet moves on.

- port49d's reload line counts them (`inventory reloaded (...): ...; N device(s) quarantined now, M before; ...`), and
  each is logged with its cause at start and at every reload that loads. `port49_devices_quarantined` is the count in
  force. `port49 policy test` ends with `... 0 quarantined, 0 projection refusals`.
- A mint for the device is refused `device_quarantined`, and its connection is **closed without a reply**, as for
  `device_unknown`.

The silence is deliberate: the device falls to its local method, so break-glass works on a quarantined device
([device pages](devices/index.md)). Quarantine means port49 cannot compute a correct policy for the device, not that
the device is suspect. The way out is the change the cause names: a policy edit, an adapter or platform-set change,
or a corrected attribute in the source. Do not weaken a ceiling to make the check pass.

## Verifying a change before it lands

`port49 policy test --policy FILE --inventory FILE` reports quarantines and refusals; the rest is in
[Policy review](policy-review.md). `port49 inventory export --service URL ... --verify-key FILE` writes a verified
copy of the published bundle; without `--from` it accepts an older genuine bundle, so read the header's sequence
first.
