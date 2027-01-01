---
title: "Device list: every case"
description: Every case of the sync from NetBox and Nautobot, held changes, the removal limit, TLS per device and the inventory service's keys.
---

# Device list: every case

This page is for AI agents and for anyone who needs every case. For a task, use the menu:
[From NetBox or Nautobot](../install/devices/netbox-nautobot.md), [Add, change or remove a device](../operate/devices/change.md) or
[A sync fails](../troubleshoot/sync-fails.md).

`port49-inventory` (the service) reads NetBox, Nautobot or files, checks the result against the policy, and publishes a signed list, called a
bundle, with a sequence number. port49d and port49-broker poll it, verify the signature and apply a newer bundle. NetBox 4.x and Nautobot 2.x and
3.x are supported.

With Helm, the commands on the pages use the release name `port49`. With another one, replace `port49-` at the start of each name.

## When it syncs {#when-it-syncs}

- Every [`interval`](../reference/config/port49-inventory.md#interval): `10m` by default, from `1m` to `24h`, for the service or one source.
- At the start of the service, and on SIGHUP. The service reads its configuration only at a start.
- When a webhook arrives for a source with [`webhook_secret_ref`](../reference/config/port49-inventory.md#sync-webhook_secret_ref).
- When someone runs [`port49-inventory sync`](../reference/commands/port49-inventory.md#port49-inventory-sync) or
  [`port49 inventory sync`](../reference/commands/port49.md#port49-inventory-sync).
- When [`policy_file`](../reference/config/port49-inventory.md#policy_file) changes, the service publishes the devices it has with the new policy. It
  doesn't read NetBox or Nautobot for that, so it works while they are down.

port49d and the broker poll every 30 seconds
([`inventory.service.poll_interval`](../reference/config/port49d.md#inventory-service-poll_interval)). They save the last bundle they applied in
[`state_dir`](../reference/config/port49d.md#inventory-service-state_dir), so they can restart while the service is down. A file
`sequence_went_back` there means that the service was restored or lost its state. port49d and the broker each keep one, and remove it when they apply a list that ends the doubt.

One read of 20,000 devices is about 44 requests at the default [`page_size`](../reference/config/port49-inventory.md#sync-page_size). Virtual machines are
a second list with requests of their own.

### Webhooks {#webhooks}

- The service takes `POST /v1/webhook/<source name>` on [`webhook_listen`](../reference/config/port49-inventory.md#webhook_listen), with the content type
  `application/json`, at most 1 MiB, and an HMAC-SHA512 of the body in `X-Hook-Signature`. The secret has 32 to 255 printable characters.
- A delivery's timestamp must be within 5 minutes of the service's clock, so both hosts need NTP.
- In the lab a change was published about 2.5 to 4 seconds after the edit, with a private CA on both products. port49d has it after its next poll.
- NetBox by default, and Nautobot, don't send a refused or lost delivery again. The scheduled sync picks the change up.
- For virtual machines, add their object type. A renamed region, a site that moves to another region and a region that moves under another parent
  change no device, so no device webhook fires. The scheduled sync picks them up, or add `dcim.site`, `dcim.region` and `dcim.sitegroup`.
- The webhook listener takes 256 connections, 64 from one address. Many workers or a proxy in front of the source share their address's 64; the next connection from it is closed and counted in `port49_connections_refused_total`, and the change waits for the next sync.
- The shipped `compose.inventory.yaml` publishes only the metrics port, and the Helm chart's Service has only the API port. A webhook port there needs
  a change of your own, and isn't tested.

### Who may do what {#who-may-sync}

| Who | Certificate | May |
|---|---|---|
| port49d | the one it has for etcd, from [`client_ca_file`](../reference/config/port49-inventory.md#client_ca_file) | read the list |
| port49-broker | the same, with its name under [`brokers`](../reference/config/port49-inventory.md#brokers) | read the list, start a sync in a person's name, and ask about it |
| root and the service's own user, on its host | none | start a sync, approve what waits |
| A person | none: they never connect | `port49 inventory sync` through their agent and a broker, with the right `sync_inventory`. Approving also needs a touch of their security key |

Names are exact: `cn:<name>` or a certificate's URI SAN such as `spiffe://...`. `*` is no wildcard. The broker tells the service whom it asks for, from the
certificate that signed them in, and the service writes both names in its log. With containers, whoever may use Docker on the host can approve what waits. With
Helm, whoever may run `kubectl exec` in the pod can. The service logs a local caller as `local` with the user's number. The person is in the log of
`sudo` or in the audit log of Kubernetes.

### Exit codes {#exit-codes}

`port49-inventory sync` exits 0 when it worked, 3 when a source couldn't be read and the others were published, and 1 otherwise. Running it again
doesn't help for a source that is down, because the service reads that one again by itself. If the output says that a source wasn't read because another
one used up [`sync_timeout`](../reference/config/port49-inventory.md#sync_timeout), run it again.

- **systemd:** set `SuccessExitStatus=3` in a unit that runs it, as long as you use the alert
  [`port49_inventory_sync_failing`](../reference/alerts.md#port49_inventory_sync_failing).
- **Kubernetes:** a Job takes every code but 0 as a failure and starts again up to `backoffLimit`, 6 by default. Set `backoffLimit: 0`, or a
  `podFailurePolicy` for 3.

With `--json`, the ID of a held change is in `approve_id`, and devices that nobody can log in to are in `no_access`.

## What is read {#what-is-read}

- The built-in `map` is `platform.slug`, `site.slug`, `role.slug`, `location.slug` for NetBox, and `platform.network_driver`, `location_type.Site`, `role.name`, `location.name` for Nautobot. A
  `map` of your own adds to it: a line for `site`, `role` or `location` replaces that one, and `role: none` leaves it out. `location` is the room or building inside the
  site, and is not set for a device that sits at its site. It may repeat in two sites, so write `match: {site: denver, location: room-1}`.
- NetBox tags are matched by slug, Nautobot tags by name. Without [`filter.status`](../reference/config/port49-inventory.md#sync-filter-status), only active
  devices are read.
- A custom field is named by its key. NetBox calls the key "Name" and Nautobot "Key". Text, numbers and true/false work, lists and links to other records
  don't. If no device has a field with that key, the log says so once, and the attribute is never set.
- A device name has 1 to 253 printable ASCII characters and no space.
- Platform names are compared in lower case. These are translated without `platform_aliases`:

| Your name | port49's name |
|---|---|
| `arista_eos`, `arista-eos`, `eos`, `veos`, `ceos` | `arista_eos` |
| `cisco_iosxe`, `cisco_xe`, `cisco-ios-xe`, `cisco_ios_xe`, `ios-xe`, `iosxe` | `cisco_iosxe` |
| `cisco_nxos`, `cisco-nxos`, `cisco-nx-os`, `cisco_nx_os`, `nx-os`, `nxos` | `cisco_nxos` |
| `juniper_junos`, `juniper-junos`, `junos` | `juniper_junos` |

Any other name is kept as it is, and the device gets generic settings: port49 sends it no privilege level, and a scope that matches `cisco_iosxe` leaves it
out. `cisco_ios` isn't translated, because it can be classic IOS. IOS XR and SR Linux need a `platforms:` block in the policy, with the name you use there.

### Devices behind NAT {#nat}

They work only if each one has a fixed address of its own that port49 sees. If NetBox or Nautobot doesn't have that address, list the device in a
`type: file` source with it, and keep it out of the synced source with a tag filter, because one name in two sources stops the sync.
[`port49 ssh`](../reference/commands/port49.md#port49-ssh) connects to the same address, so the device must accept SSH there.

### Change the tag filter of a running service {#tag-filter}

A working device without the tag is removed and loses its logins, and the log doesn't name it.

1. Tag the devices with the new tag, set `filter.tags`, and [try the change](../install/devices/what-the-sync-reads.md#try-a-change). It lists the devices that the
   filter would take out. If one of them should stay, tag it. Then restart the service.
2. More than 10% wait for approval, as `Waiting for approval: 500 devices`. Logins go on, and the rest of the sync goes through.
3. [Approve the list](../operate/devices/held-changes.md#allow-a-held-change) when it is right.
4. Run [`port49 inventory diff --service URL ... --from SEQUENCE`](../reference/commands/port49.md#port49-inventory-diff) with the sequence from before. It
   lists each removed device.

`filter.has_primary_ip: true` hides a loss: a device that loses its primary IP is then removed by the filter. The log doesn't name it, the
alert for lost devices doesn't fire, and port49 can't see that a name is there twice.

### Site, region and room {#places}

| A Nautobot device is in | `location.name` | `location_type.Site` (default) |
|---|---|---|
| `Room 1`, in `Building A`, in the site `dc1` | `Room 1`, and the sync fails: two places are named `Room 1` | `dc1` |
| `Room 1`, in `Building B`, in the site `dc2` | `Room 1`, the same | `dc2` |
| the site `dc1` itself | `dc1` | `dc1` |
| the region `emea` | `emea` | not set |

If two different locations have the name that `site` would get, even one with no device in it, the sync fails and the log
and `port49-inventory sync --dry-run` say which. Rename one in Nautobot, or write another type for `site` in `map`. Two sources that each have a site of one name give the policy one `site`.
If Nautobot has no location type called `Site`, or the token can't see it, the sync fails on every start, lists the types it does see, and gives the pattern
`site: location_type.<type>` to write with the type of your sites; it picks none for you. If the token sees no location type, give it view permission on
`dcim.locationtype`. `site: none` leaves `site` out, for a policy that names no site. A change in which more than one device of a source, and more than
`safety.max_removed_percent`, loses an attribute that a scope or key group names (`site: none`, `role: none`, a wrong custom field) waits for approval, since a deny or a second
factor on that scope would stop applying. The devices stay as they were, the message says which attributes and scopes, and the rest of the sync goes through. Correct the field,
or [approve the list](../operate/devices/held-changes.md#allow-a-held-change) if the change is meant. One cleared flag on a device passes. With `site` left out or read from a custom field, a device that sits directly at its site has the site's name as its `location`.
Each of the other stops leaves the list in force: everyone on it keeps their access, new devices don't arrive, and a device removed from Nautobot, such as a stolen one, stays in port49
until it is fixed. On a first install there is no list yet, and no device is served until then. `location_type.Region` is the nearest region above the device, the innermost one.

| A NetBox site is in | `site.region.top` | `site.region.path` |
|---|---|---|
| `amsterdam`, in `netherlands`, in `emea` | `emea` | `emea/netherlands/amsterdam` |
| `emea` | `emea` | `emea` |
| no region | not set | not set |

- `site.group.top` and `site.group.path` do the same for the site group. A virtual machine is read through its site.
- `site.region.slug` is refused. NetBox lets two regions have one slug under different parents, so a scope for it could give access to both.
- `site.region.path` must fit in 255 bytes. If it doesn't, or if a slug is empty or has anything but letters, digits, `-` and `_`, the sync fails and names
  the devices. Leaving the value out would switch off a deny on it.
- The log counts devices without a value. The scope's [`on_missing`](../reference/config/policy.md#scopes-on_missing) decides about them.
- Before you go back to an older port49-inventory, take these `map` entries out. It refuses to start with a path it doesn't know.

### Change what `site` means on a running system {#change-site}

If you change `site` in place, scopes and key groups that match the old values stop matching. People lose access, a deny on such a scope no longer holds,
and devices can get another TACACS+ key, so that their logins fail. The same goes for changing `region` from `top` to `path`. Do this instead:

1. Add the new value under another name, such as `campus: location_type.Campus`, and keep `site` as it is. [Try the change](../install/devices/what-the-sync-reads.md#try-a-change):
   no device may change its TACACS+ key. Then restart port49-inventory.
2. [Start a sync](../operate/devices/start-a-sync.md), and wait until every port49d has that bundle
   ([`port49_inventory_bundle_sequence`](../reference/metrics.md)). If the policy changes before that, its new scopes match no device. Then save the list with
   [`port49 inventory export --service URL ... --verify-key FILE --out inventory.yaml`](../reference/commands/port49.md#port49-inventory-export).
3. In a copy of the policy, change the scopes to match `campus`. If the rooms of a scope are in two sites, name both: `campus: [dc1, dc2]`. Leave
   `key_groups:` as they are. They go on matching `site`, and the devices keep their keys.
4. Check the copy before you use it:

    ```sh title="On your computer, in your policy folder"
    port49 policy diff --old policy.yaml --new policy-new.yaml --inventory inventory.yaml
    port49 inventory diff --policy policy.yaml --new-policy policy-new.yaml --old inventory.yaml --new inventory.yaml
    ```

    The first lists who gains or loses access. A site is wider than a room, so people can gain devices. Read the lines that begin with `access:`, because a
    gain there doesn't make the command fail. The second must not say `key_ref_changed`: such a device would get another TACACS+ key.

Commands: [`port49 policy diff`](../reference/commands/port49.md#port49-policy-diff),
[`port49 inventory diff`](../reference/commands/port49.md#port49-inventory-diff).

### Virtual machines {#virtual-machines}

- The tags default to `[port49]`, as for devices. `tags: []` reads every machine. `status` and `has_primary_ip` under `virtual_machines.filter` work as in the source's `filter`,
  which is for devices only.
- [`max_removed_percent`](../reference/config/port49-inventory.md#safety-max_removed_percent) is a share of everything the source gives. With 3,000 servers beside 100
  network devices, a sync that loses all 100 devices waits for no approval.
- `map`, `addresses`, `platform_aliases` and the transport settings apply to machines too. A custom field must be made for virtual machines as well.
- On NetBox, `site` is the machine's own, which NetBox fills in from the cluster. On Nautobot it is the location of the cluster. Without one, `site` isn't set.
- A device and a machine with one name stop the sync. If the list of machines can't be read, the whole source fails, so that they don't look removed.
- With `api: rest` on Nautobot, `site: location.name` can't be read for machines. Use `site: location_type.Site`, or leave
  [`api`](../reference/config/port49-inventory.md#sync-api) at its default.
- A Nautobot tag is made for certain content types. With one that doesn't have virtual machines, port49 finds no machine. The log says
  `virtual_machines.filter keeps no virtual machine`, and the sync goes on.

To move machines from a file source to `virtual_machines`:

1. Compare each machine's address, platform, `site`, `role` and transport with what port49 will read. If a value that `key_groups` matches on differs, name the
   machine in the policy with the key it has now, such as `{match: {name: fw-01}, key_ref: dc1_key}`, for port49d and for port49-inventory.
2. Turn `virtual_machines` on. The sync stops, because each name is there twice, and logins go on.
3. Take the machines out of the file. Before step 2, they would lose their logins in between.

### A token that can't see everything {#token-cases}

port49 counts the empty values against a second count at every sync. If the token can't see something that `map`, `filter` or `addresses` uses, the sync fails
and names the field, some devices and the permission. If the token can't be changed and the devices are new, keep them out with the source's `filter`, for
example by status. That doesn't help for `role` and `site` on NetBox, which then refuses the whole list.

**Up to 3 new devices** with something hidden are left out, and the sync goes on. The limit is for each source, machines included. The sync still
fails at the first sync, if the filter reads the field, for `role` and `site` on NetBox, on Nautobot below a location the token can't see, and if port49 serves the device's name or address now.

**If the check itself gets no answer,** the sync goes on. New devices with an empty platform or attribute are left out until a check works, however many
they are. Otherwise a deny on the tenant could miss a device whose tenant is hidden. The sync fails if such a device has the address of a device that port49
serves, or if no device would be left. Make sure that nothing blocks `/api/dcim/devices/` and `/api/virtualization/virtual-machines/`.

port49 can't notice these:

- Devices the token can't see at all. Compare the number of devices with NetBox or Nautobot.
- Interfaces or their addresses hidden on some devices only. If no device has any, the log says so. If some had them before, the sync fails. If you removed
  them on purpose and the devices have other addresses, restart `port49-inventory`.
- On Nautobot, a new device's IPv6 address hidden while its IPv4 address is visible, or the other way round.

## When a source fails {#source-fails}

- The service reads a failing source again after 5 minutes, or at its `interval` if that is shorter. It keeps the devices it last read from it and goes on with
  the other sources. After a refused sync it reads all sources again that soon. If devices share a name or an address, it reads only their sources.
- On 429 or 503 with `Retry-After`, it leaves the source alone for that long, one hour at most. A webhook waits too. `port49-inventory sync` reads the source at once.
- With several sources, if the last good read of one is more than 24 hours old at a start, the service publishes no change from any source until that one
  answers. The same happens if port49 has no device from it yet, or if `source_reads.json` or `connection_changes.json` in
  [`state_dir`](../reference/config/port49-inventory.md#state_dir) is missing or damaged.
- If a device moved from the failing source to another one, port49 has it twice until the failing source answers, and the sync is refused. Take the device out of the one that fails.
- A source that answers with no device, and another source that gives its devices now, is a move: nothing is lost, and the sync goes through.
- `--dry-run` needs an answer from every source, so it fails for a source that answers with no device while port49 still has devices from it, also when they moved
  to another source. Run the sync: it goes through. Once none is left under the old source, `--dry-run` works again. `--approve` needs the sources of the devices it approves.
- A source that has no device in port49 any more, and can't be reached after a restart, holds back every sync. Take it out of `port49-inventory.yaml` before you switch it off
  ([move to another source](../operate/devices/change-source.md)).

## The limit on removed devices {#removal-limit}

There are two limits, each 10% by default: the service's
[`safety.max_removed_percent`](../reference/config/port49-inventory.md#safety-max_removed_percent), the same for every source, and
[`inventory.max_removed_percent`](../reference/config/port49d.md#inventory-max_removed_percent) in port49d and the broker.

- With an inventory file, a reload that removes a single device is allowed while another device stays, whatever the percentage. A limit of `0` refuses even that.
  [`port49 inventory diff`](../reference/commands/port49.md#port49-inventory-diff) judges the same way.
- The service's sync, and port49d's check of the service's list, have no such exception.
- **The service keeps what is over its limit.** Those devices stay as they were, with their records, and the rest of the sync is published. They wait until
  someone [approves them](../operate/devices/held-changes.md#allow-a-held-change) or the source gives them back. An approved removal is named in the signed list,
  and port49d and the brokers leave it out of their own count, but only while their own list is older than the approval. A removal that nobody approved counts, and
  can still be refused there. An approved device stays in the total: 80 approved of 100 and 10 more lost is 10 of 100.
- An empty list is never published or loaded.
- These count as removed: a device that is gone, one that lost its last address, one that the policy now refuses, and one that nobody can log in to any more. Each
  device counts once.
- These don't count as "nobody can log in": a device that had no grant before, one that port49d couldn't serve, one whose grant expired, and one that a policy
  edit alone left without a grant. [`port49 policy diff`](../reference/commands/port49.md#port49-policy-diff) shows the last.
- Keep the default at 10. After the service lost its state it has nothing to compare its first list with, and then port49d's limit is the only thing between a half-read
  NetBox and most devices losing their logins.

## Held changes {#held-changes}

The service lets 3 devices through in an hour
([`safety.max_connection_changes`](../reference/config/port49-inventory.md#safety-max_connection_changes)). If more would change, it holds all of them, the first
3 too. A held device keeps its old key, transport, platform and attributes. If only its address changed, it keeps the old address, and the rest of the edit
applies. Later changes to it are held with it. The alert
[`port49_inventory_changes_held`](../reference/alerts.md#port49_inventory_changes_held) fires after 10 minutes.

**What counts as a change:** another TACACS+ key, a move between TCP and TLS, a device that loses an address it had, and a device whose first address, the one `port49 ssh`
connects to, is another, also by an added address that comes first. The same addresses in another order are no change. An exchange of addresses between devices counts. Changes over several syncs count together within the hour. A device that goes from
a platform port49 knows to another one counts against [`safety.max_removed_percent`](../reference/config/port49-inventory.md#safety-max_removed_percent), with the devices that lose an attribute the policy uses.

**What doesn't count:**

- A new version of the same key, and a key set that accepts every key of the old one under the same `secret_ref`. So you can move a site without failed
  logins: list the old key under `accept` in the new key set first.
- An edit of `key_groups` in the policy, in the service. port49d and `port49 policy diff` refuse that one.
- A device that gets one more address after its first one, or an IPv6 address after its IPv4 one.
- A new site or role, a new device, and a platform that was unknown and is known now.

**A key that comes from the address:** if a device's key comes from a `key_groups` match on its address, an address change would give it another key too. port49 then keeps the old address and the old record together, whole, since the old address needs the old values.

**In the first hour without `connection_changes.json`** in `state_dir`, every change and every removal is held, even of one device, until someone approves it.

**The ID** fits only that list of changes. After another edit there is a new one. An old ID in `inventory.approve_changes` does no harm. If you change the policy and
the inventory together, use the ID from port49d's log, because `port49 inventory diff` checks one after the other. If port49d and the broker both refuse
the first list after a file, set the ID in both configs.

**Undoing** takes no ID for 24 hours, also after a restart. If a planned change was undone by mistake, devices that already have the new key can't log in: put the
newer policy or file back. A port49d that first started after the wrong edit remembers no earlier key and refuses the undo. Add the entry its log prints.

**Key groups for the old values:** if one is gone, the service can't hold the device any longer and publishes its new record. If another group matches the old
values, the devices get that group's key, and logins fail. port49d refuses such a policy for more than 3 devices.

**A range that moves within itself** goes through as a whole, or from its free end.

### While port49d refuses a policy {#refused-policy}

- Access that the policy takes away still ends, because port49-broker applies the policy by itself. On Junos an open session keeps its rights until logout.
- Sessions on a device that the policy quarantines keep their old rights. End them with
  [`port49 revoke --principal`](../reference/commands/port49.md#port49-revoke).
- In a trial, where port49d runs its own broker, everything waits. Use `port49 revoke --principal` if it's urgent.

### At a restart {#restart}

port49d goes on with the previous policy or file if the one on disk is exactly the one it refused. A start refuses no new file. If a new one gives many devices
another key, port49d takes it, logs the devices, and
[`port49_connection_changes_unconfirmed`](../reference/alerts.md#port49_connection_changes_unconfirmed) fires. A port49d that starts for the first time has nothing
to compare with.

### After a restore of the service {#restore}

If `state_dir` comes back from an old backup, the service compares with the list of that day. A change that was approved since is held again, with the key the
devices had then. port49d refuses that list if it would give more than 3 devices an old key.

1. Start the service only when every source can be read. If one can't be and the backup is less than 24 hours old, the service uses that source's devices from
   the backup, with any that you removed since.
2. Run `port49-inventory sync --dry-run`, and approve the list if the devices have the new keys. Do it at once: a port49d that was down during the restore, or starts
   without its saved list, can take the old keys and the removed devices.

If both `state_dir` and [`mirror_dir`](../reference/config/port49-inventory.md#mirror_dir) are lost, the service may also be unable to check at its first sync what the token
may see. Then it leaves out every device with an empty field that `map` uses, such as a router that has no tenant. port49d refuses a list that lacks more than 10%, and its log
offers to raise the limit. Don't: those devices would lose their logins.

## TLS for each device {#tls}

The [page for a person](../operate/devices/move-to-tls.md) has the steps. What each platform does with no port set, and with a TLS server and a plain one side by side:

| Platform | Port with none set | Sends | Mixed list, plain server | Falls to local on an ERROR answer |
|---|---|---|---|---|
| IOS XE | 6049 | leaf and intermediate | connection reset before any header | No |
| EOS | 300 | leaf only | connection reset before any header | Yes |
| Junos | 49 | leaf and intermediate | connection reset before any header | Yes, with `password` after `tacplus` |
| NX-OS | 49 | leaf and intermediate | no connection | Yes |
| XRd | 49 | leaf and intermediate | sends plain TACACS+ headers | No |

!!! warning "A device may still send a plain header"
    We haven't tested whether the three that reset the connection would have sent a plain header if the server had stayed up. port49 doesn't serve a `tls` device on
    the plain listener, but the header is on the wire. Keep the time with both servers short (RFC 9887 section 6.1).

The table is from the lab runs of [L73](lab-register.md#l73). If a device sends only its leaf certificate, put the issuing CA in
[`intermediates_file`](../reference/config/port49d.md#tls_listener-intermediates_file). `port49_tls_server_certificate_lifetime_left_ratio` is above 0 while the
listener's certificate is valid.

- Spaces around the field's value are ignored. While a device is refused, the logs of the service and of port49d name it and what to write.
- Emptying the field, or removing `transport: tls` or `transport_field` from the configuration, never moves a device off TLS. Only a written `tcp` does. The device is
  refused instead. If one sync would refuse more devices than `max_removed_percent` allows, they wait for approval, and all keep working. With only a few devices
  on TLS the limit isn't reached, and all of them are refused.
- With `transport: tls` on the source, deleting the field or `transport_field` moves every device that said `tcp` to TLS. More than 3 are held.
- Writing `transport: tcp` and removing `transport_field` moves every device of the source. More than 3 are held. Leave `transport: tcp` out of the file: without it,
  losing `transport_field` can't move a device off TLS.
- The log says `no device has a value in` once after each start, so a misspelled key gives no new line when you write `tls`.

port49 compares with the last list it published. In these cases it can't tell that a device was on TLS, and an empty field gives it the source's `transport`:

- The service lost `state_dir` and `mirror_dir`, or got a copy from before the move. port49d still has the old list, and
  [`port49_inventory_transport_changed`](../reference/alerts.md#port49_inventory_transport_changed) fires.
- The device was renamed and its field emptied. port49d sees a new device at an old address, and
  [`port49_inventory_address_moved`](../reference/alerts.md#port49_inventory_address_moved) fires.
- The device left the list and came back with an empty field.
- The device moved to a file source. An entry without `transport` there means `tcp`.

## The service's keys {#keys}

The steps are on [A lost or leaked inventory key](../troubleshoot/inventory-key.md).

- **An attacker needs both keys and the service's address.** port49d and the broker take a list only from a server with the service's certificate, and only if it is
  signed. With both, somebody can take devices away, or change their addresses, sites and roles. They can't read or set TACACS+ keys.
- **How long a leaked signing key is accepted.** With systemd and containers, until the reload in which port49d and the broker lose the old public key. With Helm, until
  the restarts of the step that sets `signingPublicKey` are through, because the pods can't be reloaded.
- **With Helm and NetBox or Nautobot down there is no quicker way.** Setting the new public key earlier doesn't help: the first restarted pod waits for devices, and
  the other one goes on with the old key. The new name shuts an attacker out in the meantime.
- **Why the order differs if both leaked.** With systemd and containers the old signing key is out at once. Helm needs a sync for that, and the new name doesn't.
- **What was already delivered stays** until the service signs a newer list.
- With systemd, if `signing-2` and `signing-3` exist, count on: the old key is the one with the highest number.
- Only the service accepts a key from its own `verify_key_files` or from `previousSigningPublicKey`. Once it has published a new list, you can take it out.

### A new name with Helm {#helm-new-name}

The steps use `port49-inventory.port49.svc.cluster.local`, which leads to the same Service as the short name. If the old certificate has that name or a wildcard that covers
it, or if your cluster's domain isn't `cluster.local`, make a Service with another name for the same pod, with `publishNotReadyAddresses: true`, and use its name.
