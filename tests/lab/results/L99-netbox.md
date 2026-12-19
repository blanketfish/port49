# L99 — NetBox

- **Date measured:** 2026-12-18
- **Product and versions (from `status.json` `netbox-version`):** NetBox **3.7.8** and **4.7.1**
- **Images:**
  - `docker.io/netboxcommunity/netbox:v3.7.8@sha256:9bf83b350a8956a83cccb11a6bf709fad0780f4e9ec4857adc747d547ade2134`
  - `docker.io/netboxcommunity/netbox:v4.7.1@sha256:59e3e5954d0243d8648f2fa7ba82cf7c7770aaeef392026cca8b21cd67411e74`
- **Compose files:** `tests/lab/sot/compose/netbox-3.7.yml`, `tests/lab/sot/compose/netbox-4.yml`
- **Run:** `tests/lab/sot/run.sh netbox-3.7 fields` and `run.sh netbox-4 fields`, harness commit f21bbe6d. Both ended with
  exit 0 and an empty `look-at.json`.
- **Capture pointer (the recordings):** `tests/lab/sot/fields/netbox-3.7/`, `tests/lab/sot/fields/netbox-4/`
- **Second run, for limited permissions:** `run.sh netbox-3.7 limits` and `run.sh netbox-4 limits` at 57013083. Both ended
  with exit 0 and an empty `look-at.json`. Recordings: `tests/lab/sot/limits/netbox-3.7/`, `tests/lab/sot/limits/netbox-4/`
- **Third run, for regions, site groups and one virtual machine by its id, measured 2026-12-19:** `run.sh netbox-3.7 places`
  and `run.sh netbox-4 places` at ec4081ea. Both ended with exit 0 and an empty `look-at.json`. Recordings:
  `tests/lab/sot/places/netbox-3.7/`, `tests/lab/sot/places/netbox-4/`
- **Credentials:** every password and token was random per run. `run.sh` found none of the values it made in either
  recording. The view-only token, which NetBox issues to the recorder, is `<redacted>` in both.
- **Status:** L99 closed — measured 2026-12-18 (spec §15, row L99)

## Claim

What NetBox returns for a device's tenant and for virtual machines, and what a token that can only view gets with every
permission the connector needs, without each in turn, and with none (spec §15, L99).

## Observation: tenant and virtual machines

| claim | 3.7.8 | 4.7.1 |
|---|---|---|
| a device's tenant, GraphQL | `tenant {id name slug}`: `"blue"`; `null` on a device without one | the same |
| a device's tenant, REST | an object with `name` and `slug` | the same |
| virtual machines, GraphQL | `virtual_machine_list`; `pagination` refused (HTTP 400), so all 124 in one answer | `virtual_machine_list(pagination: {offset, limit})`: 50 to a page |
| virtual machines, REST | 124 over 3 pages of 50, 50 and 24 | the same |
| a virtual machine's fields, GraphQL | `status`, `platform`, `role`, `tenant`, `site`, `cluster`, `primary_ip4`, `custom_fields`, `tags`, and `interfaces` with every address, spelled as on a device | the same |
| `status`, GraphQL | `"ACTIVE"` | `"active"` |
| `site` of a virtual machine made with a cluster only | **filled in from the cluster**: `dc1` | the same |
| `site` when the cluster has none | `null` | `null` |
| a virtual machine with a site and no cluster | taken; `cluster` is `null` | the same |
| a virtual machine named as a device is (`leaf-01`) | taken (201) | taken (201) |
| a cluster's site, GraphQL | `site {slug}` | no `site` and no `scope_type` on the type. REST gives `scope_type` `"dcim.site"` and `scope` |
| webhook on change, create and delete | 3 deliveries, signature valid on each; body `model` = `"virtualmachine"` | the same, but `object_type` = `"virtualization.virtualmachine"` and no `model` |

## Observation: the view-only token

With every permission in the table, each read equals the superuser's, before and after the single removals. A `PATCH` of a
device is refused with 403. Making each permission was answered 201, and turning it off and on again 200.

Without one permission, over GraphQL. The HTTP status is 200 in every row:

| without | 3.7.8 | 4.7.1 |
|---|---|---|
| `dcim.device` | no device, no error | the same |
| `virtualization.virtualmachine` | no virtual machine, no error | the same |
| `dcim.platform` | `platform` is `null`, no error | the same |
| `ipam.ipaddress` | `primary_ip4` is `null` and each interface's `ip_addresses` is empty, no error | the same |
| `dcim.interface`, `virtualization.vminterface` | `interfaces` is empty on a device or a virtual machine, no error | the same |
| `tenancy.tenant` | `tenant` is `null`, no error | the same |
| `virtualization.cluster` | a virtual machine's `cluster` is `null`, no error; its `site` is still there | the same |
| `extras.tag` | **nothing is missing** | `tags` is empty, no error |
| `dcim.devicerole`, `dcim.site` | **devices: an error and no list**: `Cannot return null for non-nullable field DeviceType.role.`, `path` `["device_list", 0, "role"]` (or `site`). Virtual machines: `null`, no error | the same |

Over REST, the lists of devices, virtual machines and clusters answer 403 without their own permission. **No other
permission changes them:** a device without `dcim.platform` still names its platform, and the same holds for its address,
role, site, tenant and tags.

With no permission at all, every GraphQL list is empty without an error, and every REST list answers 403.

## Observation: limited permissions

A permission can be limited to some objects. Without a word in the answer, GraphQL then hides the others:

| the token may view | 3.7.8 | 4.7.1 |
|---|---|---|
| no interface, by a limit that matches none | `interfaces` is empty; the REST list is 200 and empty | the same |
| no address, by a limit that matches none | both primary addresses are `null`; the REST list is 200 and empty | the same |
| interfaces named `Management1` only | the other interface is missing | the same |
| IPv4 addresses only | `primary_ip6` is `null` beside a visible `primary_ip4` | the same |
| platform `eos` only | `platform` is `null` on the device with another platform | the same |
| tag `edge` only | nothing is missing | the other tag is missing from the list |
| device `leaf-01` only | the other devices are missing from GraphQL, REST and every count | the same |

Without the permission at all, the REST lists of interfaces and of addresses answer 403. So a 403 means that the
permission is missing, and an empty list proves nothing. With two permissions missing, role and site or role and platform,
the list fails with one error, for the role.

**Counting with `limit=1`.** Hiding platforms, addresses, interfaces or tags changes no count.

| REST filter on devices | 3.7.8 | 4.7.1 |
|---|---|---|
| no platform, tenant, IPv4 or IPv6 address | `platform_id=null`, `tenant_id=null`, `primary_ip4_id=null`, `primary_ip6_id=null` | the same |
| `primary_ip4=null`, `primary_ip6=null` | **ignored: counts every device** | as `primary_ip4_id=null` |
| neither address | `has_primary_ip=false` | the same |
| two filters together | both apply | the same |
| one tag twice with different values | both tags | the same |
| two statuses | either | the same |
| a tag that doesn't exist | 400 | 400 |
| an unknown filter | ignored: counts every device | the same |

**Devices by id.** `?id=..&id=..` gives those that exist and leaves out the rest, also with 50 ids in one request.
GraphQL's `device(id: 1)` gives one device, hidden fields included as `null`.

**A wrong token** is 403 on every path, GraphQL included: `Invalid token` on 3.7.8, and `Invalid v1 token` or `Invalid v2
token` on 4.7.1. A missing permission is 403 `You do not have permission to perform this action.` over REST, and an empty
list over GraphQL.

## Observation: regions and site groups

The regions are `emea` > `netherlands` > `amsterdam`, and `apac` > `amsterdam`. The site groups are `production` > `edge` >
`edge-small`, and `test` > `edge-small`. Both kinds behaved alike wherever both were tried.

| claim | 3.7.8 | 4.7.1 |
|---|---|---|
| one slug under two parents | taken (201), for regions and for site groups | the same |
| a device's site with its region, the region's parent and that one's parent, in one GraphQL list of devices | taken | the same |
| the same on the list of virtual machines, through `site` | taken | the same |
| REST, the list of regions or site groups | each has `slug`, `_depth` and `parent` with its `slug` | the same |
| REST, a device or a virtual machine | its `site` has no region or group | the same |
| REST filter `region=emea` on sites, devices or virtual machines | counts the regions inside `emea` too | the same |
| REST filter `region=amsterdam` | counts both regions with that slug | the same |
| no region | `region_id=null`, or `region=null` | the same |
| no site group | `group_id=null` on sites, `site_group_id=null` on devices and virtual machines | the same |
| a cluster that belongs to a region | no such cluster: `scope` isn't a GraphQL field, and the seed's region was ignored | taken; GraphQL gives `cluster {scope {... on RegionType {slug}}}` |
| a virtual machine in that cluster | `site` is `null` | `site` is `null`, and `region=emea` doesn't count it |

**What a token that can't see a region gets**, over GraphQL with status 200 and no error:

| the token may view | 3.7.8 | 4.7.1 |
|---|---|---|
| no region, without the permission or by a limit that matches none | the site's `region` is `null` | the same |
| `amsterdam` alone, not its parents | `amsterdam` with **`parent: null`**, like an outermost region | `amsterdam` with its parent `netherlands` |
| `emea` alone | `region` is `null` on the sites in the regions inside it | the same |

**REST names them all**, on both releases, for regions and site groups alike:

- `/api/dcim/sites/` gives each site its own region and group, also without `dcim.region` or `dcim.sitegroup` and under
  every limit.
- A region that may be viewed names its parent, hidden or not: `amsterdam` has `_depth` 2 and the parent `netherlands`.
- The list of regions is 403 without the permission. Under a limit it is 200 and only shorter.

So if a site or a region names a region that isn't in the list, the token can't see that region.

The counts of sites, devices and virtual machines without a region don't change with the permission. With every permission
they are the number of nulls over GraphQL: 3 devices and 5 virtual machines. They can't show a hidden parent: with
`amsterdam` alone the site's region isn't `null`, so nothing is counted differently.

**Changes**, as the superuser:

- A renamed region keeps its sites, and they show the new slug.
- If a region is deleted, the regions inside it are deleted too. Their sites stay, without a region. Site groups are the same.
- 4.7.1 refuses to delete `emea` (409) while a virtual machine is in the cluster that belongs to it. Without the virtual
  machine and the cluster the delete is answered 204.

## Observation: one virtual machine by its id

GraphQL's `virtual_machine(id: 1)` gives one virtual machine with the fields of the list, hidden ones as `null` or empty. One
that is gone and one that the token may not view give the same answer, on both releases: status 200, no virtual machine, and
the error `VirtualMachine matching query does not exist.` Over REST it is 404 for one that is gone or that a limit hides, and
403 without the permission.

Hiding the platform, role, tenant, site, cluster or addresses of virtual machines changes no REST count of virtual machines
with that field empty.

### Not observed

- Two outermost regions with one slug, which the run didn't try. Both releases should refuse it, by the constraints of
  `Region` and `SiteGroup` in `netbox/dcim/models/sites.py`. At v3.7.8 the slug is unique with the parent, and alone where
  there is no parent. At v4.7.1 it is unique with the parent, with `nulls_distinct=False`.
