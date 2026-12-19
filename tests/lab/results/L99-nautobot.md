# L99 — Nautobot

- **Date measured:** 2026-12-18
- **Product and versions (from `status.json` `nautobot-version`):** Nautobot **1.6.32**, **2.4.43** and **3.2.6**
- **Images:**
  - `docker.io/networktocode/nautobot:1.6.32@sha256:cc1c31b17b263d5b715a1e177ea5f0e16252ce357297ae9e8700a92bf82035b7`
  - `docker.io/networktocode/nautobot:2.4.43@sha256:7d61a4b0980d07e9fa6416a90345af1e2ef7d92b274a313769c85eea0a13d79d`
  - `docker.io/networktocode/nautobot:3.2.6@sha256:37c315740a8242de6c0afbbdbd6f4ffa4f421949a16542a2dae61405d2dbd535`
- **Compose files:** `tests/lab/sot/compose/nautobot-1.6.yml`, `nautobot-2.yml`, `nautobot-3.yml`
- **Run:** `tests/lab/sot/run.sh nautobot-1.6 fields`, `run.sh nautobot-2 fields`, `run.sh nautobot-3 fields`, with the
  scripts as committed in 9f43103a. Each ended with exit 0 and an empty `look-at.json`.
- **Earlier runs:** at f21bbe6d all three stopped before recording anything, because `nautobot-server` takes `-c` for its
  own configuration file, and the view-only user was never made. 9f43103a fixes the script.
- **Capture pointer (the recordings):** `tests/lab/sot/fields/nautobot-1.6/`, `tests/lab/sot/fields/nautobot-2/`,
  `tests/lab/sot/fields/nautobot-3/`
- **Second run, for limited permissions:** `run.sh nautobot-1.6 limits`, `run.sh nautobot-2 limits` and `run.sh
  nautobot-3 limits` at 01ae02c3, each with exit 0 and an empty `look-at.json`. Recordings: `tests/lab/sot/limits/<stack>/`.
  They replace those of 57013083. The statuses and counts are the same, and two reads of virtual machines by tag are new.
- **Third run, for one virtual machine by its id, measured 2026-12-19:** `run.sh nautobot-1.6 places`, `run.sh nautobot-2
  places` and `run.sh nautobot-3 places` at ec4081ea, each with exit 0 and an empty `look-at.json`. Recordings:
  `tests/lab/sot/places/<stack>/`.
- **Credentials:** every password and token was random per run, the view-only one included. `run.sh` found none of them in
  a recording.
- **Status:** L99 closed — measured 2026-12-18 (spec §15, row L99)

## Claim

What Nautobot returns for a device's tenant, for the location tree and for virtual machines, and what a token that can only
view gets with every permission the connector needs, without each in turn, and with none (spec §15, L99).

## Observation: tenant, locations and virtual machines

| claim | 1.6.32 | 2.4.43 | 3.2.6 |
|---|---|---|---|
| a device's tenant, GraphQL | `tenant {id name slug}` | `tenant {id name}` | as 2.4.43 |
| a device's tenant, REST | an object with `name` and `slug` | `{id, object_type, url}`; with `?depth=1` the name too | as 2.4.43 |
| the location tree, GraphQL | not recorded: the devices are on sites | `locations {id name location_type {id name} parent {id name}}` | as 2.4.43 |
| the location tree, REST, no `depth` | – | each location has its `name`, and `parent` and `location_type` as `{id, object_type, url}`; `/api/dcim/location-types/` gives each type's name | as 2.4.43 |
| two rooms of one name under two sites | – | taken: two locations named `Room 1`, with different ids and parents; the devices in them both give `location.name` = `"Room 1"` | as 2.4.43 |
| a device directly in a site, and one in a region | – | both taken | as 2.4.43 |
| virtual machines, GraphQL | `virtual_machines(limit, offset)`: 50 to a page | the same | the same |
| virtual machines, REST | 123 over 3 pages of 50, 50 and 23 | the same | the same |
| a virtual machine's fields, GraphQL | `status`, `platform`, `role`, `tenant`, `primary_ip4`, `_custom_field_data`, `tags`, and `interfaces` with every address, spelled as on a device | the same | the same |
| where a virtual machine is | GraphQL `cluster {site {slug}}`; REST also gives `site`, the cluster's | `cluster {location {id name}}`; REST has no `location` on the virtual machine | as 2.4.43 |
| a virtual machine whose cluster is nowhere | `cluster.site` is `null` | `cluster.location` is `null` | as 2.4.43 |
| a virtual machine named as a device is (`leaf-01`) | taken (201) | taken (201) | taken (201) |
| webhook on change, create and delete | 3 deliveries, signature valid on each; body `model` = `"virtualmachine"` | the same | the same |

## Observation: the view-only token

With every permission in the table, each read without `?depth=1` equals the superuser's, before and after the single
removals, but for the count of running workers in `/api/status/` on 2.4.43 and 3.2.6. With `?depth=1` the token gets less
of the device type and the cluster type, whose permissions it was never given. A `PATCH` of a device is refused with 403.
Making each permission was answered 201, and turning it off and on again 200.

Without one permission, over GraphQL. The HTTP status is 200 and there is no error in every row:

| without | 1.6.32 | 2.4.43 and 3.2.6 |
|---|---|---|
| `dcim.device` | no device | no device |
| `virtualization.virtualmachine` | no virtual machine | no virtual machine |
| `dcim.platform` | **nothing is missing** | `platform` is `null` |
| `ipam.ipaddress` | nothing is missing | `primary_ip4` is `null` and each interface's `ip_addresses` is empty |
| `dcim.interface`, `virtualization.vminterface` | nothing is missing | `interfaces` is empty on a device or a virtual machine |
| `extras.tag` | nothing is missing | `tags` is empty |
| `tenancy.tenant` | nothing is missing | `tenant` is `null` |
| `extras.status` | nothing is missing | `status` is `null` |
| the role | `dcim.devicerole`: nothing is missing | `extras.role`: `role` is `null` |
| the place | `dcim.site`: nothing is missing | `dcim.location`: `location` is `null` on every device and on every cluster that has one, and the list of locations is empty |
| `dcim.locationtype` | – | every location's `location_type` is `null`, and the list of types is empty |
| `virtualization.cluster` | nothing is missing | a virtual machine's `cluster` is `null`, and with it its location |

Over REST without `?depth=1`, the lists of devices, virtual machines, clusters, locations and location types answer 403
without their own permission. **No other permission changes them:** a device without `dcim.platform` still gives the
platform's id. With `?depth=1` on 2.4.43 and 3.2.6, an object the token may not view arrives as
`{id, object_type, url, display}`: `name` (or `address`) is missing, but `display` still shows it.

With no permission at all, every GraphQL list is empty without an error, and every REST list answers 403.

## Observation: limited permissions

A permission can be limited to some objects. Without a word in the answer, GraphQL then hides the others:

| the token may view | 1.6.32 | 2.4.43 and 3.2.6 |
|---|---|---|
| no interface, by a limit that matches none | GraphQL hides nothing; the REST list is 200 and empty | `interfaces` is empty; the REST list is 200 and empty |
| no address, by a limit that matches none | GraphQL hides nothing; the REST list is 200 and empty | both primary addresses are `null`; the REST list is 200 and empty |
| interfaces named `Management1` only | GraphQL hides nothing | the other interface is missing |
| IPv4 addresses only | GraphQL hides nothing | `primary_ip6` is `null` beside a visible `primary_ip4` |
| platform `eos` only | GraphQL hides nothing | `platform` is `null` on the devices with another platform |
| tag `edge` only | GraphQL hides nothing | the other tag is missing from the list |
| location `dc2` only | not recorded | `location` is `null` on every device elsewhere; the location by its id is 404 |
| device `leaf-01` only | the other devices are missing from GraphQL, REST and every count | the same |

Without the permission at all, the REST lists of interfaces and of addresses answer 403. So a 403 means that the
permission is missing, and an empty list proves nothing.

**Counting with `limit=1`.** Hiding platforms, addresses, interfaces, tags, locations or statuses changes no count.

| REST filter on devices | 1.6.32 | 2.4.43 and 3.2.6 |
|---|---|---|
| no platform | `platform_id=null`, `platform=null`; `platform__isnull` is 400 | `platform__isnull=true`, `platform=null`; `platform_id` is 400 |
| no tenant | `tenant_id=null`, `tenant=null`; `tenant__isnull` is 400 | all three |
| no IPv4, or no IPv6 address | **no such filter**: 400 | the same |
| neither address | `has_primary_ip=false` | the same |
| two filters together | both apply | both apply |
| one tag twice with different values | both tags | both tags |
| two statuses | either | either |
| a tag that doesn't exist, or an unknown filter | 400 | 400 |

**Devices by id.** `?id=..&id=..` gives those that exist and leaves out the rest. 20 ids are answered. 50 ids get no
answer, the connection is closed: the server log of one such run on 2.4.43 says `invalid request block size`. GraphQL's
`device(id: "<uuid>")` gives one device, hidden fields included as `null`.

**A wrong token** is 403 `{"detail": "Invalid token"}` on every path, `/api/status/` and GraphQL included. A missing
permission is 403 `You do not have permission to perform this action.` over REST, and an empty list over GraphQL.

**Virtual machines by tag**, as the superuser, over REST (`vm-counts.json`). `port49` is made for devices and virtual
machines, and one virtual machine has it. `edge` is made for devices alone (the seed sends `content_types: [dcim.device]`):

| filter on virtual machines | 1.6.32 (`tag=`) | 2.4.43 and 3.2.6 (`tags=`) |
|---|---|---|
| `port49` | 200, count 1 | the same |
| `edge` | 200, **count 0, no error** | the same |
| a tag that doesn't exist | 400 "Select a valid choice" | the same |

So on 2.4.43 and 3.2.6 a 400 means that there is no such tag, and nothing in the answer tells a tag that virtual machines may
not have from one that none of them has. Their seed answers give `content_types: ["dcim.device"]` back for `edge`. The answer
of 1.6.32 doesn't have the field (its API version is 1.2), so there the limit itself isn't confirmed.

**An earlier run on 1.6.32.** The run at 57013083 had five lines in `look-at.json`: the REST device lists differed between the
first read with every permission and the last, in `last_updated` alone, on all four devices. It moved once, for all four
within 6 ms, about 5 seconds after the seed made a custom field. Nautobot 1.6.32 starts a background job when a custom field is
made, which saves every object the field is for (`provision_field` in its `extras/tasks.py`). So the seed caused it, and reading
doesn't. The script has left a `last_updated` that moved out of its comparison since then.

## Observation: one virtual machine by its id

GraphQL's `virtual_machine(id: "<uuid>")` gives one virtual machine with the fields of the list. Hidden ones are `null` or
empty on 2.4.43 and 3.2.6, and 1.6.32 hides none of them. One that is gone and one that the token may not view give the same
answer on all three: status 200, `{"data": {"virtual_machine": null}}` and no error.

Over REST, `/api/virtualization/virtual-machines/<uuid>/` is 404 for one that is gone or that a limit hides, and 403 without
the permission.

Hiding the platform, role, tenant, place, cluster or addresses of virtual machines changes no REST count of virtual machines
with that field empty. Without `virtualization.cluster` the count of clusters without a place is 403 (`site` on 1.6.32,
`location` on 2.4.43 and 3.2.6). port49 doesn't ask for that one.

### Not observed

- Locations on 1.6.32, which has both sites and locations.
- Whether 1.6.32 keeps the tag `edge` from virtual machines, as above.
- A GraphQL list filtered by a tag. port49 doesn't send one: it reads the whole list with each object's tags, and asks REST
  for the tag only where no object shows it.
