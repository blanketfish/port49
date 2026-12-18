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

### Not observed

- A permission limited to some objects (a constraint). Each was given or taken away whole.
- The REST lists of interfaces and addresses.
- A wrong token, next to one without permissions.
- Locations on 1.6.32, which has both sites and locations.
