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

### Not observed

- A permission limited to some objects (a constraint). Each was given or taken away whole.
- The REST lists of interfaces and addresses.
- A wrong token, next to one without permissions.
- A region or a site group. The test site has neither.
