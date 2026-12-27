# L107 — Nautobot

- **Date measured:** 2026-12-27
- **Product and versions:** Nautobot **2.4.43** and **3.2.6**
- **Images:**
  - `docker.io/networktocode/nautobot:2.4.43@sha256:7d61a4b0980d07e9fa6416a90345af1e2ef7d92b274a313769c85eea0a13d79d`
  - `docker.io/networktocode/nautobot:3.2.6@sha256:37c315740a8242de6c0afbbdbd6f4ffa4f421949a16542a2dae61405d2dbd535`
- **Compose files:** `tests/lab/sot/compose/nautobot-2.yml`, `nautobot-3.yml`
- **Run:** `tests/lab/sot/run.sh nautobot-2 sites` and `run.sh nautobot-3 sites`. The recorders and `TestSitesEndToEnd` ended with
  exit 0 on both. `look-at.json` holds only the refused second binding of one address (`vc_ip_dup_bind`), an answer that
  the next rows quote.
- **Capture pointer (the recordings, tool output, not edited):** `tests/lab/sot/sites/nautobot-2/`, `tests/lab/sot/sites/nautobot-3/`
  (the same files as for NetBox)
- **Status:** L107 closed for NetBox 4.7.1, Nautobot 2.4.43 and 3.2.6 (spec §15, row L107)

## Claim

The same as `L107-netbox.md`, for a tree of locations with types.

## Observation (identical on 2.4.43 and 3.2.6 unless said)

| claim | observation |
|---|---|
| a Region named like a site | allowed: a Region `dc1` at the top, and a Site `dc1` under Region `emea` |
| two Sites of one name under different Regions | allowed (`site_dup`: `apac` → `dc1` and `emea` → `dc1` both 201) |
| `Room 1` under Building A and under Building C of one Site, and under Building B of another Site | all allowed |
| a device's `location` over GraphQL | the device's own location with `location_type` and `parent`; the connector walks up the parents |
| without view on `dcim.location`, GraphQL | `location` is `null` on all 15 devices, no error; the locations list is empty |
| without view on `dcim.location`, REST | the device list still names the location; `/api/dcim/locations/` is 403; the location types list is 200 |
| without view on `dcim.locationtype`, GraphQL | each location's `location_type` is `null`, 15 of 15 on devices and 12 of 12 locations; the types list is empty; REST types 403, REST locations 200 |
| a limit of `dcim.location` to `dc1` | the other locations are missing, and a visible location's `parent` can be `null` where the parent is hidden |
| `location=null` / `location_id=null` / `location__isnull=true` | `location=null` is 200 and 0; the other two are 400. A device's location is required |
| a virtual machine's place | `cluster { location }`; `null` for a cluster with none |

### A virtual chassis (stack)

| claim | observation |
|---|---|
| the members | separate devices with a name and a location each; `virtual_chassis { master members }`, `vc_position`, `vc_priority` over GraphQL; `virtual_chassis` is `null` on every device without `dcim.virtualchassis` |
| one management address | the address is bound to a member's interface and is that member's primary |
| the same address as another member's primary | refused, 400 `The specified IP address (10.9.0.1/32) is not assigned to this device.` (`vc_primary_member_2`) |
| the same address again, bound to another member's interface | refused when made (400 `IP address with this Parent and Host already exists.` on 2.4.43; on 3.2.6 `IP address 10.9.0.1/32 already exists in 10.0.0.0/8`), so there is no second binding to try (`vc_ip_dup_bind` 400) |
| what port49 does | `vc-1`, which carries the address, is served; `vc-2` and `vc-3` are listed as `no address` |

Nautobot has no other way to make a stack than the virtual chassis.

### A firewall pair

Two devices with an address each; both served.

### This branch's connector and service (`e2e.txt`, with a policy that has a key group on `site: dc1` and another on 10.0.0.0/8)

- `site` is unset, with the mark, on the 11 devices of the two locations named `dc1` (the Site under `emea` and the Site under
  `apac`); `leaf-dc2` and `room-b` keep `dc2`.
- `location` still reads for those: `Room 1` on `room-a`, `room-c`; unset for a device at its site.
- The sync log said, once each: `the name "dc1" is used by 2 locations (one in apac, one in emea), so site is not set on 11 devices`;
  `2 devices (region-a, region-dc1) have no location of the type "Site" above it`; and `1 location name is used by more than one
  place inside one site ... "Room 1" in a site whose name is shared (in Building A; in Building C)`.
- The dry run printed those lines (the source notes). The real sync published bundle 1.
- Decisions from the bundle: the 11 marked devices are refused `key_group_tie`, in plain words; `leaf-dc2` takes the CIDR key
  `net`; `region-a`, `region-dc1` and `room-b` are refused `no_key_group`, because no group matches them.

### Not measured

- A token without `dcim.location` or `dcim.locationtype` through the connector on the live stack (`e2e.txt` is a full token;
  the recordings hold the answers).
- Which member of a stack may hold the primary address when the master has none: only the master and a non-master with
  no address were made.
