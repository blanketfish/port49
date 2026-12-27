# L107 — Nautobot

- **Date measured:** 2026-12-27
- **Product and versions:** Nautobot **2.4.43** and **3.2.6**
- **Images:**
  - `docker.io/networktocode/nautobot:2.4.43@sha256:7d61a4b0980d07e9fa6416a90345af1e2ef7d92b274a313769c85eea0a13d79d`
  - `docker.io/networktocode/nautobot:3.2.6@sha256:37c315740a8242de6c0afbbdbd6f4ffa4f421949a16542a2dae61405d2dbd535`
- **Compose files:** `tests/lab/sot/compose/nautobot-2.yml`, `nautobot-3.yml`
- **Run:** `tests/lab/sot/run.sh nautobot-2 sites` and `run.sh nautobot-3 sites`. The recorders and `TestSitesEndToEnd` ended with
  exit 0 on both, and `look-at.json` is empty.
- **Capture pointer (the recordings, tool output, not edited):** `tests/lab/sot/sites/nautobot-2/`, `tests/lab/sot/sites/nautobot-3/`
  (the same files as for NetBox)
- **Status:** L107 proposed (not yet in spec §15); with `L107-netbox.md` it covers every platform of the row.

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

1. As seeded, two sites are named `dc1` (one under `emea`, one under `apac`). The sync fails, on a first install too: `map.site: the
   name of more than one place in Nautobot is the same, "dc1" (2 places: in apac, in emea), so port49 can't tell which one a device
   is in, and this sync changed nothing, so nobody gains or loses access. In Nautobot, rename all but one of them, or map site to
   another location type`. `sync --dry-run` prints the same line. No bundle is published.
2. The site under `apac` is renamed `dc1-apac`. The read gives `site=dc1` and `site=dc1-apac` to their devices, `dc2` to `leaf-dc2` and
   `room-b`, and none to `region-a` and `region-dc1`, which are in regions. `location` is `Room 1` on `room-a`, `room-b`, `room-c` and
   none on a device at its site. The log says once that `"Room 1"` is used by more than one place inside the site `dc1` (in Building
   A; in Building C). The dry run and the real sync publish bundle 1, and port49d's decisions are the key `dc1` for the devices of
   `dc1`, `net` for `leaf-dc2`, and `no_key_group` for the others, as the policy says. The Region `dc1` and the Site `dc1` do not clash:
   only locations of the type `Site` are compared.
3. The site under `apac` is named `dc1` again. The dry run and the real sync fail with the same line, and the bundle in force is still
   bundle 1.

### Not measured

- A token without `dcim.location` or `dcim.locationtype` through the connector on the live stack (`e2e.txt` is a full token;
  the recordings hold the answers).
- Which member of a stack may hold the primary address when the master has none: only the master and a non-master with
  no address were made.
