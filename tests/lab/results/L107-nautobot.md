# L107 — Nautobot

- **Date measured:** 2026-12-27
- **Product and versions:** Nautobot **2.4.43** and **3.2.6**
- **Images:**
  - `docker.io/networktocode/nautobot:2.4.43@sha256:7d61a4b0980d07e9fa6416a90345af1e2ef7d92b274a313769c85eea0a13d79d`
  - `docker.io/networktocode/nautobot:3.2.6@sha256:37c315740a8242de6c0afbbdbd6f4ffa4f421949a16542a2dae61405d2dbd535`
- **Compose files:** `tests/lab/sot/compose/nautobot-2.yml`, `nautobot-3.yml`
- **Run:** `tests/lab/sot/run.sh nautobot-2 sites` and `run.sh nautobot-3 sites`. The recorders and `TestSitesEndToEnd` ended with
  exit 0 on both. `look-at.json` is empty on 2.4.43 and has one line on 3.2.6 (see the notes on the run).
- **Capture pointer (the recordings, tool output, not edited):** `tests/lab/sot/sites/nautobot-2/`, `tests/lab/sot/sites/nautobot-3/`
  (the same files as for NetBox)
- **Status:** L107 closed — measured 2026-12-27 (spec §15, row L107)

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
| a member with an address of its own | allowed: `vc-3` has `10.9.0.3/32` bound to its own interface and as its primary |
| what port49 does | each member is a device: `vc-1` and `vc-3`, which carry an address, are served; `vc-2` has none and is listed as `no address` |

Nautobot has no other way to make a stack than the virtual chassis.

### A firewall pair

Two devices with an address each; both served.

### This branch's connector and service (`e2e.txt`, with a policy that has a key group on `site: dc1` and another on 10.0.0.0/8)

The same six steps on 2.4.43 and 3.2.6.

1. As seeded, two sites are named `dc1` (one under `emea`, one under `apac`). The sync fails, on a first install too, and the dry run
   prints the same line: `map.site: the name of more than one place in Nautobot is the same, "dc1" (2 places: in apac, in emea), so
   port49 can't tell which one a device is in, and this sync changed nothing. In Nautobot, rename all but one of them, or write
   another location type for site in map in port49-inventory.yaml. Everyone keeps the access they have. New devices don't arrive, and
   a device removed from Nautobot, such as a stolen one, stays in port49 until this is fixed`. No bundle is published.
2. The site under `apac` is renamed `dc1-apac`. The read gives `site=dc1` and `site=dc1-apac` to their devices, `dc2` to `leaf-dc2` and
   `room-b`, and none to `region-a` and `region-dc1`, which are in regions. `location` is `Room 1` on `room-a`, `room-b`, `room-c` and
   none on a device at its site. The dry run and the real sync publish bundle 1, and port49d's decisions are the key `dc1` for the
   devices of `dc1`, `net` for `leaf-dc2`, and `no_key_group` for the others, as the policy says. The Region `dc1` and the Site `dc1`
   do not clash: only locations of the type `Site` are compared.
3. The site under `apac` is named `dc1` again. The dry run and the real sync fail with the same line, and the bundle in force is still
   bundle 1.
4. The location type `Site` is renamed `Campus`. The running service and a service started afresh over the same `state_dir` both fail,
   in the dry run and in the real sync, with the same line: `Nautobot has no location type "Site", so port49 can't tell which location
   is a site, and this sync changed nothing. The token sees these location types: Building, Campus, Region, Room. Write the one that is
   your site in map in port49-inventory.yaml, such as `site: location_type.Campus`, or `site: none` if no policy names site, and
   restart port49-inventory. If a type named "Site" is there and the token can't see it, give the token's user view permission on
   dcim.locationtype, for all types. Everyone keeps the access they have. New devices don't arrive, and a device removed from
   Nautobot, such as a stolen one, stays in port49 until this is fixed`. Bundle 1 stays in force.
5. `site: location_type.Campus` is written, as the line says. The dry run and the real sync read, and bundle 1 is current: the same sites
   have the same names.
6. `site: none` is written instead. The dry run and the real sync publish bundle 2: the attribute `site` is gone from every device,
   and `location` is now the site's name on the devices at a site (`location: dc1`, `location: dc1-apac`; the change lines show it, as the docs say for a device that sits at its site).
   `leaf-02`, `room-a`, `room-c` and `vc-2` are refused (no key group matches), `key_ref_changed` lines marked `!` list `leaf-01`,
   `fw-pair-a`, `fw-pair-b`, `vc-1` and `vc-3` going from key `dc1` to `net`, and `scope dc1_room: room-a left` and `room-c left`.
   This run was made before the check for a lost attribute, with limits of 50 percent and 50 connection changes (`sites_e2e_test.go`). That check
   refuses this change now, by reading: every device that has a `site` loses it, over the limit of 50, and the policy has a key group and a
   scope on `site`. The end-to-end test now expects the refusal, and then the publish with the limit at 100; this note was not re-measured.
   With the default limits (10 percent and 3 connection changes) the sync would be refused too, also by reading. The recorded policy has no
   deny and no second factor, so this run shows what a change of `site` does to that policy only; it does not show a deny or a second factor
   falling away.
   The type is then renamed back.

### This branch's connector with tokens that lack permissions (`sites.json`, `connector` in each case)

With every permission the connector reads 15 devices once the second `dc1` is renamed, and as seeded it stops on the two `dc1`. With a
token that lacks `dcim.location`, is limited to `dc1` or to nothing, or has only `dcim.device`, it stops the sync in both states and
names what it can't see (`the token can't see the location of 15 devices ... so this sync changed nothing`). Without
`dcim.locationtype` it stops at `GET /api/dcim/location-types/ answered HTTP 403: the token works, but its user lacks view permission on
dcim.locationtype`. With no permission, HTTP 403 on devices. No limited token reads a device.

### Notes on the run

- Nautobot's REST `display` of a location lags a rename. After the `apac` Site was renamed `dc1-apac` and back to `dc1`, a REST list
  still gave `apac → dc1-apac` for it, with `name` right, until a later read (seen while the harness looked the location up by its
  display). The probe renames the Site, and on 3.2.6 `look-at.json` holds one line, `rest_devices_depth1 differs between the first run
  with every permission and the last`. That `display` is the cause of the line is not shown by a recording: it fits, and is not
  measured. The connector does not read `display`.

### Not measured

- A token limited to some location types (not locations): no recording has it. A hidden type `Site` is covered by unit tests only.
- Which member of a stack may hold the primary address when the master has none: the master and two non-masters, one with an address
  and one without, were made, not a stack whose master has none.
