# L107 — NetBox

- **Date measured:** 2026-12-27
- **Product and version:** NetBox **4.7.1**
- **Image:** `docker.io/netboxcommunity/netbox:v4.7.1@sha256:59e3e5954d0243d8648f2fa7ba82cf7c7770aaeef392026cca8b21cd67411e74`
- **Compose file:** `tests/lab/sot/compose/netbox-4.yml`
- **Run:** `tests/lab/sot/run.sh netbox-4 sites`. Both the recorder and `TestSitesEndToEnd` ended with exit 0, and `look-at.json`
  is empty.
- **Capture pointer (the recording, tool output, not edited):** `tests/lab/sot/sites/netbox-4/` (`seed.json` every object
  made and every refusal, `graphql.json`, `sites.json` every read with every permission, without `dcim.location`, limited,
  and with none; `e2e.txt` this branch's connector and service against the stack)
- **Status:** L107 proposed (not yet in spec §15); with `L107-nautobot.md` it covers every platform of the row.

## Claim

What NetBox says of a device's site and of the place inside it, when a region has the name of a site, when two sites have one
name, and when "Room 1" is in two sites or in two buildings of one site; what a token without view on locations gets; what a
virtual chassis and a firewall pair look like to the connector.

## Observation

| claim | 4.7.1 |
|---|---|
| a region named like a site | allowed; a site and a region both named `dc1` exist side by side |
| two sites of one name | refused, 400 `site with this name already exists.` (`site_same_name`). Site names are unique, so NetBox cannot make the name-shared case |
| a Location named `Room 1` in two buildings of one site, and in another site | all three allowed, with one slug `room-1` on each (`room_a`, `room_b`, `room_dc2`) |
| a device's `location` over GraphQL | `{id, slug, name, parent}`; `null` for a device at its site |
| a device's `location` over REST | a nested object with `id`, `name`, `slug` |
| without view on `dcim.location`, GraphQL | `location` is `null` on the 3 devices that have one, no error; the locations list is empty |
| without view on `dcim.location`, REST | the device list still names its location; `/api/dcim/locations/` is 403 |
| `location_id=null` count, with and without the permission | 9 of 12 devices both ways: REST tells a hidden location from none |
| a limit to one Location, or to none | GraphQL `location` is `null` on the rest, the list is smaller or empty (REST 200 and empty); the counts do not change |
| a virtual machine's `location` over GraphQL | not a field: `Cannot query field 'location' on type 'VirtualMachineType'` |

### A virtual chassis (stack)

| claim | 4.7.1 |
|---|---|
| the members | separate devices, each with a name, a site and its own interfaces; `virtual_chassis { master members }`, `vc_position`, `vc_priority` over GraphQL |
| the master | any member, named with `master` on the chassis |
| one management address | an address sits on one member's interface and is that member's `primary_ip4` |
| the same address as another member's primary | refused: HTTP 500 `duplicate key value violates unique constraint "dcim_device_primary_ip4_id_key"` (`vc_primary_member_2`) |
| the same address on another member's interface | refused, 400 `Duplicate IP address found in global table` (`vc_ip_dup`) |
| a member with an address of its own | allowed: `vc-3` has `10.9.0.3/32` on its own interface and as its primary |
| what port49 does | each member is a device: `vc-1` and `vc-3`, which carry an address, are served; `vc-2` has none and is listed as `no address` (`e2e.txt`) |

### A firewall pair

Two devices with an address each. Both are served (`fw-pair-a` 10.9.1.1, `fw-pair-b` 10.9.1.2), as any two devices.

### This branch's connector and service (`e2e.txt`)

Over GraphQL, with a full token and the built-in map: `site` is the site's name for all devices; `location` is `room-1` for the three
that sit in a Location and unset for the rest. The dry run and the real sync published bundle 1. The repeated-room line said, once:
`1 location name is used by more than one place inside one site ... "room-1" in dc1 (in Building A; in Building B)`. A device whose
site is `in-region` (a site in a region named `dc1`) read as `in-region`, not as the region.

### This branch's connector with a token that lacks permissions (`sites.json`, `connector` in each case)

With every permission the connector reads 13 devices. With a token without `dcim.location`, limited to one Location or to none, it
stops the sync and says `the token can't see the location of 3 devices (room-a, room-b, room-dc2) ... so this sync changed nothing`.
With only `dcim.device` it lists every field it can't see; with no permission, `GET /api/dcim/devices/ answered HTTP 403: the token
works, but its user lacks view permission on dcim.device`.

### Not measured

- The stop for a shared site name on NetBox: site names are unique there, so it can't happen with the built-in `site`. A `site`
  mapped to `location.slug` is judged by the devices' own locations, and only a unit test shows that.
