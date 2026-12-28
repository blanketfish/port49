# L109 — Nautobot

- **Date measured:** 2026-12-28
- **Product and version:** Nautobot **2.4.43**
- **Image:** `docker.io/networktocode/nautobot:2.4.43@sha256:7d61a4b0980d07e9fa6416a90345af1e2ef7d92b274a313769c85eea0a13d79d`
- **Compose file:** `tests/lab/sot/compose/nautobot-2.yml`
- **Run:** `tests/lab/sot/run.sh nautobot-2 removals`
- **Capture pointer (the session as it printed, tool output, not edited):** `tests/lab/sot/removals/nautobot-2/session.txt`
- **Status:** 29 of 29 checks passed on 2026-12-28. The register row's Status (spec §15, row L109) is edited when the row is closed.

## Claim

A source of truth that loses more devices than safety.max_removed_percent allows keeps those devices as they were, and everything else in the sync goes through: a new device arrives, an approval by ID lets exactly the listed devices go (all, or only those named with --device), a device that disappeared after the list was shown waits under a new ID that the old one cannot approve, and a device that is back in the source stays. A source that answers with no device, and one that refuses the token, fail as reads and remove nothing.

## Observation

| check | what must be seen | what was seen | |
|---|---|---|---|
| the first sync publishes the whole fleet | published, bundle 1, 100 devices or more | outcome published, bundle 1, 120 devices | ok |
| a dry run names the three removals and exits 1 | dry run, Waiting for approval: 3 devices, no longer in lab, an ID, exit 1, no bundle published | held [leaf-110 leaf-111 leaf-112], id "f45c76462013c8fc", exit 1, bundle 1 | ok |
| a plain sync leaves them waiting and ends well | no refusal, exit 0, the same three waiting under the dry run's ID, all three still served | outcome published, exit 0, held [leaf-110 leaf-111 leaf-112], id "f45c76462013c8fc", served true true true | ok |
| the service says it once | the log of the first sync has the line with the ID, the second sync is unchanged and says nothing new | line 1 times, then outcome unchanged, id "f45c76462013c8fc" | ok |
| a new device gets through while removals wait | leaf-201 is served, the three still wait under the same ID | leaf-201 served true, held [leaf-110 leaf-111 leaf-112], id "f45c76462013c8fc" | ok |
| one removal is approved alone with --device | leaf-110 goes and the other two stay served under a new ID, the signed list opens and names leaf-110 as removed at its own time | error <nil>, held [leaf-111 leaf-112], id "7c4814ca7d1b464a", signed [{leaf-110 removed 2026-12-28 09:41:55.055476775 +0000 UTC}] | ok |
| a device that disappeared after the list was shown waits under a new ID | leaf-111 and leaf-112 go, leaf-113 is still served and waits alone under another ID | error <nil>, held [leaf-113], id "e53ebe4b8ffcfa4f" | ok |
| the ID that was shown before the approval approves nothing | it says the devices are already gone and exits 0, leaf-113 still served and waiting under its own ID, the bundle in force unchanged | error <nil>, approval "nothing_left", exit 0, leaf-113 served true, bundle unchanged true | ok |
| the ID that was shown before the approval cannot name the new device | refused: the device is not on that list, the bundle in force unchanged | error a device named is not on the list of this ID, leaf-113 served true, bundle unchanged true | ok |
| the first list's ID approves nothing | it says the devices are already gone and exits 0, leaf-113 still served and waiting under its own ID, the bundle in force unchanged | error <nil>, approval "nothing_left", exit 0, leaf-113 served true, bundle unchanged true | ok |
| the first list's ID cannot name the new device | refused: the device is not on that list, the bundle in force unchanged | error a device named is not on the list of this ID, leaf-113 served true, bundle unchanged true | ok |
| port49d at a limit of 0 takes the list only because it names the devices | refused without the names, taken with them | without the names refused true, with them taken true | ok |
| a device that is back in the source stays | leaf-113 is served, nothing waits, the approval says it is back | error <nil>, back [leaf-113], waiting [] | ok |
| two small removals under the limit go through | leaf-118 and leaf-119 are gone, nothing waits | leaf-118 served false, leaf-119 served false, waiting [] | ok |
| a third small removal in the same hour waits, because they add up | leaf-120 is still served and waits for approval, with a limit line | leaf-120 served true, waiting [leaf-120] | ok |
| the last waiting removal is approved, so nothing waits in the steps after it | leaf-120 goes, nothing waits | error <nil>, leaf-120 served false, waiting [] | ok |
| a source that answers with no device fails as a read | failed, the reason says it answered with no device, the bundle in force is unchanged, nothing waits | outcome failed, bundle unchanged true | ok |
| a token that the source refuses fails as a read | failed, the bundle in force is unchanged, nothing removed | outcome failed, bundle unchanged true | ok |
| three devices with a tenant and an address are served | published or unchanged, nothing waits, all three served with the address and the tenant attribute | outcome published, waiting [], 3 of 3 with both | ok |
| a device with two reasons is one row, and says both | three devices, each with no_address and attribute_lost, one row each, the count says devices, the log says 3 devices, all three still as they were | waiting [leaf-003 leaf-004 leaf-005], reasons ok true, one row each true, 3 of 3 still as they were | ok |
| one approval lets both reasons of each device through as shown | approved, three devices, nothing waits, the record in force is the source's (no address, no tenant), the signed list names each with no_address, no "change the device now" | error <nil>, approval "approved", 3 approved, all with both reasons true, waiting [], in force as the source gives true, 3 signed, exit 0 | ok |
| the same list again approves nothing | no device approved, nothing waits, the bundle in force unchanged | error <nil>, 0 approved, waiting [], bundle unchanged true | ok |
| all devices that move to a second source stay, and the one with another address waits | published or unchanged, only leaf-002 waits (it would come from lab2 instead of lab, with another address), every device that was in force still is | outcome published, waiting [leaf-002], 115 devices before and 115 after, reason "" | ok |
| the moved device is one row, with both sources, its change, and the source to undo it in | one row for leaf-002, 1 device, from lab to lab2, the change to its new address, "Undo it in lab2.", the log says 1 device, no "change the device now", still under lab in the list in force | rows 1, source "lab", to "lab2", change "address none → 10.88.0.2", in lab true, in lab2 false | ok |
| an approval of the move fails when lab2 can't be read | no approval, the sync fails as a read, the bundle in force unchanged, leaf-002 with its old address | error <nil>, outcome failed, 0 approved, bundle unchanged true | ok |
| an approval of the move fails when lab can't be read | no approval, the sync fails as a read, the bundle in force unchanged, leaf-002 with its old address | error <nil>, outcome failed, 0 approved, bundle unchanged true | ok |
| the approval of the move goes on while the first source answers with no device | approved, leaf-002 only, nothing waits, "Approved: 1 device", moved leaf-002, one "change the device now", leaf-002 in force with 10.88.0.2 under lab2, no signed removal (a move is no removal) | error <nil>, approval "approved", approved [leaf-002], waiting [], leaf-002 has [10.88.0.2], in lab2 true, exit 0 | ok |
| the same list again approves nothing | no device approved, nothing waits, the bundle in force unchanged | error <nil>, 0 approved, waiting [], bundle unchanged true | ok |
| no credential of this run is in the session | none | 0 found | ok |

### Not measured

- A token with fewer permissions than a wrong one (L99's limits session records what each permission hides).
- A source of truth with every device deleted: an empty answer is made with a status filter that no device has.
- port49d and the brokers reading the list: the unit tests and the shape tests cover that; here the signed list is opened and judged by `bundle.Open` and `bundle.CheckFrom` at a limit of 0.
