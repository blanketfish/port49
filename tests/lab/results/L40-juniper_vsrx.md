# L40 — juniper_vsrx

- **Date measured:** 2026-12-06
- **Platform:** juniper_vsrx (containerlab node `vsrx1`, 172.100.100.22)
- **Image version:** vSRX3 21.4R3.15 (`vrnetlab/juniper_vsrx:21.4R3.15`)
- **Topology:** `tests/lab/topologies/vsrx.clab.yml`
- **Capture:** `tests/lab/evidence/L40-juniper_vsrx.pcap` — 484 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L40-juniper_vsrx.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `6f3b07d9207d1fd7007797ebecf84f5f78d085fc`, `PORT49_LAB_PLATFORMS=vjunos,vsrx`, `-run ^TestJunosRepeatedReauthorization$`

## Claim

On Junos with `tacplus-options authorization-time-interval 15`, whether the device re-authorizes an open session more than once, and so whether a revocation made after the first re-authorization is denied at the next one; what the session does then is recorded (spec §15 L40).

## Observation

| step | observed |
|---|---|
| 1. `set system tacplus-options authorization-time-interval 15`, a login, then `show version` | `2911 bytes in 100ms, first line 'Hostname: srx1'` |
| R1 | `15m0s after the login (interval 15m0s): permit context_matched` |
| revocation | `13s after R1` |
| R2 | `none within 20m0s of R1; the session was open at the end: 'show version' printed first line "Hostname: srx1"` |
| R1 request | `AUTHOR seq 1 -> PASS_ADD from 172.100.100.1 in 1ms` |
| note | `port49 revoke --principal succeeded: true` |
| note | `probe (end of the wait): 2911 bytes in 100ms, ended false, err <nil>` |

**Measured:** once

