# L88-comments — juniper_vsrx

- **Date measured:** 2026-12-19
- **Platform:** juniper_vsrx (containerlab node `vsrx1`, 172.100.100.22)
- **Image version:** vSRX3 21.4R3.15 (`vrnetlab/juniper_vsrx:21.4R3.15`)
- **Topology:** `tests/lab/topologies/vsrx.clab.yml`
- **Capture:** none: one break-glass CLI session, and no TACACS+ traffic is measured; the device's answer is counted below
- **Transport:** SSH
- **Run:** commit `179af751a499957612c2cdbcf5bc44b3c8a97c92`, `PORT49_LAB_PLATFORMS=vsrx`, `-run ^TestL88Comments$`

## Claim

What Junos answers when `deploy/device-aaa/juniper_junos.set` is pasted whole, with its comments, into `load set terminal`, and whether its other lines are loaded (spec §15 L88, cell j).

## Observation

Pasted: 41 lines, of which 25 comments, 0 blank, 15 `set` and 1 `delete`. Before the paste, the candidate configuration held none of the `set` lines: the test deleted there what the lab's own configuration has.

What Junos answered, each different message once (`N` is the number of the pasted line):

| message | times |
|---|---|
| `load complete` | 1 |
| `terminal:N:(0) unknown command: #` | 25 |

- The table has the lines that start with `terminal:`, `warning:`, `error:` or `load complete`. Other lines that are not blank, a prompt or `[edit]`, and are not shown here: 0.
- Terminal bells (byte 0x07) in the answer, left out of the table: 1.
- `unknown command: #` came for 25 of the 25 comment lines, and for 0 other lines.
- Read back from the candidate configuration: 17 of 17 `set` lines are there (Junos shows a list as one line for each member; a line with a key is compared without the key).
- The `delete` line acted: `authentication-order` was `password` before the paste, and after it the candidate held `set system authentication-order tacplus`.
- Nothing was committed: `rollback 0` took the lines back, and the whole active configuration (`show configuration | display set`) was the same before and after.

