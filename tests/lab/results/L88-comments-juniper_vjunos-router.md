# L88-comments — juniper_vjunos-router

- **Date measured:** 2026-12-19
- **Platform:** juniper_vjunos-router (containerlab node `srx1`, 172.100.100.21)
- **Image version:** vJunos-router 23.4R2-S2.1 (`vrnetlab/juniper_vjunos-router:23.4R2-S2.1`)
- **Topology:** `tests/lab/topologies/vjunos.clab.yml`
- **Capture:** none: one break-glass CLI session, and no TACACS+ traffic is measured; the device's answer is counted below
- **Transport:** SSH
- **Run:** commit `732ab3ba32145285095ef5fa9fccd29f69b6824a`, `PORT49_LAB_PLATFORMS=vjunos`, `-run ^TestL88Comments$`

## Claim

What Junos answers when `deploy/device-aaa/juniper_junos.set` is pasted whole, with its comments, into `load set terminal`, and whether its other lines are loaded (spec §15 L88, cell j).

## Observation

Pasted: 43 lines, of which 27 comments, 0 blank, 15 `set` and 1 `delete`. Before the paste, the candidate configuration held none of the `set` lines: the test deleted there what the lab's own configuration has.

What Junos answered, each different message once (`N` is the number of the pasted line):

| message | times |
|---|---|
| `load complete` | 1 |
| `terminal:N:(0) unknown command: #` | 27 |

- The table has the lines that start with `terminal:`, `warning:`, `error:` or `load complete`. Other lines that are not blank, a prompt or `[edit]`, and are not shown here: 0.
- Terminal bells (byte 0x07) in the answer, left out of the table: 1.
- `unknown command: #` came for 27 of the 27 comment lines, and for 0 other lines.
- Read back from the candidate configuration: 17 of 17 `set` lines are there (Junos shows a list as one line for each member; a line with a key is compared without the key).
- The `delete` line acted: `authentication-order` was `password` before the paste, and after it the candidate held `set system authentication-order tacplus`.
- Nothing was committed: `rollback 0` took the lines back, and the whole active configuration (`show configuration | display set`) was the same before and after.

