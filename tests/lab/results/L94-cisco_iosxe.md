# L94 — cisco_iosxe

- **Date measured:** 2026-12-06
- **Platform:** cisco_iosxe (containerlab node `xe1`)
- **Image version:** Catalyst 8000V 17.18.02 (`vrnetlab/cisco_c8000v:17.18.02`)
- **Topology:** `tests/lab/topologies/iosxe1718.clab.yml`
- **Transport:** TACACS+ over TLS (RFC 9887), port 300, with `single-connection` configured on the device (`single`)
- **Run:** `PORT49_LAB_PLATFORMS=iosxe1718 go test -tags lab ./tests/lab/ -run '^TestL94$' -count=1 -v -timeout 300m`, with `PORT49_L94_ARM=baseline` (port49d before decision 59) and `PORT49_L94_ARM=fixed`, cells c1, c2, c3 and c5, at harness 6c489822
- **Evidence:** `tests/lab/evidence/L94-cisco_iosxe/{baseline,fixed}/single/`, with per cell the summary, port49's decision records, the typed commands, the filtered device debug and the cell's TLS connections. Committed as ebc1960e (baseline) and abf49605 (fixed).
- **Capture:** the raw captures are git-ignored (they hold lab credentials) and are kept under `tests/lab/captures/L94-cisco_iosxe-baseline-full2-95/` and `tests/lab/captures/L94-cisco_iosxe-fixed-full2-95/`.

## Claim

Spec §15 L94: whether IOS-XE takes replies to the sessions of one single-connect connection sent out of request order, and how long a command waits behind failing logins on that connection (decision 59, provisional on L94).

## Observation

Both arms pass every cell, and the two arms behave the same.

| Cell | Both arms |
|---|---|
| c1, two sessions interleaving 20 commands each | 2 TLS connections, both open at once; every command asked once and answered in 0.25 s; 20 of 40 denied (every `show users`) and none of those ran; START and STOP arrived |
| c2, a FAIL held in its 2 s failure delay ahead of another session's commands | 2 TLS connections, one per login; the commands answered in 0.25 s; the refused login reported an authentication failure |
| c3, three concurrent FAILs while a command runs every 250 ms | 2 TLS connections; all 24 commands answered in 0.25 s; every FAIL arrived as a FAIL |
| c5, port49d restarted while a session is in its failure delay | 4 TLS connections, at most 2 open at once; the device reconnected; port49 refused the session's 8 commands after the restart, and none of them ran |

The kept device debug has no server-dead line, `ssl_read` error or fall to `local` in any cell. c4 is not run on IOS-XE.

Findings, not failures:

- **A connection per login.** With `single-connection` configured, IOS-XE 17.18.02 opens a new TLS connection for each login, so no cell put two sessions' requests on one connection. Decision 59's out-of-order replies are not exercised on this platform, as on EOS and Junos.
- **The device runs nothing port49 refuses.** In the c1 fixed run committed as d51bac01, the capture's packet headers show each denied command's reply leaving port49 within 0.5 ms of its request, and the device sent no command accounting for any of them. IOS-XE prints a FAIL's server_msg alone (`port49: denied by ...`) where other platforms print their own refusal text. The harness read that as output until 294c8c87 and 58804861 (#95), so the evidence committed before those commits says `denied=false` for commands the device never ran.
- **The ready step.** port49d restarts when the device debug is armed, and IOS-XE holds a server back after it was unreachable. Since a1a0fe91 the harness waits for the device to connect before each cell. Before that, no request reached port49 in c1 on either arm (the 2026-11-12 runs).

## Result

IOS-XE 17.18.02 takes port49's replies on both arms, no command waits behind a failing login, and every denied command was refused. That is because the device spreads its logins over separate connections, not because of decision 59: L94's head-of-line cells are not exercised here. The row stays open for the platforms its Status names.
