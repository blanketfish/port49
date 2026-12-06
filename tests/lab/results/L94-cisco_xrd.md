# L94 — cisco_xrd

- **Date measured:** 2026-12-06
- **Platform:** cisco_xrd (containerlab node `xrd1`)
- **Image version:** XRd control plane 26.1.1 (`port49lab/xrd-control-plane:26.1.1`)
- **Topology:** `tests/lab/topologies/xrd261.clab.yml`
- **Transport:** TACACS+ over TLS (RFC 9887), port 300, with `single-connection` configured on the device (`single`)
- **Run:** `PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL94$' -count=1 -v -timeout 60m`, with `PORT49_L94_ARM=baseline` (port49d before decision 59) and `PORT49_L94_ARM=fixed`, cells c1, c2, c3 and c5
- **Evidence:** `tests/lab/evidence/L94-cisco_xrd/{baseline,fixed}/single/`, with per cell the summary, port49's decision records, the typed commands, the filtered device debug and the cell's TLS connections. Baseline committed as 1e94f40b (harness b6ce09ed). Fixed committed as f7a8f37f, on port49d with #101 (harness e753d859).
- **Capture:** the raw captures are git-ignored (they hold lab credentials) and are kept under `tests/lab/captures/L94-cisco_xrd-baseline-full-95/` and `tests/lab/captures/L94-cisco_xrd-fixed-full3-95/`.

## Claim

Spec §15 L94: whether IOS XR takes replies to the sessions of one single-connect connection sent out of request order, and how long a command waits behind failing logins on that connection (decision 59, provisional on L94).

## Observation

Every graded condition held on both arms. On the fixed arm, c1 and c2 stopped on the harness's suspect-line count (67 against the baseline's 57, and 70 against 67). Those lines were read, and they are below. XRd puts every session of a cell on one connection: each cell has exactly one connection that carried data, and never two open at once. So unlike EOS, Junos and IOS-XE, XRd exercises decision 59.

| Cell | Baseline | Fixed |
|---|---|---|
| c1, two sessions interleaving 20 commands each | one connection; every command answered in 0.25 s; 20 of 40 denied (every `show users`), none ran | the same |
| c2, a FAIL held in its 2 s failure delay ahead of another session's commands | a command waited 1.5 s behind the FAIL | every command answered in 0.25 s |
| c3, three concurrent FAILs while a command runs every 250 ms | 8 commands ran; the last three waited 2.0 s each behind the FAILs | 24 commands ran, every one answered in 0.25 s |
| c5, port49d restarted while a session is in its failure delay | the device reconnected; a command waited 1.5 s | the device reconnected; every command answered in 0.25 s; port49 refused the session's 8 commands after the restart, and none ran |

No command in any cell was answered locally, and the kept debug has no server-dead line. In c2, on both arms, XR answered logins locally before the cell's first command (below). c4 is not run on XRd.

Findings, not failures:

- **The restart drop (#100).** In the first fixed run (412f1209), c5 stopped on a permitted `show version` that XR refused locally after 11.27 s. At shutdown, port49d closed the connection without the FAIL it owed a session in its failure delay. XR resent that login's CONTINUE to the restarted port49d, which had no session for it, so it was a protocol error and the connection dropped with the command queued on it. #101 writes owed replies before a shutdown close. On that build c5 passes (f7a8f37f).
- **XR answers logins locally after a restart.** After port49d restarts, XR can keep the server marked unavailable ("No server available to send the request" in its debug) and refuse logins itself, even after the harness's ready step saw it connect. The runs' test logs show a cell's first login refused locally up to 3 times before one reached port49d. The harness retries such a login for up to 5 minutes, as qual does (c33baa61, b6ce09ed), and stops at once if port49 denies the login's own credential. These runs predate 0800ef78, so the count is in the test log only. From 0800ef78 each summary records it, and the suspect pattern matches XR's "No server available" line.
- **XR's server probe.** XR opens connections that carry no bytes (its probe and abandoned connects that port49 resets), so a cell's capture holds 3 to 5 connections. The harness counts only the ones that carried data (e753d859). Before that, the fixed arm's extra probe connection read as "port49 forced a reconnect".
- **Suspect debug lines.** Each cell's kept debug has 57 to 70 lines the harness flags as suspect, on both arms. In c1, c3 and c5 they are all tacacsd's own session-id bookkeeping (`Session id match : start`, `Delete session_id entry in timer_db`, `Session_id is ...`, socket events) and reply headers (`Response hdr: ... seq # ...`), with no error among them. The fixed arm's 10 extra lines in c1 are more of that bookkeeping. c2's also hold, on both arms, one `Connection to TACACS+ server ... failed ..., SSL Error:System call error`. The fixed arm's c2 has 3 more `Delete session_id` lines, one fewer reply header, and one `Probe thread failed in socket connect (errno=110) Connection timed out`, 5 s after that SSL error and before the cell's first command.
- **Connections reset after a restart (#103).** On both arms, about 0.2 s after each cell's clean point (which follows a port49d restart), port49 reset two connections right after the TCP handshake, with nothing read. In c2, XR logged the SSL error above at that moment, marked the server unavailable and answered logins locally until a later connection reached port49d: 6 "No server available" lines on the baseline arm and 9 on the fixed arm, all before the cell's first command. Why port49d resets them is unknown and tracked in #103. No grade changed.

## Result

IOS XR 26.1.1 shares one single-connect connection between sessions and takes port49's replies on both arms. On the baseline, a command waited up to 2.0 s behind failing logins on that connection. With decision 59 every command was answered in 0.25 s by port49, none of them locally. With #101, a restart during a failure delay loses no command. The row stays open for the platforms its Status names.
