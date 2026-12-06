# L95 — cisco_xrd

- **Date measured:** 2026-12-06
- **Platform:** cisco_xrd (containerlab node `xrd1`)
- **Image version:** XRd control plane 26.1.1 (`port49lab/xrd-control-plane:26.1.1`)
- **Topology:** `tests/lab/topologies/xrd261.clab.yml`
- **Transport:** TACACS+ over TLS (RFC 9887), port 300, with `single-connection` configured on the device; port49d at its default `limits.idle_timeout` of 30 s
- **Run:** `make lab-l95`, which runs `PORT49_L95=1 PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL95$' -count=1 -v -timeout 60m`. Result `--- PASS: TestL95 (1397.97s)`. Harness commit 4cc3823c; port49d built from that tree, clean (`vcs.modified=false`).
- **Evidence:** `tests/lab/evidence/L95-cisco_xrd/`, with per cell (`cmd`, `exit`) the summary, the cycles, the typed commands, the cell's TLS connections and the filtered device debug. Committed as 11c079fe.
- **Capture:** the raw captures are git-ignored and are kept under `tests/lab/captures/L73-cisco_xrd/` as `l95_cmd.pcap`, `l95_exit.pcap` and the `l95_*-debug-ready*.pcap` and `l95-ready1.pcap` readiness captures. They were read as headers only. `make evidence` finds no `*.pcap` at the top of `tests/lab/captures/` and writes nothing for this run; the committed evidence is the harness's own output.

## Claim

Spec §15 L95: what XRd does with requests around port49d's idle close of its single-connect TLS connection. Whether XR resends every request on a new connection, or loses or delays a command authorization or an accounting record; and whether a write that port49d's kernel resets counts toward XR marking the server unavailable or falling back to `local`.

## Observation

XR finds port49d's close only by writing on the connection. After the server's close_notify and FIN, XR does not reconnect on its own. Its next request is written on the closed connection, the server's kernel resets it, and XR then sends the same request again on a new connection. Every cycle that wrote after the FIN did this, and none was lost, delayed past a latency of 0.36 s, answered locally, or ran without port49 being asked.

Cell `cmd`: a command typed at an offset from the close, 21 cycles, 18 TLS connections. Verdicts: 17 resent, 3 held, 1 unmeasured.

| Offset bin (s after the close) | Cycles | Verdict | Written after FIN, reset, new connection |
|---|---|---|---|
| [0.0, 0.2) | 2 | resent | yes, yes, yes |
| [0.2, 0.4) | 3 | resent | yes, yes, yes |
| [0.4, 0.6) | 3 | resent | yes, yes, yes |
| [0.6, 0.8) | 3 | resent | yes, yes, yes |
| [0.8, 1.0) | 0 | none planned | |
| [1.0, 1.2) | 3 | resent | yes, yes, yes |
| [1.2, ) | 3 | resent | yes, yes, yes (cycles 7, 11 and 15, planned +5 s, graded +5.08 to +5.10 s) |
| before the close (-0.5 s) | 3 | held | no: the command rode the open connection, answered in 0.01 s |

- **held:** cycles 1, 12 and 16, typed 0.5 s before the close. The command was answered on the open connection.
- **unmeasured:** cycle 17, planned +0.10 s, graded +0.00 s. XR had not written after the FIN, so the cycle says nothing about the window. Its command and the next cycle's were still answered.
- **resent:** latency 0.34 to 0.35 s in every cycle, each with a reset write and a new connection, marks none. Every `show version` was permitted and every `show users` was denied by port49, none ran unasked.
- **+5 s cycles:** at +5 s XR had still not noticed the close. Cycles 7, 11 and 15 were reset on the write, so XR finds the close only by writing, however long after it.

Cell `exit`: a command, then a logout (`exit`) just after the close, 6 cycles, 7 TLS connections. All 6 resent, each with a reset write and a new connection (latency 0.35 to 0.36 s, marks none). The harness's bins, by graded offset: [0.2, 0.4) 2, [0.4, 0.6) 2, [0.6, 0.8) 1, [0.8, 1.0) 1, reconnected 0 in each. The logout's accounting record reached port49 after the resend.

Both cells: no cycle has a mark (no unavailable, dead or fallback line in the filtered debug), and the device answered 0 logins locally before one reached port49d.

Findings, not failures:

- **A connection carried into each cell.** In both cells XR wrote on a connection port49d had closed before the capture's clean point (`cmd` at 18:33:42.274, FIN at 18:33:41.698; `exit` at 18:49:05.810, FIN at 18:49:05.249), and the server reset it. This is the same behavior as in the cycles, before the first graded cycle.
- **Debug capture error.** The `cmd` summary records `debug capture error: device debug "show logging": error`. 4848 of 7377 device log lines were kept, and the run graded on them. The error is recorded as the harness wrote it. So in `cmd`, "no mark" rests on a debug capture that reported an error. The cell's other grades do not depend on the debug: port49's records show every command asked and every `show users` denied, and a fall to `local` would have let `show users` run.

## Result

PASS. IOS XR 26.1.1 on a single-connect TLS connection does not notice port49d's idle close until it writes. It then writes the request on the closed connection, takes port49d's reset, and sends the request again on a new connection. At every offset measured, from 0.5 s before the close to 5 s after it, for commands and for a logout, every request was asked of port49 (before the close on the open connection, after it on a new one), none ran unasked, no request had a latency over 0.36 s, and the debug has no unavailable, dead or fallback line (in `cmd`, from a debug capture that reported an error; see above). A reset write did not count toward a dead mark in any of the 27 cycles. The row closes for IOS XR.
