---
title: How Cisco NX-OS behaves, and how we tested it
description: Every measured fact about Cisco NX-OS and port49, with the release it was measured on and a link to the lab note.
platforms:
  - cisco_nxos
---

# How Cisco NX-OS behaves, and how we tested it

This page holds the measurements behind the [Cisco NX-OS setup page](../../install/device/cisco-nx-os.md). The lab ran Nexus 9300v 10.4(2)F (plain TCP only) and 10.6(2)F (plain TCP and RFC 9887). NX-OS 10.6(2)F over TLS honors the single-connect port49 offers it: with the offer the device asks port49 about the commands it runs, `show users`, a command port49 denies, among them ([L80-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L80-cisco_nxos.md)).

## What the lab measured

### Denies and errors

- A deny is never tried locally ([L4-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-cisco_nxos.md)).
- An ERROR does not make break-glass a way around port49's commands: the break-glass login lands and then every command is refused `Error: AAA authorization failed` ([L4-error-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_nxos.md)). [Troubleshooting](../../troubleshoot/break-glass.md) says what to do.

### When port49d is stopped or closes its listeners

- With port49d stopped, break-glass logs in in 160 ms. With port49d's listeners closed, in 1.1 s. With the first server resetting at accept, a token login reached the second in 1.1 s over TCP ([L88-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_nxos.md), cells b, d and f). Over TLS on 10.6(2)F the same cells took 6.7 s, 1.2 s and 6.2 s, the latter after five connection attempts to the first server ([L88-cisco_nxos-nxos106-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_nxos-nxos106-tls.md)).
- While port49d has closed its listeners, a command in a session that was already open ran without port49 being asked, so port49's policy did not decide it. That was measured with a permitted command. Whether the switch refuses anything itself then, we haven't tested: a command port49 would deny was never tried ([L41-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-cisco_nxos.md), cell 3).
- Under the reference during a store hang, the break-glass login landed at once, in 2.1 s on 10.4 and 2.4 s on 10.6 ([L88-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_nxos.md), cell c).
- Session survives a key retire or reload, and a served device's FAIL is final ([L29-reload-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L29-reload-cisco_nxos.md), 10.4). On 10.6(2)F the commands after the reload printed, the next token login was refused for 30 s, and break-glass logged in ([L88-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_nxos-nxos106.md), cell g).
- With the first server resetting at accept, a token login reached the second in 1.1 s on 10.4 and 1.2 s on 10.6 ([L88-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_nxos.md), cell f).
- If no port49d in the list gives any answer (a power cut, a dead link), break-glass logs in after about 13 seconds, and each command waits about 11 ([L103-both-silent-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_nxos.md)).
- With one port49d silent and the other healthy, break-glass is refused after about 13 seconds, every user's login waits 6 to 10 seconds and every command about 6 ([L103-first-silent-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos.md)). NX-OS asks the silent server again for every login and every command.
- After a port49d came back, a port49 user got in after 7.9 seconds, at the first try ([L103-first-silent-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos.md), cell H0).
- Measured over plain TCP, by SSH, in December 2026, with the timeouts of the files as shipped. We haven't tested the TLS file for these waits. The break-glass page's [waits section](../../troubleshoot/break-glass.md#no-answer) lists the other platforms ([L103-first-silent-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos.md)).
- With `single-connection` on, after port49d reset the connection of a device it no longer admits, break-glass logged in within 0.5 s of the key miss, on every declined path ([L31-breakglass-cisco-singleconnection.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L31-breakglass-cisco-singleconnection.md)).

### The console {#break-glass-on-the-console}

The file sets no list of its own for the console, so the console follows `aaa authentication login default`. Measured on 10.6(2)F and 10.4(2)F ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md), [L100-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos.md)):

| port49d | Break-glass on the console |
|---|---|
| Answers, store healthy | Refused, from the moment the login list is in. port49 sees it as a `redeem` record with no address and port 3000 ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md)) |
| Answers `ERROR` | Login and commands work ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md)) |
| Stopped | Login and commands work ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md)) |

- With the shipped file, break-glass on the console typed `show version` with port49d answering `ERROR` and with port49d stopped, and it was accepted, on both versions. `configure`, a change and its undo, `end` and `copy running-config startup-config` were accepted there too, but the lab typed them only with the console list described below in the file ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md), [L100-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos.md)).
- Over SSH with `ERROR`, the login works. Once the file's `commands` authorization is in, `show version` is refused there; with only the login list in, it was accepted ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md), [L100-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos.md)).
- Don't count on a console list of your own. The lab put `aaa authentication login console local` into the file after the login list. The switch accepted it, and went on asking port49 for the console: it refused break-glass there while port49d was healthy, on both versions. The shipped file does not have this line. A port49 user's token on the console logged in and the commands above were accepted, with that line in the file ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md), [L100-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos.md)).

### Pasting the file

- `aaa accounting default group port49` comes before `aaa authorization config-commands ...`. Once config-commands authorization is on, port49 decides every configuration line, and break-glass has no grant there: an accounting line that comes after it is refused (`context_missing`), and the switch is left without accounting. The only sign is that one error line. ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md))
- With the accounting line last, the switch in the inventory and port49d answering, this happened in all three pastes measured on each of 10.6(2)F and 10.4(2)F. With port49d stopped, or with the switch not yet in the inventory, the line went in. In the file's order every line went in ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md), [L100-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos.md)).
- With the switch in the inventory and port49d answering, a port49 user reads `show running-config aaa` back, and break-glass's commands are refused by then ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md), [L100-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos.md), cell D).
- With the switch out of the inventory, break-glass pasted the file (cell B1 of [L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md) and [L100-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos.md)). In that cell the lab stopped port49d and started it again with the switch taken out. It did not wait for a running port49d to reload the inventory.
- In the lab, the pasting session's first command after the switch joined the inventory was refused by port49 at the first try (cell A of the same notes). A wait before saving was not measured on NX-OS, where the IOS XE and EOS pages wait a minute. ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md))
- `end` does not leave configuration mode for break-glass, also in the session you pasted in: the prompt stays at `(config)#`. That is expected. It doesn't mean the paste failed. ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md))
- On both 10.6(2)F and 10.4(2)F, port49 also gets accounting records with the user `admin` and no address. ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md))
- A port49 user pasting the whole file again, after a paste that had lost its accounting line, was measured ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md), [L100-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos.md), cell B0). The one accounting line typed by itself was not.
- The lab stopped a paste at three places, each with port49d running and the switch in the inventory: after the login list, after the `commands` line and after the `config-commands` line. After the login list alone, the pasting session could still run a command. After either of the other two, its next command was refused ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md), [L100-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos.md), cells Stop-login, Stop-commands and Stop-config-commands).
- A switch whose accounting line was refused still has port49 deciding every command and logging each decision. What is missing are the switch's own accounting records. The line is there if the paste ran with port49d stopped, or before the switch was in the inventory. ([L100-cisco_nxos-nxos106.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md))

!!! warning "Unmeasured: the order of the TLS file"
    The TLS file has the same order, for the same reason, but pasting the TLS file was not measured. The order was measured over plain TCP.

### Per-request TLS (single-connect)

Over per-request TLS, the device's default, port49 offers single-connect and the device honors it: `show users` was asked about and denied by port49 ([L80-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L80-cisco_nxos.md)).

More from the same measurement, on Nexus 9300v 10.6(2)F. [L80-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L80-cisco_nxos.md) names the runs, and each item is in a run summary beside it:

- Without the offer, the device asked about some commands only. `terminal length 0` and `show version` in one run, and `configure terminal` and `end` in the other, got no question to port49. `show users` was asked about and denied in both runs. The device's debug shows one fallback for each of those unasked commands, two and three: it failed to read on a connection port49d had closed, marked the server dead, and logged `Fall back method none succeeded`. The debug labels the failed requests as accounting, not authorization ([L80-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L80-cisco_nxos.md); summaries [baseline/s1-summary.txt](https://github.com/blanketfish/port49/blob/main/tests/lab/evidence/L80-cisco_nxos/baseline/s1-summary.txt), [baseline/s3-summary.txt](https://github.com/blanketfish/port49/blob/main/tests/lab/evidence/L80-cisco_nxos/baseline/s3-summary.txt)).
- With the offer, three logins at the same time shared one connection, and `show users` was denied in each ([L80-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L80-cisco_nxos.md); summaries [fixed/concurrent-summary.txt](https://github.com/blanketfish/port49/blob/main/tests/lab/evidence/L80-cisco_nxos/fixed/concurrent-summary.txt)).
- After 35 s with nothing typed, port49d had closed the connection. The next command opened a new one, took 5.3 s and was decided by port49. After 29 s the connection was still there and the command took 0.25 s ([L80-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L80-cisco_nxos.md); summaries [fixed/idle35-summary.txt](https://github.com/blanketfish/port49/blob/main/tests/lab/evidence/L80-cisco_nxos/fixed/idle35-summary.txt), [fixed/idle29-summary.txt](https://github.com/blanketfish/port49/blob/main/tests/lab/evidence/L80-cisco_nxos/fixed/idle29-summary.txt)).
- A port49d restart in mid-session, sessions kept in etcd: the device opened a new connection and every later command was asked about and decided as before. No command ran unasked ([L80-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L80-cisco_nxos.md); summaries [fixed/restart_etcd-summary.txt](https://github.com/blanketfish/port49/blob/main/tests/lab/evidence/L80-cisco_nxos/fixed/restart_etcd-summary.txt)).
- The same restart with sessions kept in memory: every command after it was denied, 12 of 12 that policy permits, with `context_missing`, to the end of the run. No command ran unasked. The run did not log in again. Keep sessions in etcd if a restart must not cost a fresh login ([L80-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L80-cisco_nxos.md); summaries [fixed/restart-summary.txt](https://github.com/blanketfish/port49/blob/main/tests/lab/evidence/L80-cisco_nxos/fixed/restart-summary.txt)).
- A single login took about 5.5 s, and so did the first command on each new connection (5.3 s). On a connection already open a command took 0.25 s to 1 s ([L80-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L80-cisco_nxos.md); summaries [fixed/s1-summary.txt](https://github.com/blanketfish/port49/blob/main/tests/lab/evidence/L80-cisco_nxos/fixed/s1-summary.txt), [fixed/idle35-summary.txt](https://github.com/blanketfish/port49/blob/main/tests/lab/evidence/L80-cisco_nxos/fixed/idle35-summary.txt)).
- Sessions on one single-connect connection, offered and with `single-connection`: NX-OS 10.6(2)F takes replies out of request order, including a command authorization answered before the accounting record it was written behind. With three failing logins on the connection, a command answered in under 1 s; before port49 answered sessions at once it waited up to 7.3 s, and the device marked port49 dead 7 times and fell back once ([L94-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-cisco_nxos.md)).

### RFC 9887 client

Measured on Nexus 9300v 10.6(2)F on 2026-10-18 ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md)):

- The lab's enrolment, in order: the RSA key, `crypto ca trustpoint` for the root and for the device's own certificate (with `rsakeypair`, and `revocation-check none` on both, because its CAs publish no CRL), `crypto ca authenticate` for the root and then for the device's trustpoint with the intermediate followed by the root, `crypto ca enroll`, `crypto ca import`. The shipped file has the device's trustpoint only, so the setup page creates both first ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md)).
- With no port configured the device dials 49, not 300, and it sends no server name ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md), cells a and c).
- Every packet has the unencrypted flag set: port49d recorded no `obfuscated_over_tls` records ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md), cell b).
- It sends its leaf and its intermediate certificate, and negotiates TLS 1.3 with TLS_AES_128_GCM_SHA256. It offered no session ticket ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md), cells e, f and g).
- Given a server certificate naming only a DNS name, the login failed with the cause unproven; the device's next data came 5 s after the server's first. It refuses an expired certificate and one from an unknown CA with an alert ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md), cell d).
- `tacacs-server secure tls` is required (the lab typed it). 10.6(2)F offered no server-trustpoint keyword, so none is set, and the key is RSA ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md)).
- The reference over TLS passed cells a, b, d, e and f ([L88-cisco_nxos-nxos106-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_nxos-nxos106-tls.md)).
- With `single-connection` the login reused the readiness probe's connection and opened no new one; without it one login opened 5 ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md), cell h).
- After an alert at the handshake, break-glass logged in in 5.2 s, and the device never opened a connection to port 49 for the same host (RFC 9887 forbids a fall to plain TACACS+). After an ERROR reply it also landed, in 5.2 s ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md), cells i and j).

!!! note "Regression rerun pending"
    The 2026-11 regression rerun of this measurement did not reproduce it, and the rerun is pending (#46). The results above stand as the lab register records them until a rerun says otherwise.

### The `deadtime` line {#deadtime}

Our file ships without a `deadtime` line. You can add `deadtime 1` to the group `port49` yourself. The lab ran it on 10.4(2)F, as an option and not as the file we ship ([L103-first-silent-cisco_nxos-deadtime1.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos-deadtime1.md), [L103-both-silent-cisco_nxos-deadtime1.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_nxos-deadtime1.md)).

- **What you gain.** With one port49d dead and listed first, the switch as shipped waits at every login (6 to 10 seconds) and every command (about 6 seconds). With `deadtime 1` the first login took about 9 seconds, the next one under 1 second, and each command under 1 second ([L103-first-silent-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos.md), [L103-first-silent-cisco_nxos-deadtime1.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos-deadtime1.md)). With both dead, break-glass still takes about 13 seconds the first time, but the next login and each command take under 1 second, where the switch as shipped waits about 11 seconds per command ([L103-both-silent-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_nxos.md), [L103-both-silent-cisco_nxos-deadtime1.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_nxos-deadtime1.md)).
- **What you lose.** After an outage of every port49d in the list, users were refused for about a minute after a port49d came back: eight logins in a row. In the lab the first server was silent, and the second was stopped and started again. With one dead and the other healthy all along, users got in. port49's log shows nothing for these logins, except a single `token_not_found` without a user name at the end of that minute; what sent it is not shown. Without the line the first login worked, after 8 seconds ([L103-first-silent-cisco_nxos-deadtime1.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos-deadtime1.md), [L103-first-silent-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos.md), cell H0). With one server in the group the minute was 50 to 67 seconds ([L4-error-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_nxos.md), section d).
- **With a single port49d, leave it out.** There is no second server to save the wait on, and every outage ends with that minute of refused logins ([L4-error-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_nxos.md), section d).

### TLS: a mixed list and an ERROR answer

- With no port set, NX-OS dials 49 and sends a leaf and an intermediate ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md), cell a).
- With a TLS server listed first and a plain one second, for the same device: the device made no connection ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md), cell j, case j2).
- Over TLS, when port49d answered an ERROR (store unavailable) to the login, break-glass logged in: NX-OS fell to its local login ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md), cell i).
- Over TLS, when port49d refused the handshake with an alert, or declined for a window (certificate status unavailable), break-glass logged in on NX-OS ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md), cell i).

!!! warning "Unmeasured: a header on the wire"
    Whether a device that reset the connection would have sent a header had the server stayed up was not measured. port49 refuses a `tls` device's packet on the RFC 8907 listener, so a device that falls back is not served, but a header on the wire is still one.

## Why the file looks as it does {#why-the-file}

- For commands, NX-OS falls back to a local role, not to a privilege level. So the break-glass account has `role network-admin` ([L4-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-cisco_nxos.md)).
- The file has no `deadtime` line ([why](#deadtime)).

## Traps

- `deadtime` is a trade, not a fix: it saves the wait per command, and after an outage of every port49d in the list it costs a minute of refused logins ([L103-first-silent-cisco_nxos-deadtime1.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos-deadtime1.md)): [The `deadtime` line](#deadtime).
- Set the TLS `port`: with none the device dials 49, not port49d's listener ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md)).
- Over TLS, break-glass after an alert or an ERROR took 5.2 s in the lab, and the device's next data came 5 s after the server's first: allow for it ([L73-cisco_nxos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md), cell i).

## Unmeasured

!!! warning "Unmeasured: whether NX-OS checks port49's certificate status"
    Whether NX-OS checks port49's revocation status, and SCEP, CMPv2, EST and ACME enrolment, were not measured: the lab used terminal enrolment and `revocation-check none` ([the TLS note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_nxos.md)).

!!! warning "Unmeasured: why the first TLS open fails"
    Why the device's first `nxos_ssl_open` on a new connection fails before its retry succeeds about 5 s later is unknown, and so is one counter that read 3 in seven of eight fixed-arm cells with no fallback line beside it ([the per-request TLS note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L80-cisco_nxos.md)).

!!! warning "Unmeasured: a denied command that runs without the offer, and a new login after a restart"
    The committed run summaries hold no run in which `show users`, the command port49 denies, ran: in both runs without the single-connect offer it was asked about and denied. The fallback the debug shows is on requests it labels as accounting. No fallback on an authorization request was captured, so the step from that fallback to a command running unasked is not measured. After a restart with sessions kept in memory, whether a new login gets its commands back was not measured: the run ended without one.

!!! warning "Unmeasured: NX-OS without secure tls"
    The reference sets `tacacs-server secure tls` on TLS hosts. What the device sends to the TLS port without that line is unknown: the lab did not run it, and no device debug was captured.

!!! warning "Unmeasured: taking port49 off the switch"
    Removing the file's lines again was not measured on NX-OS.

!!! warning "Unmeasured: other NX-OS releases"
    The lab ran 10.4(2)F over TCP and 10.6(2)F over TCP and RFC 9887. What other releases do is unknown.

## Lab evidence

--8<-- "docs/site/_snippets/evidence/cisco-nx-os.md"
