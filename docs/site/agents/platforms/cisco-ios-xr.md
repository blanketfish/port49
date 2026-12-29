---
title: How Cisco IOS XR behaves, and how we tested it
description: Every measured fact about Cisco IOS XR and port49, with the release it was measured on and a link to the lab note.
platforms:
  - cisco_xrd
---

# How Cisco IOS XR behaves, and how we tested it

This page holds the measurements behind the [Cisco IOS XR setup page](../../install/device/cisco-ios-xr.md). The lab ran XRd control plane 26.1.1, a container, over TACACS+ on port 49 and over RFC 9887. With no `port` set, XR's TLS client dials 49, not the RFC's 300 ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell a).

## What the lab measured

### The policy block

- Without the [`platforms:`](../../reference/config/policy.md#platforms) block in the policy file, the login works and every command is then refused locally on the device. Platform set 1.4.0 has no settings for `cisco_iosxr`, the generic settings send no priv-lvl, and XR refuses every command locally with `% This command is not authorized` while asking port49 about none. It fails safe, but nothing works ([QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md); [L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md)).
- Only `priv-lvl=15` was measured. Level 1 for `readonly` and `operator` can only grant less than the role says, and on XR that holds only with command authorization configured on the device. [Move to a newer platform set](../../operate/policy/platform-sets.md) says how platform sets work ([QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md); [L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md)).
- XR sends command authorization: one command port49 permitted ran and one it denied was refused, over TLS ([L88-cisco_xrd-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-tls.md), cell e; [L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell a). Keep `aaa authorization commands default group port49 local` in the configuration: with it XRd sent a permitted command authorization to port49 (same note, cell a).

### Denies and errors

- After earlier failures XR answers locally and asks port49 nothing for a while: the user port49 denies was tried once before an attempt reached port49, and logged in at +12 s without port49 seeing it. In that window a local account can log in without port49, so keep local accounts to break-glass only ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell a).
- When XR asks port49, a user port49 does not know is refused, local account or not. With port49d answering, a user who also had a local account tried to log in: the login was refused in 2 s, and port49's log shows a deny with `token_not_found`. This was the second try; the first is the one in the bullet above. `token_not_found` is port49's answer to a password that is none of its credentials, so the cell shows nothing about a valid credential that policy refuses ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), [L88-cisco_xrd-named-vrf.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-named-vrf.md), [L88-cisco_xrd-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-tls.md), cell a).
- During a store hang the first break-glass login landed at once (500 ms) ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell c). That cell ran inside the device's dead window and did not exercise an ERROR reply, so it shows nothing about one.
- After a refused handshake and then an ERROR reply, the login was refused and break-glass failed (862 ms, the SSH session closed). The console [refuses break-glass too](#break-glass-while-port49d-answers), over plain TCP and over TLS ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell i).

### When port49d is stopped or closes its listeners

- With port49d stopped, break-glass logs in in 120 ms. With port49d's listeners closed, in 5.6 s ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cells b and d). [Troubleshooting](../../troubleshoot/break-glass.md) has what to do when break-glass does not work.
- On etcd, port49d stops listening by itself [about 5 seconds](../../troubleshoot/etcd.md#when-the-session-store-is-the-one-that-is-down) after the store stops answering, and break-glass then logs in over SSH ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell d). If it is still refused after 15 seconds, stop port49d: [in some cases it goes on answering](../../troubleshoot/etcd.md#port49d-stays-open).
- If the machines give no answer at all (a power cut, a dead link), break-glass gets in in under a second ([L103-both-silent-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_xrd.md)). The note says the router sent no packet to the silent addresses during the sessions, because it had asked both just before. How long it goes on skipping them is not measured, so the first login after an outage begins may wait longer.
- With one server silent and one healthy, a user's login took about 1 second and commands did not wait. Break-glass was refused after about 2 seconds ([L103-first-silent-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_xrd.md)). The first command after the file was committed waited 10 seconds once ([L103-paste-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-paste-cisco_xrd.md)).
- After a port49d came back, a port49 user got in after 25.9 seconds, at the sixth try, in both runs ([L103-first-silent-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_xrd.md) and [L103-first-silent-cisco_xrd-run2.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_xrd-run2.md), cell H0). The five tries before it were refused without port49d being asked: the router sent it no packet.
- Measured over plain TCP, by SSH, in December 2026, with the timeouts of the files as shipped. The break-glass page's [waits section](../../troubleshoot/break-glass.md#no-answer) lists the other platforms ([L103-first-silent-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_xrd.md)).
- With the first server resetting at accept, a token login reached the second server only after 36 s of local answers. The named-VRF run took 31 s ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell f; [L88-cisco_xrd-named-vrf.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-named-vrf.md), cell f). A refused token login after port49d returns is XR's dead window, not port49: break-glass logged in while the token login waited (same cell).
- After port49d was reachable again, the first login port49 saw came 24 s after the first attempt (cell a), 36 s in the run with the first server resetting (cell f) and 51 s after the first attempt in cell e ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md)). The note does not say what governs XR's dead window.
- On a key retire or reload, the command in flight was refused (the reset hit an authorization packet), the second after 5 s, the next token login was refused and break-glass logged in (16 s for three commands) ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell g).
- The revocation settings are left to you: the lab used `crl optional` because its CAs publish no CRL ([L88-cisco_xrd-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-tls.md)).
- XR's CLI offers a `timeout` and a `holddown-time` for each TACACS+ server ([L71-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-cisco_xrd.md)). The files set neither.

### Named VRF

- The named-VRF form of the group (`vrf <MGMT_VRF>`, with the management interface and the SSH server moved into that VRF) passed cells a, b, d, e and f ([L88-cisco_xrd-named-vrf.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-named-vrf.md)).
- The group's `vrf` line is for a named management VRF; a device managing in the default VRF leaves it out. The file ships both forms and both passed the reference cells ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md); [L88-cisco_xrd-named-vrf.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-named-vrf.md)).

### TLS (RFC 9887)

- XR dials 49 with no port, sends no server name, uses an RSA key, and sends its leaf and its intermediate, so no `intermediates_file` is needed. `single-connection` opens its connection when the configuration is committed. It refuses a server certificate naming only a DNS name (no alert, cause unproven), and refuses one naming another address, an expired one and one from a CA it was never given, the last three with `certificate_unknown` ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cells a, c, d, e, h).
- With `single-connection` over TLS, XR notices port49d's idle close only on its next request, even 5 s later. That request is reset, XR resends it on a new connection, and it is answered about 0.35 s later. No command or logout record was lost or answered locally in 27 cycles ([L95-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L95-cisco_xrd.md)).
- The reference over TLS, applied unchanged over a lab enrolment: break-glass in 120 ms with port49d stopped and 470 ms with its listeners closed, and a token login through the second server after 26 s, the device's dead window as over plain TCP ([L88-cisco_xrd-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-tls.md)).
- The oldest XR release that has the RFC 9887 client is not known here ([L71-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-cisco_xrd.md)).

### TLS: a mixed list and an ERROR answer

- With no port set, IOS XR (XRd) dials 49 and sends a leaf and an intermediate ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell a).
- With a TLS server listed first and a plain one second, for the same device: the device sent plain TACACS+ headers ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell j, case j2).
- Over TLS, when port49d answered an ERROR (store unavailable) to the login, break-glass was refused: IOS XR (XRd) did not fall to its local login ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell i).
- Over TLS, when port49d refused the handshake with an alert, or declined for a window (certificate status unavailable), break-glass logged in on IOS XR (XRd) ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell i).

!!! warning "Unmeasured: a header on the wire"
    Whether a device that reset the connection would have sent a header had the server stayed up was not measured. port49 refuses a `tls` device's packet on the RFC 8907 listener, so a device that falls back is not served, but a header on the wire is still one.

## The paste {#first-paste}

Measured on XRd 26.1.1 over plain TCP, as break-glass over SSH, on a router with no AAA ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md)).

- Pasting with the router out of the inventory or with port49d stopped: every line was accepted and read back both ways ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cells A and C).
- Nothing changes before `commit`. A session that closed before it left none of the file's lines ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell B-cut).
- In the lab, the pasting session's first command after the router joined the inventory was refused by port49 at the first try ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell A). A wait there was not measured on XR, where the IOS XE and EOS pages wait a minute.
- The whole file went in as one write too, with its comments, with port49d running and the router in the inventory ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell F).
- After the `commit`, with the router in the inventory, the session you pasted in can do nothing more: port49 refuses its commands. It could not undo the command authorization line, and `rollback configuration last 1` was refused ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cells A, A-undo, A-roll). Break-glass is refused on the console too (cell A).
- A wrong line doesn't stop the `commit`. One of eleven lines was refused with `% Invalid input detected`, and `show configuration`, `show configuration failed` and `show configuration merge` did not show it. The `commit` was accepted without that line: the candidate shown before the commit lacked it, and the running config could not be read afterwards. Break-glass could not repair it. A port49 user committed the corrected file ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell B-bad).
- On a router that uses port49 already, a port49 user who may configure it pasted the file and committed once, to put a corrected file in (same note, cell B-bad).
- `commit confirmed` is a trap: in all four runs the file was gone after the timer. Two of them tried to confirm: the session that typed it was refused its `commit`, and a port49 user's own `commit` was accepted, said `No configuration changes to commit`, and changed nothing ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cells E1 to E4).

### Locked out partway

What the lab did, in the order the setup page gives ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md)):

- A port49 user who may configure the router logged in and repaired it (cells B-bad and F).
- With the router out of the inventory, break-glass logged in after a minute's wait. In cell B1 the lab stopped port49d and started it again with the changed inventory. A running port49d that reloads the inventory (`inventory reloaded` in its log) was not what was measured.
- With every port49d stopped, break-glass logged in ([L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md), cell b).
- Once in, removing `aaa authorization commands default group port49 local` and committing worked, 1 minute 54 seconds after the inventory change ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell B1).

## Break-glass while port49d answers {#break-glass-while-port49d-answers}

Both columns are XRd 26.1.1 with the reference configuration, over plain TCP. The SSH results are in [L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md). The console results are in [L100-cisco_xrd-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), cell B. Over RFC 9887 the console gave the same three answers, and SSH the same answer on an `ERROR` ([L100-cisco_xrd-tls-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-tls-console.md), cell B).

| port49d | Over SSH | On the console |
|---|---|---|
| Answers, store healthy | Refused ([L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md), cell c) | Refused ([L100-cisco_xrd-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), cell B) |
| Answers `ERROR` | Refused, in three tries ([L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md), cell a) | Refused ([L100-cisco_xrd-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), cell B) |
| Stopped | Logged in ([L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md), cell b) | Logged in ([L100-cisco_xrd-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), cell B) |

On an `ERROR`, XR does accept the local password, over SSH and on the console. It then asks port49 whether the account may open a session, and port49 refuses. Over SSH this was tried with the right and with a wrong password: XR asked port49 for a session only after the right one ([L100-cisco_xrd-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), cell B). The console then shows `port49: authentication failed` or `not authorized to start an EXEC shell` ([L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md)).

Not measured on the console: a login after port49d has closed its own listeners. Over SSH, break-glass logs in then ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell d).

## Break-glass on the console at all times {#console-lines}

port49 [doesn't recommend this](../../install/device/index.md#break-glass). Seven console lines are on the [setup page](../../install/device/cisco-ios-xr.md#console-lines), not in the files. They give the console a list of its own that names only the router's local accounts. Measured on XRd 26.1.1 over plain TCP ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L) and over RFC 9887 ([L100-cisco_xrd-tls-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-tls-console-lines.md), cell L), with the same results. With the lines on:

- Break-glass logs in on the console and configures, with port49d answering, answering `ERROR` or stopped ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L).
- Over SSH nothing changes: break-glass is refused while port49d answers ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L).
- Any local account's password gets in on the console (the lab used the break-glass account), and port49 decides nothing there. Its log has no login and no command decision from the console, only accounting records while port49d can be reached ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L).
- A port49 user can't log in on the console: the token was refused there ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L).

To turn them on, paste the seven lines in configuration mode, in the page's order, and `commit`. In the lab they were committed together with the rest of the file. While port49d answers, a port49 user types them over SSH, because break-glass is refused then.

To turn them off, paste these eight lines and `commit`. The lab did that on the console with port49d stopped ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L).

```text title="On the device"
line console
 no login authentication CONSOLE
 no authorization exec CONSOLE
 no authorization commands CONSOLE
!
no aaa authentication login CONSOLE local
no aaa authorization exec CONSOLE local
no aaa authorization commands CONSOLE local
```

The whole file, with long comments and these seven lines commented out, went in as one write over SSH, was committed, and read back with every line ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell F, XRd 26.1.1 over plain TCP).

!!! warning "Unmeasured: a paste of these lines that stops partway"
    `commit` only when all seven lines are in, or all eight when you turn them off. If the paste stopped partway, type `abort` and start again. After you turn them on, keep your SSH session open and log in on the console as break-glass, with port49d running, before you close it. This is read from the lines: a list with no line that uses it, or a line that names a list that isn't there, is not what the lab committed.

!!! warning "Unmeasured: a hardware router's console, and adding the lines later"
    XRd is a container, and its console is not a serial port. Nothing here says what the lines do on a hardware router. Adding the lines to a router that already has the file was not measured.

## Why the file looks as it does {#why-the-file}

- XR reserves `default` as a VRF name and refuses `vrf default` under the server group, and the whole commit reverts. So the line stays out in the default VRF. The source line takes both forms ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md)).
- In the TLS file, each option after the port ends its line, so each has a line of its own. The root sits on its own trustpoint and the intermediate on `<CERT_ID>` ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md)).
- Without `aaa authorization commands`, port49 never sees a command.

## Traps

- Set the TLS server's `port` to match port49d's RFC 9887 listener: with none, XR dials 49 ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell a).
- Add the `platforms:` block to the policy file, or every command is refused locally ([QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md); [L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md)).
- Read the paste for `% Invalid input` before you `commit`, and don't use `commit confirmed` ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cells B-bad and E1 to E4).

## Unmeasured

!!! warning "Unmeasured: a domain name before enrolment"
    XR is reported to enrol nothing until a `domain name` is configured: `crypto ca enroll` failed with "Domain name is not configured" during development, so the reference enrolment sets one under your own domain. A committed lab run did not measure it, and the device's own debug was not captured ([the XRd qualification note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/QUAL-XRd-control-plane-26.1.1-cisco_xrd.md)). Treat it as an expected step, not a measured limit.

!!! warning "Unmeasured: the group member and the host in separate commits"
    XR is reported to refuse a commit that removes a group member and re-adds its host with a moved port ("Cannot delete this server as it is still referenced in one of the server groups"), so the lab removed the member in its own commit first. This was seen during development and not measured by a committed run ([the XRd TLS note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md)). When you move a host's port, expect to do the same.

!!! warning "Unmeasured: the default VRF name and one TLS option per line"
    The reference file says that XR reserves `default` as a VRF name and refuses `vrf default` under the group, reverting the whole commit, and that each TLS option after the port ends its line, so each is a line of its own for the same host. These come from the file's own comments; no results note shows the device saying either, and no device debug was captured. Follow the file, and read `show configuration failed` if a commit reverts.

!!! warning "Unmeasured: commands in sessions already open"
    What XR does with a session that is already open when port49d stops, or closes its listeners, is unknown: the lab did not run it.

!!! warning "Unmeasured: taking port49 off the router"
    Removing the file's lines again was not measured on XR. [Locked out partway](../../install/device/cisco-ios-xr.md#locked-out-partway) has what the lab did measure: one line removed and committed by break-glass, with the router out of the inventory.

!!! warning "Unmeasured: a timeout or hold-down line"
    The files set no `timeout` and no `holddown-time`. XR offers both per server, and every wait on this page was measured with the defaults. What other values change was not measured.

!!! warning "Unmeasured: other XR releases and hardware"
    The lab ran XRd control plane 26.1.1, a container, over TCP and RFC 9887. What other releases and hardware routers do is unknown.

## Lab evidence

--8<-- "docs/site/_snippets/evidence/cisco-ios-xr.md"
