---
title: How Cisco IOS XE behaves, and how we tested it
description: Every measured fact about Cisco IOS XE and port49, with the release it was measured on and a link to the lab note.
platforms:
  - cisco_iosxe
  - cisco_iol
---

# How Cisco IOS XE behaves, and how we tested it

This page holds the measurements behind the [Cisco IOS XE setup page](../../install/device/cisco-ios-xe.md). Each fact names the release and links to the lab note. The lab ran a Catalyst 8000V on 17.13.01a (plain TCP) and on 17.18.02 (plain TCP and RFC 9887), and IOL-XE 17.18.02, which has no TLS client ([L71-cisco_iol-xe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-cisco_iol-xe.md)).

## What the lab measured

### Denies and errors

- A deny that port49 answers is never tried locally: break-glass is not a way around it ([L4-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-cisco_iosxe.md)).
- IOS XE does not fall to its local method when port49 answers ERROR. The login is refused, break-glass included, until port49d closes its listeners or is stopped. With the listener closed, break-glass logged in in 60 ms ([L4-error-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md), cells a and c). [Troubleshooting](../../troubleshoot/break-glass.md) says what to do while you wait.
- Over TLS an ERROR was final too, in the one measured run ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell i).
- In a store hang, break-glass first logged in 6 s after the hang began. port49d's log line that it closed its listeners came at about 5 s ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), [L88-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-iosxe1718.md), [L88-cisco_iosxe-f-evidence-run.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-f-evidence-run.md), cell c).
- Every list except enable ends in `local`, never in `none` or `if-authenticated`: on an ERROR, `if-authenticated` permits every command ([L4-error-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md)).

### When port49d is stopped or closes its listeners

- With port49d stopped, break-glass logs in in 20 to 30 ms. With its listeners closed, in 780 ms. Commands in sessions that were already open are refused with `% Authorization failed.` ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), cells b and d; [L41-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-cisco_iosxe.md); [L35-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L35-cisco_iosxe.md)).
- With `single-connection` on, break-glass after port49d reset a de-admitted device's connection was analysed from earlier runs and closed with the fix: on every declined path it logged in within 0.5 s of the key miss ([L31-breakglass-cisco-singleconnection.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L31-breakglass-cisco-singleconnection.md)).

### The router's own wait after a failure

- Over TCP the device answers locally for 30 to 39 s after port49d returns from a stop, or after the first server fails. A token login in that window is refused with nothing sent to port49, and break-glass works ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), cells f2 and f3). The device has no configurable dead time: the lab's image offered no setting ([L4-error-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md)).
- Over TLS on 17.18.02, after port49d declined or reset the handshakes, the client sent port49d nothing and answered locally for 57 to 67 s. This was measured once ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell i).
- With the first server resetting at accept, a token login reached the second in under 3 s on a fresh device, and in 790 ms over TLS ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), cell f; [L88-cisco_iosxe-iosxe1718-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-iosxe1718-tls.md)).
- If no port49d in the router's list gives any answer (a power cut, a dead link), break-glass gets in over SSH after a wait. The login took between 10 and 80 seconds and each command 10, so give it two minutes ([L103-both-silent-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe.md), [run 2](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe-run2.md), [run 3](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe-run3.md)).
- With one server silent and one healthy, a user's login took under 1 second and commands did not wait. Break-glass was refused after about 6 seconds ([L103-first-silent-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_iosxe.md)). IOS XE stopped asking the silent server once it had found it dead. For how long is not measured.
- The login time with both servers silent varied from run to run: six logins in three runs took 10, 15, 15, 25, 80 and 80 seconds ([L103-both-silent-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe.md), [L103-both-silent-cisco_iosxe-run2.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe-run2.md), [L103-both-silent-cisco_iosxe-run3.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe-run3.md)).
- After a port49d came back, a port49 user got in after 17.3 seconds, at the second try ([L103-first-silent-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_iosxe.md) and [L103-first-silent-cisco_iosxe-run2.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_iosxe-run2.md), cell H0). One try was refused first, and port49d was asked at it. The very first login after an outage begins is not measured: the servers had been silent for a minute or more.
- All of this was measured over plain TCP, by SSH, in December 2026, with the timeouts of the files as shipped ([L103-first-silent-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_iosxe.md)). We haven't tested the TLS file for these waits. The break-glass page's [waits section](../../troubleshoot/break-glass.md#no-answer) lists the other platforms.

- Session survives a key retire or reload, and a served device's FAIL is final ([L29-reload-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L29-reload-cisco_iosxe.md), 17.13). On 17.18.02 the device held no connection open across the reload ([L88-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-iosxe1718.md), cell g).
- `deadtime 1` is "Invalid input" and `aaa dead-criteria` is "Unrecognized" on the lab's image ([L4-error-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md)).
- After a break-glass session with port49d stopped, the next token login took 39 s to reach the second server, the device's dead window. A session opened before cell f made f choose no server and f fail, which is why the evidence is read after f ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), cell f3; [L88-cisco_iosxe-f-evidence-run.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-f-evidence-run.md)).

### Enable

- The reference's enable list is `aaa authentication enable default group port49`, with no local method. With one, a port49 user who knew the enable secret reached privileged mode while port49d was stopped, with no check by port49 ([L96-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-cisco_iosxe.md)).
- With an enable secret set, `enable` asks for it and refuses a wrong or empty answer ([L97-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L97-cisco_iosxe.md)).
- The enable line comes after the login and exec lists. With it ahead of them, a paste that stops there leaves break-glass at level 1 over SSH, whatever port49d is doing. In the shipped order, break-glass gets full control over SSH while port49d is stopped (17.13.01a and 17.18.02, [L98-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-cisco_iosxe.md), [L98-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-cisco_iosxe-iosxe1718.md)).

### The console {#the-console}

Break-glass is for when port49 can't answer. While port49 works, everybody logs in through port49, on the console too. A shared account such as `breakglass` doesn't say who logged in. [Break-glass](../../install/device/index.md#break-glass) has the whole reason. The lab measured each case below ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md)).

So the console follows the same lists as SSH, and `aaa authorization console` makes the router ask them for the level and for each command there too ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md)):

- **port49d answers the router:** break-glass is refused on the console, as over SSH. The lab saw this after each finished paste of the file as it ships ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [L102-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe-iosxe1718.md), cells A1, D and F).
- **port49d is stopped:** break-glass logs in on the console at level 15, and `configure terminal` opened configuration mode: after each paste the lab finished again (cells R2 to R4), and at the three places where it stopped a paste after the exec list (cell S) ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md)). The level was 15 too after the lists were turned on and off ([L102-console-lists-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe.md), [L102-console-lists-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe-iosxe1718.md)).
- **port49d can't reach its store:** break-glass is refused on the console, as over SSH, until port49d closes its listeners. The lab saw the refusal at the four places where it stopped a paste after the login list ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md), cell S).
- **A wrong password** is refused on the console with port49d running and with it stopped ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [L102-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe-iosxe1718.md), cell G).

To get in with break-glass while port49 works, take the router out of the inventory or stop every port49d it uses (break-glass pasted the file again: [L98-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe.md) and [L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), cell B1). In that cell the lab stopped port49d and started it again with the router taken out of the inventory. It did not wait for a running port49d to reload the inventory, so the `inventory reloaded` log line is not what was measured. [Locked out partway](../../install/device/cisco-ios-xe.md#locked-out-partway) has the steps.

!!! warning "Unmeasured: two things about the console"
    - The console with the router out of the inventory. The lab logged in over SSH then.
    - A hardware console, and the console of a router that uses port49 over TLS. The lab used a Catalyst 8000V's virtual console over plain TCP.

#### Break-glass on the console at all times {#console-lists}

Twelve lines give the console lists of its own. They are on the [setup page](../../install/device/cisco-ios-xe.md#console-lines), not in the file, and port49 recommends leaving them out ([L98-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe.md)).

With them on, the console checks logins, levels and commands against the router's own accounts and never asks port49. Break-glass gets full control there with port49d running, stopped, or unable to reach its store, and a level-1 account stays at level 1 ([L96-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-cisco_iosxe.md), [L98-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-cisco_iosxe.md)).

The cost: any local account's password gets in on the console while port49 works, and port49 decides nothing there. With the lines on and port49d running, break-glass logged in on the console at level 15 and typed four commands. port49 recorded no decision for it: no login, no command. It did get accounting records: of 7 from the router in that time, 5 named break-glass on the console and 2 the port49 user who typed one `show` over SSH. That was the same on both versions ([L102-console-lists-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe.md), [L102-console-lists-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe-iosxe1718.md)).

**To turn them on:** check that an enable secret is set. Put the twelve lines into your copy of the file, right above `aaa authorization console`, and paste the whole file again with a port49 login that may configure the router. The router may print `%Authorization without the global command 'aaa authorization console' is useless` four times. That is harmless. Then log in on the console with break-glass before you close the session. The file with these lines on is what the lab pasted ([L98-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe.md), [L98-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe-iosxe1718.md)). A port49 user also pasted it over SSH onto a router that had the file without them, with port49d running: all 39 lines were accepted, the warning did not appear, a wrong password was refused on the console and break-glass got level 15 there ([L102-console-lists-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe.md), [L102-console-lists-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe-iosxe1718.md)).

**To turn them off again:** use a port49 login over SSH that may configure the router, and type `configure terminal`. Then, in this order ([L102-console-lists-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe.md)):

```text title="On the device"
line con 0
 no authorization commands 15 CONSOLE
 no authorization commands 7 CONSOLE
 no authorization commands 1 CONSOLE
 no authorization exec CONSOLE
 no login authentication CONSOLE
exit
no aaa authorization commands 15 CONSOLE local
no aaa authorization commands 7 CONSOLE local
no aaa authorization commands 1 CONSOLE local
no aaa authorization exec CONSOLE local
no aaa authentication login CONSOLE local
```

Keep `aaa authorization console`. Take the twelve lines out of your copy of the file. A port49 user typed these twelve lines over SSH with port49d running: all were accepted, the rest of the file was still whole, and the console refused break-glass again while port49d ran and took it at level 15 once port49d was stopped ([L102-console-lists-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe.md), [L102-console-lists-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe-iosxe1718.md)).

!!! warning "Unmeasured: a paste of the twelve lines that stops partway"
    The lab turned the lines on and off whole. It didn't stop partway through either.

### Pasting the file

- Each `tacacs server` in `cisco_iosxe.cfg` sets `timeout 5`, and the waits over plain TCP on this page were measured with it. `cisco_iosxe-tls.cfg` sets no `timeout`. No other value was measured ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md)).
- The steps and the order of the file were measured on a Catalyst 8000V running IOS XE 17.13.01a and 17.18.02, on its virtual console, over plain TCP only, as the file ships ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [L102-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe-iosxe1718.md)) and with the console's own lists on ([L98-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe.md), [L98-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe-iosxe1718.md)). The lab had one port49d and restarted it to load each change of the inventory.
- Every line was accepted with port49d stopped, with the router out of the inventory, and with the router in the inventory from the start, and the whole file went in as one write ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [L102-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe-iosxe1718.md), cells C, A, D and F). Where a paste can stop was measured the same way, at seven places ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md)).
- Break-glass can't save. In the lab `write memory` was refused in the pasting session, and a port49 user saved over SSH ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [L102-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe-iosxe1718.md), cells A1, D and F).
- Right after `aaa new-model` the console asks for nothing. Anyone at it gets a prompt at level 1, and `enable` with the router's secret gives level 15. It stays so until the default login list is in: the lab found the console open at the three places it stopped a paste before that line, and closed after it ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md), cell S). This is why the enable secret comes first.
- On 17.18.02, over plain TCP, the router prints a security warning for each `tacacs server`: `TLS is not configured, exposing traffic to ...`. The line is accepted. The warning is true: over plain TCP, traffic is only obscured with the TACACS+ key ([L98-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe-iosxe1718.md)).
- The wait after adding the router to the inventory is there because the router can answer by itself for a while without asking port49: 30 to 39 s over TCP ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md)), and 57 to 67 s over TLS, measured once ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md)).

!!! warning "Unmeasured: pasting on a router that already uses port49"
    With a port49 login, a whole paste was measured only after a paste that had broken off, not on a router that already had a finished file. The lab never ran the TLS file in two pastes (the trustpoints first, then the rest from `aaa new-model`).

### Locked out partway

- With a port49 login over SSH that may configure the router, pasting the whole file again works once the default exec list is in, with the router in the inventory and port49d running. This was measured on 17.13.01a and 17.18.02, over plain TCP, at three places where the paste had stopped ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md), cells R2 to R4). After the login list alone, a port49 user arrived at level 1, `enable` with the router's own secret raised it, and every line was accepted, but the running config could not be read back (cell R1).
- What break-glass can do while a paste is stopped, measured on 17.13.01a and 17.18.02, over plain TCP ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md), cell S). Before the default login list is in, it can still log in over SSH. It starts at level 1, and `enable` with the router's own secret raises it. Once the default login list is in:
    - **port49d runs:** it is refused over SSH and on the console. A port49 user can log in over SSH ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md)).
    - **port49d is stopped:** it gets in over SSH and on the console. After the login list alone, both start at level 1, and `enable` with the router's own secret raises it. Once the exec list is in, both give level 15, and on the console `configure terminal` opened configuration mode ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md)).
    - **port49d can't reach its store:** it is refused over SSH and on the console ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md)).

!!! warning "Unmeasured: no SSH session for four minutes"
    On 17.18.02, after the router was taken out of the inventory, SSH once in five tries gave break-glass no session for about four minutes. The cause isn't known, and no results note records it. Wait and try again.

!!! warning "Unmeasured: saving after stopping port49d"
    Stopping port49d so that it can't reach its store, pasting, then typing `end` and saving with `write memory` before starting port49d again was not measured.

### Taking port49 off

- The lines on the setup page were measured once on 17.13.01a and once on 17.18.02, on a Catalyst 8000V and its virtual console, over plain TCP ([L98-backout-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe.md), [L98-backout-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe-iosxe1718.md)). The router was out of the inventory only for the first five lines, and back in it for the rest.
- With the console's own lists turned on, break-glass can log in on the console after every block of lines, with port49d running or stopped ([L98-backout-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe.md), [L98-backout-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe-iosxe1718.md)).
- Over SSH, break-glass is refused while the router is in the inventory and port49d runs, until `aaa authentication login default local` is in. From then on it gets full control ([L98-backout-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe.md), [L98-backout-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe-iosxe1718.md)).
- A port49 user can't log in any more once `aaa authorization exec default local` is in ([L98-backout-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe.md), [L98-backout-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe-iosxe1718.md)).
- After the last line, the router doesn't ask port49 any more, even if it is still in the inventory. `aaa new-model` stays on, with the login and exec lists set to `local`. Two lines stay: `privilege exec level 15 clear counters` and `privilege exec level 1 clear` ([L98-backout-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe.md), [L98-backout-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe-iosxe1718.md)).
- The list doesn't remove the trustpoints of `cisco_iosxe-tls.cfg` ([L98-backout-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe.md), [L98-backout-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe-iosxe1718.md)).

!!! warning "Unmeasured: parts of taking port49 off"
    Saving, a reload, a port49 user typing the lines, the TLS file, and a router with the console's own lists off were not measured. What the two staying `privilege` lines do wasn't measured. With the console's own lists off, the console is expected to do as SSH does while a back-out stops partway; that wasn't measured.

### TLS (RFC 9887)

- Over TLS with no port set the device dials 6049, it sends no server name, and it sends its leaf and its intermediate ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cells a, c, e).
- IOS XE accepts a server certificate that names only a DNS name, and one that names another IP address, though it was configured by address. It refuses an expired certificate and one from an unknown CA with a `bad_certificate` alert ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell d). So it does not check what port49d's certificate names: keep the trust to your own CA.
- The reference over TLS on 17.18.02 passed cells a, b, d, e and f: break-glass in 20 ms with port49d stopped and 770 ms with its listeners closed ([L88-cisco_iosxe-iosxe1718-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-iosxe1718-tls.md), cell h).
- The revocation settings are left to you: the lab used `revocation-check none` because its CAs publish no CRL ([L88-cisco_iosxe-iosxe1718-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-iosxe1718-tls.md)).
- Each server object carries `tls port`, `tls trustpoint client`, `tls trustpoint server port49-root` and `single-connection` in place of a key. IOS XE opens one connection per login even with `single-connection` set ([L94-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-cisco_iosxe.md)).
- IOL-XE 17.18.02 offers no RFC 9887 client in its configuration help: `tacacs-server host <address>` lists `<cr>` only ([L71-cisco_iol-xe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-cisco_iol-xe.md)).

### Why the file looks as it does {#why-the-file}

- No list ends in `none` or `if-authenticated`. On an ERROR, `if-authenticated` permits every command ([L4-error-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md)).
- The group pins the VRF and the source interface. Without them IOS XE sends from the global table, and nothing arrives ([L1-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L1-cisco_iosxe.md)).
- In the TLS file, the two servers have different addresses, because 17.18.02 drops the address of a second server object that shares one. The device trustpoint names the root with `chain-validation continue` ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md)).

### Traps

- An ERROR is final. It gives no break-glass over TCP until port49d closes its listener ([L4-error-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md)), and gave none over TLS in the one measured run ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell i).
- A refused token login right after port49d returns is the device's own dead window, not port49: wait it out, or use break-glass ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), cell f2).
- Set the TLS `port`: with none the device dials 6049, not port49d's listener ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell a).

### TLS: a mixed list and an ERROR answer

- With no port set, IOS XE dials 6049 and sends a leaf and an intermediate ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell a).
- With a TLS server listed first and a plain one second, for the same device: the connection was reset before any header ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell j, case j2).
- Over TLS, when port49d answered an ERROR (store unavailable) to the login, break-glass was refused: IOS XE did not fall to its local login ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell i).
- Over TLS, when port49d refused the handshake with an alert, or declined for a window (certificate status unavailable), break-glass logged in on IOS XE ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell i).

!!! warning "Unmeasured: a header on the wire"
    Whether a device that reset the connection would have sent a header had the server stayed up was not measured. port49 refuses a `tls` device's packet on the RFC 8907 listener, so a device that falls back is not served, but a header on the wire is still one.

## Not measured

!!! warning "Unmeasured: why the second-server login once failed"
    One earlier full reference run failed the second-server cell without an explanation and did not repeat in the three runs after it. The cause is unknown ([L52](../lab-register.md#l52), open; [the evidence run](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-f-evidence-run.md) is its history).

!!! warning "Unmeasured: the IOS XE SSH condition after refusals"
    A run of refusals to an unrecognised reply attribute stopped the device answering SSH for about a minute without sending port49 a packet. Whether that is the vty pool is unknown ([L18](../lab-register.md#l18), open; [the reply-attribute note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L18-cisco_iosxe.md)).

!!! warning "Unmeasured: two server objects at one address"
    The reference file says that 17.18.02 drops a second TLS server object that shares an address, so give the two servers distinct addresses; this comes from the file's own comment, and no results note shows the device doing it.

!!! warning "Unmeasured: other IOS XE releases and hardware"
    The lab ran Catalyst 8000V 17.13.01a and 17.18.02 and IOL-XE 17.18.02. What other releases and hardware do is unknown.

## Lab evidence

--8<-- "docs/site/_snippets/evidence/cisco-ios-xe.md"
