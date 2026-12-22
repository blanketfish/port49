---
title: Cisco IOS XE
description: Configuring Cisco IOS XE to authenticate and authorize logins through port49, and what the lab measured on it.
platforms:
  - cisco_iosxe
  - cisco_iol
---

# Cisco IOS XE

IOS XE does not fall to its local method when port49 answers ERROR: the login is refused, and [break-glass](../../concepts/index.md#glossary) (the device's local login) fails too, and that lasts until port49d closes its listeners or is stopped. The console is no way around it as the file ships: see [The console](#the-console) ([L4-error-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md); over TLS it was final too, [L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell i). Measured on Catalyst 8000V 17.13.01a (TCP) and 17.18.02 (TCP and RFC 9887); the page also names IOL-XE 17.18.02, which has no TLS client.

## Reference configuration

Load [`cisco_iosxe.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxe.cfg) (TACACS+ on port 49) or [`cisco_iosxe-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxe-tls.cfg) (RFC 9887, IOS XE 17.18.1 or later). The [placeholders table](index.md#placeholders) says what each placeholder is. Then [paste it in these steps](#paste-the-file). The lines that matter, quoted from the files:

```text
aaa group server tacacs+ port49
 server name port49-1
 server name port49-2
 ip vrf forwarding <MGMT_VRF>
 ip tacacs source-interface <SOURCE_INTERFACE>
aaa authentication login default group port49 local
aaa authorization exec default group port49 local
aaa authentication enable default group port49
aaa authorization config-commands
aaa authorization commands 15 default group port49 local
```

Each `tacacs server` in `cisco_iosxe.cfg` also sets `timeout 5`, and the waits over plain TCP on this page were measured with it. `cisco_iosxe-tls.cfg` sets no `timeout`. No other value was measured.

Over TLS each server object carries these instead of a key:

```text
tacacs server port49-1
 address ipv4 <PORT49_1>
 tls port <TLS_PORT>
 tls trustpoint client <CERT_ID>
 tls trustpoint server port49-root
 single-connection
```

## Paste the file

On a router that doesn't use port49 yet:

1. By hand, create the break-glass account and set an enable secret. Keep both credentials together. With `aaa new-model` on and no `aaa authentication enable` line, anyone who can log in on the console can type `enable` and get full control without a password. With a secret set, `enable` asks for it and refuses a wrong or empty answer ([L97-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L97-cisco_iosxe.md)). For `cisco_iosxe-tls.cfg`, install the device certificate now too: the steps at the top of the file use its two `crypto pki trustpoint` blocks as a first paste. The rest, from `aaa new-model` on, is the paste of step 3. The lab never ran the file in two pastes.
2. Log in over SSH with break-glass and type `configure terminal`. Keep that session open.
3. Paste the whole file, in its order and without a pause. When it has finished, look for refused lines. A refused line shows `port49: this session was not authenticated by port49`: see [Locked out partway](#locked-out-partway). Or it shows `% Invalid input detected`: if break-glass still works in this session, probably a placeholder wasn't replaced. Correct it and paste again.
4. If the router isn't in the inventory yet, add it on every port49d it uses. Then wait 1 minute over TCP, or 2 minutes over TLS.
5. Log in over SSH as a port49 user, and save with `write memory`. Do that before you close the session you pasted in. Break-glass can't save: once port49 serves the router, it refuses break-glass's commands over SSH, also in the session you pasted in, and it refuses break-glass on the console. In the lab `write memory` was refused in the pasting session, and a port49 user saved over SSH ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [L102-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe-iosxe1718.md), cells A1, D and F).

On a router that uses port49 already, paste with a port49 login that may configure it. With a port49 login, a whole paste was measured only after a paste that had broken off, not on a router that already had a finished file. If you have no such login, follow [Locked out partway](#locked-out-partway).

What you may see, and why:

- On 17.18.02, over plain TCP, it prints a security warning for each `tacacs server`: `TLS is not configured, exposing traffic to ...`. The line is accepted. Keep pasting. The warning is true: over plain TCP, the shared key only obscures the traffic ([L98-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe-iosxe1718.md)).
- Paste without a pause, because right after `aaa new-model` the console asks for nothing. Anyone at it gets a prompt at level 1, and `enable` with the router's secret gives level 15. It stays so until the default login list is in: the lab found the console open at the three places it stopped a paste before that line, and closed after it ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md), cell S). This is also why the enable secret comes first.
- The enable line comes after the login and exec lists. With it ahead of them, a paste that stops there leaves break-glass at level 1 over SSH, whatever port49d is doing. In this order, break-glass gets full control over SSH while port49d is stopped (17.13.01a and 17.18.02, [L98-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-cisco_iosxe.md), [L98-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-cisco_iosxe-iosxe1718.md)).
- The wait is there because the router can answer by itself for a while without asking port49: 30 to 39 s over TCP ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md)), and 57 to 67 s over TLS, measured once ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md)).
- These steps were measured with the file as it ships, on 17.13.01a and 17.18.02 over plain TCP: every line was accepted with port49d stopped, with the router out of the inventory, and with the router in the inventory from the start, and the whole file went in as one write ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [L102-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe-iosxe1718.md), cells C, A, D and F). Where a paste can stop was measured the same way, at seven places ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md)).

### Locked out partway

Log in again, type `configure terminal`, and paste the whole file again. For the TLS file, start at `aaa new-model`. If the prompt ends in `>`, type `enable` first. It asks for the router's own secret. The router can stay in the inventory, and port49d can keep running, if you have a port49 login over SSH that may configure the router. It works once the default exec list is in. This was measured on 17.13.01a and 17.18.02, over plain TCP, at three places where the paste had stopped ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md), cells R2 to R4). After the login list alone, a port49 user arrived at level 1, `enable` with the router's own secret raised it, and every line was accepted, but the running config could not be read back (cell R1).

Break-glass can't do it while port49d answers the router, on the console either.

If you have no such login:

1. Take the router out of the inventory on every port49d it uses. If the inventory is synced from NetBox or Nautobot, change it there, or the next sync puts the device back. port49 users can't log in to the device until you put it back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. In a fleet of fewer than ten devices, the 10% limit refuses the removal. [Raise the limit for this change](../inventory-removals.md#a-deliberate-large-removal). Then wait 1 minute over TCP, or 2 minutes over TLS. On 17.18.02, SSH once in five tries gave break-glass no session for about four minutes after this. The cause isn't known. Wait and try again.
3. Log in over SSH with break-glass, type `configure terminal`, and paste the whole file again. For the TLS file, start at `aaa new-model`.
4. Put the device back in the inventory, lower the limit again if you raised it, and go on with the steps after the paste.

In two cases only, stop port49d on every server the router uses, in place of steps 1 and 2. Start it again in place of
putting the device back:

- port49d can't reach its store. port49 works for no device then anyway. After the paste, type `end` and save with `write memory` in that session before you start port49d again: while port49d can't reach its store, port49 users can't log in to do it. That wasn't measured.
- The router is the only device in the inventory. port49d refuses an empty inventory, and no other device loses anything.

What break-glass can do meanwhile, measured on 17.13.01a and 17.18.02, over plain TCP ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md), cell S). Before the default login list is in, it can still log in over SSH. It starts at level 1, and `enable` with the router's own secret raises it. Once the default login list is in:

- **port49d runs:** it is refused over SSH and on the console. A port49 user can log in over SSH.
- **port49d is stopped:** it gets in over SSH and on the console. After the login list alone, both start at level 1, and `enable` with the router's own secret raises it. Once the exec list is in, both give level 15, and on the console `configure terminal` opened configuration mode.
- **port49d can't reach its store:** it is refused over SSH and on the console.

### The console {#the-console}

Break-glass is for when port49 can't answer. While port49 works, everybody logs in through port49, on the console too. A shared account such as `breakglass` doesn't say who logged in. [Break-glass](index.md#break-glass) has the whole reason.

So the console follows the same lists as SSH, and `aaa authorization console` makes the router ask them for the level and for each command there too:

- **port49d answers the router:** break-glass is refused on the console, as over SSH. The lab saw this after each finished paste of the file as it ships ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [L102-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe-iosxe1718.md), cells A1, D and F).
- **port49d is stopped:** break-glass logs in on the console at level 15, and `configure terminal` opened configuration mode: after each paste the lab finished again (cells R2 to R4), and at the three places where it stopped a paste after the exec list (cell S) ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md)). The level was 15 too after the lists were turned on and off ([L102-console-lists-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe.md), [L102-console-lists-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe-iosxe1718.md)).
- **port49d can't reach its store:** break-glass is refused on the console, as over SSH, until port49d closes its listeners. The lab saw the refusal at the four places where it stopped a paste after the login list ([L102-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe.md), [L102-stops-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-stops-cisco_iosxe-iosxe1718.md), cell S).
- **A wrong password** is refused on the console with port49d running and with it stopped ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [L102-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe-iosxe1718.md), cell G).

If no port49d in the router's list gives any answer (a power cut, a dead link), break-glass gets in over SSH after a wait. The login took between 10 and 80 seconds, and each command 10, so give it two minutes ([L103-both-silent-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe.md), [run 2](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe-run2.md), [run 3](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe-run3.md)). With one silent and one healthy, users notice little and break-glass is refused ([L103-first-silent-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_iosxe.md)): [When port49d's machine gives no answer](index.md#no-answer).

To get in with break-glass while port49 works, take the router out of the inventory or stop every port49d it uses. [Locked out partway](#locked-out-partway) has the steps.

!!! warning "Unmeasured: two things about the console"
    - The console with the router out of the inventory. The lab logged in over SSH then.
    - A hardware console, and the console of a router that uses port49 over TLS. The lab used a Catalyst 8000V's virtual console over plain TCP.

#### Break-glass on the console at all times

The file carries twelve lines that give the console lists of its own. They ship commented out, and port49 recommends leaving them off.

With them on, the console checks logins, levels and commands against the router's own accounts and never asks port49. Break-glass gets full control there with port49d running, stopped, or unable to reach its store, and a level-1 account stays at level 1 ([L96-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-cisco_iosxe.md), [L98-stops-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-cisco_iosxe.md)).

The cost: any local account's password gets in on the console while port49 works, and port49 decides nothing there. With the lines on and port49d running, break-glass logged in on the console at level 15 and typed four commands. port49 recorded no decision for it: no login, no command. It did get accounting records: of 7 from the router in that time, 5 named break-glass on the console and 2 the port49 user who typed one `show` over SSH. That was the same on both versions ([L102-console-lists-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe.md), [L102-console-lists-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe-iosxe1718.md)).

**To turn them on:** check that an enable secret is set. Remove the `! ` from the twelve lines in your copy of the file, and paste the whole file again with a port49 login that may configure the router. The router may print `%Authorization without the global command 'aaa authorization console' is useless` four times. That is harmless. Then log in on the console with break-glass before you close the session. The file with these lines on is what the lab pasted ([L98-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe.md), [L98-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe-iosxe1718.md)). A port49 user also pasted it over SSH onto a router that had the file without them, with port49d running: all 39 lines were accepted, the warning did not appear, a wrong password was refused on the console and break-glass got level 15 there ([L102-console-lists-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe.md), [L102-console-lists-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe-iosxe1718.md)).

**To turn them off again:** use a port49 login over SSH that may configure the router, and type `configure terminal`. Then, in this order:

```text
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

Keep `aaa authorization console`. Put the `! ` back in your copy of the file. A port49 user typed these twelve lines over SSH with port49d running: all were accepted, the rest of the file was still whole, and the console refused break-glass again while port49d ran and took it at level 15 once port49d was stopped ([L102-console-lists-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe.md), [L102-console-lists-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe-iosxe1718.md)).

!!! warning "Unmeasured: a paste of the twelve lines that stops partway"
    The lab turned the lines on and off whole. It didn't stop partway through either.

The steps and the order of the file were measured on a Catalyst 8000V running IOS XE 17.13.01a and 17.18.02, on its virtual console, over plain TCP only, as the file ships ([L102-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [L102-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe-iosxe1718.md)) and with the console's own lists on ([L98-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe.md), [L98-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe-iosxe1718.md)). The lab had one port49d and restarted it to load each change of the inventory.

## Take port49 off the router

1. Check that an enable secret is set. Take the router out of the inventory and wait, as in steps 1 and 2 of [Locked out partway](#locked-out-partway).
2. Log in over SSH with break-glass, type `configure terminal`, and enter these lines in this order. If you gave the servers other names, use yours in the last two lines:

    ```text
    no aaa authorization commands 15 default group port49 local
    no aaa authorization config-commands
    no aaa authorization commands 7 default group port49 local
    no aaa authorization commands 1 default group port49 local
    no privilege exec level 7 clear counters
    no aaa accounting commands 15 default start-stop group port49
    no aaa accounting commands 7 default start-stop group port49
    no aaa accounting commands 1 default start-stop group port49
    no aaa accounting exec default start-stop group port49
    no aaa authentication enable default group port49
    aaa authorization exec default local
    aaa authentication login default local
    no aaa authorization console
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
    no aaa group server tacacs+ port49
    no tacacs server port49-1
    no tacacs server port49-2
    ```

3. Keep that session open until break-glass has logged in again over SSH and on the console. On the console it now starts at level 1, and `enable` with the router's own secret raises it. The lines that name `CONSOLE` are for a router with the console's own lists turned on.
4. Save with `write memory`.

After the last line, the router doesn't ask port49 any more, even if it is still in the inventory. `aaa new-model` stays on, with the login and exec lists set to `local`. Two lines stay too: `privilege exec level 15 clear counters` and `privilege exec level 1 clear`. What those two do wasn't measured.

**If you stop partway:**

- With the console's own lists turned on, break-glass can log in on the console after every block of lines, with port49d running or stopped. As the file ships, expect the console to do as SSH does (next line); that wasn't measured.
- Over SSH, break-glass is refused while the router is in the inventory and port49d runs, until `aaa authentication login default local` is in. From then on it gets full control.
- A port49 user can't log in any more once `aaa authorization exec default local` is in.

This was measured once on 17.13.01a and once on 17.18.02, on a Catalyst 8000V and its virtual console, over plain TCP ([L98-backout-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe.md), [L98-backout-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-backout-cisco_iosxe-iosxe1718.md)). The router was out of the inventory only for the first five lines, and back in it for the rest. Saving, a reload, a port49 user typing the lines, the TLS file, and a router with the console's own lists off were not measured. The list doesn't remove the trustpoints of `cisco_iosxe-tls.cfg`.

## What the lab measured

- A deny port49 answers is never tried locally: break-glass is not a way around it ([L4-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-cisco_iosxe.md)).
- With port49d stopped, break-glass logs in in 20 to 30 ms, and with port49d's listeners closed in 780 ms. Commands in sessions that were already open are refused with `% Authorization failed.` ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), cells b and d; [L41-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-cisco_iosxe.md); [L35-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L35-cisco_iosxe.md)).
- While port49 answers ERROR, break-glass is refused; with port49d's listener closed it logs in in 60 ms ([L4-error-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md), cells a and c). [Troubleshooting](../../operate/troubleshooting/index.md#break-glass-does-not-work) says what to do while you wait.
- In a store hang, break-glass first logged in 6 s after the hang began. port49d's log line that it closed its listeners came at about 5 s ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), [L88-cisco_iosxe-iosxe1718.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-iosxe1718.md), [L88-cisco_iosxe-f-evidence-run.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-f-evidence-run.md), cell c).
- The reference's enable list is `aaa authentication enable default group port49`, with no local method. With one, a port49 user who knew the enable secret reached privileged mode while port49d was stopped, with no check by port49 ([L96-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-cisco_iosxe.md)). [Paste the file](#paste-the-file) in its order.
- Over TCP the device answers locally for 30 to 39 s after port49d returns from a stop, or after the first server fails: a token login in that window is refused with nothing sent to port49, and break-glass works ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), cells f2 and f3). The device has no configurable dead time: the lab's image offered no setting ([L4-error-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md)).
- Over TLS on 17.18.02, after port49d declined or reset the handshakes, the client sent port49d nothing and answered locally for 57 to 67 s. This was measured once ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell i).
- With the first server resetting at accept, a token login reached the second in under 3 s on a fresh device, and in 790 ms over TLS ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), cell f; [L88-cisco_iosxe-iosxe1718-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-iosxe1718-tls.md)).
- Over TLS with no port set the device dials 6049, it sends no server name, and it sends its leaf and its intermediate ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cells a, c, e).
- IOS XE accepts a server certificate that names only a DNS name, and one that names another IP address, though it was configured by address. It refuses an expired certificate and one from an unknown CA with a `bad_certificate` alert ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell d).
- With `single-connection` on, break-glass after port49d reset a de-admitted device's connection was analysed from earlier runs and closed with the fix: on every declined path it logged in within 0.5 s of the key miss ([L31-breakglass-cisco-singleconnection.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L31-breakglass-cisco-singleconnection.md)).
- IOL-XE 17.18.02 offers no RFC 9887 client in its configuration help: `tacacs-server host <address>` lists `<cr>` only ([L71-cisco_iol-xe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-cisco_iol-xe.md)).

## Traps

- An ERROR is final. It gives no break-glass over TCP until port49d closes its listener ([L4-error-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md)), and gave none over TLS in the one measured run ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell i).
- A refused token login right after port49d returns is the device's own dead window, not port49: wait it out, or use break-glass ([L88-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), cell f2).
- Set the TLS `port`: with none the device dials 6049, not port49d's listener ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell a).
- The device accepts a server certificate naming another address, so it does not check what port49d's certificate names: keep the trust to your own CA ([L73-cisco_iosxe.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md), cell d).
- The revocation settings are left to you: the lab used `revocation-check none` because its CAs publish no CRL ([L88-cisco_iosxe-iosxe1718-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-iosxe1718-tls.md)).

## Unmeasured

!!! warning "Unmeasured: why the second-server login once failed"
    One earlier full reference run failed the second-server cell without an explanation and did not repeat in the three runs after it. The cause is unknown ([L52](../../reference/lab-register.md#l52), open; [the evidence run](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe-f-evidence-run.md) is its history).

!!! warning "Unmeasured: the IOS XE SSH condition after refusals"
    A run of refusals to an unrecognised reply attribute stopped the device answering SSH for about a minute without sending port49 a packet. Whether that is the vty pool is unknown ([L18](../../reference/lab-register.md#l18), open; [the reply-attribute note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L18-cisco_iosxe.md)).

!!! warning "Unmeasured: two server objects at one address"
    The reference file says that 17.18.02 drops a second TLS server object that shares an address, so give the two servers distinct addresses; this comes from the file's own comment, and no results note shows the device doing it.

!!! warning "Unmeasured: other IOS XE releases and hardware"
    The lab ran Catalyst 8000V 17.13.01a and 17.18.02 and IOL-XE 17.18.02. What other releases and hardware do is unknown.

## Lab evidence

--8<-- "docs/site/_snippets/evidence/cisco-ios-xe.md"
