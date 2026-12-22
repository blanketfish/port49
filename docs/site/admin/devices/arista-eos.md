---
title: Arista EOS
description: Configuring Arista EOS to authenticate and authorize logins through port49, and what the lab measured on vEOS and cEOS.
platforms:
  - arista_eos
  - arista_ceos
---

# Arista EOS

EOS sends its leaf certificate alone over RFC 9887, so set `intermediates_file` under `tls_listener` in `port49d.yaml` to give port49 the intermediate it needs to verify that leaf. EOS also dials 300, the RFC's port, when none is set, and refuses a server certificate that does not name the address it was configured with ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cells a, d and e). Measured on vEOS-lab 4.31.2F (TCP) and cEOS-lab 4.36.3M (TCP and RFC 9887).

## Reference configuration

Load [`arista_eos.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/arista_eos.cfg) (TACACS+ on port 49) or [`arista_eos-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/arista_eos-tls.cfg) (RFC 9887, EOS 4.36.1F or later). The [placeholders table](index.md#placeholders) says what each placeholder is. [Paste it in these steps](#paste-the-file), which need a [break-glass](../../concepts/index.md#glossary) account (the device's local login). The lines that matter, quoted from the files:

```text
ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>
tacacs-server host <PORT49_1> vrf <MGMT_VRF> key 0 <KEY>
aaa group server tacacs+ port49
   server <PORT49_1> vrf <MGMT_VRF>
   server <PORT49_2> vrf <MGMT_VRF>
aaa authentication login default group port49 local
aaa authorization exec default group port49 local
aaa authentication enable default group port49
aaa authorization commands all default group port49 local
```

Over TLS the host lines carry the profile and the port:

```text
tacacs-server tls ssl-profile port49-tacacs
tacacs-server host <PORT49_1> tls vrf <MGMT_VRF> single-connection port <TLS_PORT>
```

## Paste the file

On a switch that doesn't use port49 yet:

1. By hand, create the break-glass account and set the switch's own enable password. Keep both credentials together. `show running-config | include ^enable password` must print a line. For `arista_eos-tls.cfg`, install the device certificate now too, with the steps at the top of the file.
2. Log in over SSH with break-glass. Type `enable`, then `configure`. Keep that session open.
3. Paste the whole file, in its order and without a pause. When it has finished, look for refused lines. A refused line shows `port49: this session was not authenticated by port49`: see [Locked out partway](#locked-out-partway). Or it shows `% Invalid input`: if break-glass still works in this session, probably a placeholder wasn't replaced. Correct it and paste the whole file again.
4. If the switch isn't in the inventory yet, add it on every port49d it uses. Then wait 1 minute over TCP, or 2 minutes over TLS, in case the switch still answers by itself.
5. Log in over SSH as a port49 user, and save from there with `write memory`. Once port49 serves the switch, it refuses break-glass's commands, also in the session you pasted in.
6. Leave the file's two console lines off. port49 doesn't recommend turning them on. [Turn on the console lines](#turn-on-the-console-lines) says what they change and what they cost.

On a switch that uses port49 already, paste with a port49 login that may configure it. With a port49 login, a whole paste was measured only after a paste that had broken off, not on a switch that already had a finished file. If you have no such login, follow [Locked out partway](#locked-out-partway).

### Locked out partway

If you have a port49 login that may configure the switch, use it first: log in over SSH, type `configure`, and paste the whole file again. The switch can stay in the inventory. If the prompt ends in `>`, type `enable` before `configure`: it asks for the switch's own enable password. This was measured once, after a paste that broke off at the enable line ([L98-stops-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-arista_eos.md)).

Without such a login:

1. Take the switch out of the inventory on every port49d it uses. If the inventory is synced from NetBox or Nautobot, change it there, or the next sync puts the device back. port49 users can't log in to the device until you put it back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. In a fleet of fewer than ten devices, the 10% limit refuses the removal. [Raise the limit for this change](../inventory-removals.md#a-deliberate-large-removal). Then wait 1 minute over TCP, or 2 minutes over TLS.
3. Log in over SSH with break-glass. Type `enable`, then `configure`, and paste the whole file again.
4. Put the device back in the inventory, lower the limit again if you raised it, and go on with the steps after the paste.

In two cases only, stop port49d on every server the switch uses, in place of steps 1 and 2. Start it again in place of
putting the device back:

- port49d can't reach its store. port49 works for no device then anyway. After the paste, type `end` and save with `write memory` in that session before you start port49d again: while port49d can't reach its store, port49 users can't log in to do it. That wasn't measured.
- The switch is the only device in the inventory. port49d refuses an empty inventory, and no other device loses anything.

What break-glass can do meanwhile, measured with the paste stopped after the login list, the exec list, the enable line, and just before the last line ([L98-stops-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-arista_eos.md)):

- **port49d runs:** it is refused over SSH and on the console. A port49 user can still log in over SSH.
- **port49d is stopped:** it gets in over SSH with full control. After the login list alone it starts at level 1, and `enable` with the switch's own password raises it.
- **port49d can't reach its store:** once the exec list is in, SSH gives it no prompt, and the console gives it level 1.

The steps and the order were measured on vEOS-lab 4.31.2F over plain TCP only ([L98-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-arista_eos.md)). The lab had one port49d and restarted it to load each change of the inventory.

## What the lab measured

- A deny port49 answers is never tried locally ([L4-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-arista_eos.md)).
- An ERROR does not make break-glass a way around port49: the login falls to the local account, then the exec authorization goes to port49, gets FAIL `store_unavailable`, and does not go on to local, so the person is thrown out ([L4-error-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-arista_eos.md)). [Troubleshooting](../../operate/troubleshooting/index.md#break-glass-does-not-work) says what to do.
- The reference's enable list is `aaa authentication enable default group port49`, with no local method. With one, a port49 user who knew the switch's enable password reached privileged mode when port49d started answering with errors at the password prompt ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)). The line comes after the login and exec lists: ahead of them, a paste that stops there leaves break-glass at level 1 over SSH, whatever port49d is doing ([L98-stops-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-arista_eos.md)). If your switch still has the list with `local`, [set an enable password now](#still-on-the-earlier-enable-list).
- The reference carries two console lines, commented out. With them off, break-glass on the console can't reach full control. With port49d stopped or unable to reach its store, it logs in at level 1 and `enable` is refused. With port49d running, it can't log in on the console at all ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)). [Turn them on in this order](#turn-on-the-console-lines).
- If no port49d in the list gives any answer (a power cut, a dead link), break-glass still logs in, after about 26 seconds, and each command waits about 10 ([L103-both-silent-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-arista_eos.md)). With one silent and one healthy, users notice little and break-glass is refused ([L103-first-silent-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-arista_eos.md)): [When port49d's machine gives no answer](index.md#no-answer).
- Break-glass gets full control over SSH only while port49d is stopped ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)), or the switch is [out of the inventory](#locked-out-partway) ([L98-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-arista_eos.md)).
- With port49d stopped, break-glass logs in in 60 ms on vEOS and 2.4 s on cEOS; with port49d's listeners closed, in 150 ms and 2.5 s ([L88-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_eos.md); [L88-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos.md), cells b and d).
- While port49d has closed its listeners, commands in sessions that were already open ran under local authorization, so a command port49 would deny is then decided locally ([L41-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-arista_eos.md), cell 3).
- With the first server resetting at accept, a token login reached the second in 300 ms on vEOS and 2.1 s on cEOS ([L88-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_eos.md); [L88-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos.md), cell f).
- Over RFC 9887 on cEOS 4.36.3M: break-glass in 2.3 s with port49d stopped and 2.4 s with its listeners closed, and a token login through the second server in 2.9 s ([L88-arista_ceos-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos-tls.md)).
- Over RFC 9887 EOS sends no server name and offers a session ticket, which port49 accepted 11 of 11 times ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cells c and g).
- Break-glass with single-connection on, after port49d reset a de-admitted device's connection, was closed with the fix: on every declined path it logged in within 0.5 s of the key miss ([L31-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L31-arista_eos.md)).
- With `single-connection` set, cEOS 4.36.3M over RFC 9887 still opens a new connection for each login while another is in use, so a failing login never held up another session's command; commands answered in 0.25 s with three failing logins under way ([L94-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-arista_ceos.md)).
- EOS's CLI offers a `timeout` for each TACACS+ server ([L71-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-arista_eos.md)). The file sets none.

## Turn on the console lines

port49 [doesn't recommend this](index.md#break-glass): break-glass is for when port49 can't answer. The cost is that any local account's password gets in on the console while port49 works, and port49 decides nothing there. With both lines on and port49d running, break-glass logged in on the console, typed `enable` with the password and went to configuration mode, and the lab's list of port49's records for it is empty ([L97-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L97-arista_eos.md), cell k-bg-up). The note does not say whether that list would show accounting records. What port49's log gets for commands typed after that on the console was not measured.

The file carries two console lines, commented out. While port49d can't reach its store, break-glass has full access neither over SSH nor on the console without them. They ship off because they need the switch's own enable password: without it, anyone who can log in on the console can type `enable` and get full control without being asked for a password.

1. Check that the enable password is set: `show running-config | include ^enable password` must print a line. `show running-config sanitized` shows it too, without its value.
2. Log in over SSH, not on the console, and keep that session open. Type `enable` if the prompt ends in `>`, then `configure`. Paste the two lines: `aaa authentication login console local` first, then `aaa authentication enable console local`. Use a port49 login that may configure the switch, or break-glass after steps 1 and 2 of [Locked out partway](#locked-out-partway). If the paste stops after the login line, the console is not open: break-glass logs in at level 1 and `enable` is refused.
3. On the console, log in as break-glass and type `enable`. It must ask for a password, and it must refuse a wrong one. If it asks for nothing, take both lines off at once from the SSH session, the enable line first: `no aaa authentication enable console local`, then `no aaa authentication login console local`.

Break-glass then logs in on the console, types `enable` and the password, and gets full control with port49d running, stopped, or unable to reach its store.

This was measured on vEOS-lab 4.31.2F, on its virtual console, over plain TCP ([L97-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L97-arista_eos.md)). cEOS has no serial console.

## Take port49 off the switch

1. Take the switch out of the inventory and wait, as in steps 1 and 2 of [Locked out partway](#locked-out-partway).
2. Check that the switch's own enable password is set. If the two console lines are on, take them off, the enable line first.
3. Log in over SSH with break-glass, type `enable`, then `configure`, and enter these lines in this order, with your own values:

    ```text
    no aaa authorization commands all default group port49 local
    no aaa accounting commands all default start-stop group port49
    no aaa accounting exec default start-stop group port49
    no aaa authentication enable default group port49
    no aaa authorization exec default group port49 local
    no aaa authentication login default group port49 local
    no aaa group server tacacs+ port49
    no tacacs-server host <PORT49_2> vrf <MGMT_VRF>
    no tacacs-server host <PORT49_1> vrf <MGMT_VRF>
    no ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>
    ```

4. Keep that session open until break-glass has logged in again over SSH and on the console, and `enable` works in both.
5. Save with `write memory`, and check that `show startup-config | include tacacs|port49` prints nothing.

This was measured once, on vEOS-lab 4.31.2F over plain TCP, with port49d running and the switch out of the inventory. Saving, a reload and the TLS file were not measured.

## Still on the earlier enable list?

The earlier reference file had `aaa authentication enable default group port49 local`. With no enable password set, that switch is open. Set an enable password now, then change the list to the reference's. After that change, break-glass can't reach full control on the console until you [turn on the console lines](#turn-on-the-console-lines).

- With port49d stopped, anyone who can log in on the console can type `enable` and get full control without being asked for a password. If port49d can't reach its store, the console asks for a password and accepts an empty one.
- If port49d loses its store while a port49 user is at the `enable` password prompt over SSH, an empty answer gives them full control.

`port49 devices check-config` reports the `local` on that list. It does not tell you that the password is missing. This was measured on vEOS-lab 4.31.2F, over plain TCP ([L97-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L97-arista_eos.md)).

## Traps

- Set `intermediates_file` for EOS: it sends its leaf alone, and without the intermediate the chain does not verify ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell e).
- Set the TLS port explicitly. With none set EOS dials 300, so the `port` you set must match port49d's RFC 9887 listener ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell a).
- Configure the host by the address its certificate names: EOS refuses a server certificate that does not name the configured address, with a `bad_certificate` alert ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell d).
- Keep a path that does not need port49 for an ERROR: the local account is thrown out by the exec authorization ([L4-error-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-arista_eos.md)).

## Unmeasured

!!! warning "Unmeasured: the source-interface clause"
    The EOS reference adds `ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>`; the lab's own startup config set none. The reference README reports that the clause loaded as shipped, in the default VRF, on vEOS and cEOS, which this page cannot confirm against a note line. Check that port49 sees the source address you pinned.

!!! warning "Unmeasured: a timeout or dead-time line"
    The file sets no `timeout`. EOS offers one per server, and every wait on this page was measured with the default. What another value changes was not measured, and neither was a dead-time setting.

!!! warning "Unmeasured: other EOS releases and hardware"
    The lab ran vEOS-lab 4.31.2F over TCP and cEOS-lab 4.36.3M over TCP and RFC 9887. What other releases and hardware do is unknown.

## Lab evidence

--8<-- "docs/site/_snippets/evidence/arista-eos.md"
