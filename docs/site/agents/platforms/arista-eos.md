---
title: How Arista EOS behaves, and how we tested it
description: Every measured fact about Arista EOS and port49, with the release it was measured on and a link to the lab note.
platforms:
  - arista_eos
  - arista_ceos
---

# How Arista EOS behaves, and how we tested it

This page holds the measurements behind the [Arista EOS setup page](../../install/device/arista-eos.md). The lab ran vEOS-lab 4.31.2F over plain TCP and cEOS-lab 4.36.3M over plain TCP and RFC 9887. The steps and their order were measured on vEOS-lab 4.31.2F over plain TCP only ([L98-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-arista_eos.md)). The lab had one port49d and restarted it to load each change of the inventory.

## What the lab measured

### Denies and errors

- A deny port49 answers is never tried locally ([L4-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-arista_eos.md)).
- An ERROR does not make break-glass a way around port49: the login falls to the local account, then the exec authorization goes to port49, gets FAIL `store_unavailable`, and does not go on to local, so the person is thrown out ([L4-error-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-arista_eos.md)). [Troubleshooting](../../troubleshoot/break-glass.md) says what to do.
- Break-glass gets full control over SSH only while port49d is stopped ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)), or the switch is [out of the inventory](../../install/device/arista-eos.md#locked-out-partway) ([L98-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-arista_eos.md), cell B1). In that cell the lab stopped port49d and started it again with the switch taken out of the inventory. It did not wait for a running port49d to reload the inventory.

### When port49d is stopped or closes its listeners

- With port49d stopped, break-glass logs in in 60 ms on vEOS and 2.4 s on cEOS. With port49d's listeners closed, in 150 ms and 2.5 s ([L88-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_eos.md); [L88-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos.md), cells b and d).
- While port49d has closed its listeners, a command in a session that was already open ran without port49 being asked, so port49's policy did not decide it. That was measured with a permitted command. Whether the switch refuses anything itself then, we haven't tested: a command port49 would deny was never tried ([L41-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-arista_eos.md), cell 3).
- With the first server resetting at accept, a token login reached the second in 300 ms on vEOS and 2.1 s on cEOS ([L88-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_eos.md); [L88-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos.md), cell f).
- Under the reference during a store hang, the break-glass login landed at once (1.1 s) ([L88-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_eos.md), cell c).
- Session survives a key retire or reload, and a served device's FAIL is final ([L29-reload-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L29-reload-arista_eos.md), 4.31). On cEOS 4.36.3M the commands after the reload were refused, the next token login was refused for 6 s, and break-glass logged in ([L88-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos.md), cell g).
- If no port49d in the list gives any answer (a power cut, a dead link), break-glass still logs in, after about 26 seconds, and each command waits about 10 ([L103-both-silent-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-arista_eos.md)).
- With one server silent and one healthy, a user's login took under 1 second and commands did not wait. Break-glass was refused at once ([L103-first-silent-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-arista_eos.md)). EOS stopped asking the silent server once it had found it dead. For how long is not measured.
- After a port49d came back, a port49 user got in after 6.2 seconds, at the first try ([L103-first-silent-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-arista_eos.md), cell H0).
- Measured over plain TCP, by SSH, in December 2026, with the timeouts of the files as shipped. We haven't tested the TLS file for these waits. The break-glass page's [waits section](../../troubleshoot/break-glass.md#no-answer) lists the other platforms ([L103-first-silent-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-arista_eos.md)).
- EOS's CLI offers a `timeout` for each TACACS+ server ([L71-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-arista_eos.md)). The file sets none.

### Enable and the console

- The reference's enable list is `aaa authentication enable default group port49`, with no local method. With one, a port49 user who knew the switch's enable password reached privileged mode when port49d started answering with errors at the password prompt ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)).
- The enable line comes after the login and exec lists: ahead of them, a paste that stops there leaves break-glass at level 1 over SSH, whatever port49d is doing ([L98-stops-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-arista_eos.md)).
- The two optional console lines aren't in the file. Without them, break-glass on the console can't reach full control. With port49d stopped or unable to reach its store, it logs in at level 1 and `enable` is refused. With port49d running, it can't log in on the console at all ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)).
- While port49d can't reach its store, break-glass has full access neither over SSH nor on the console without the two console lines ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)).

### Pasting the file

- Locked out partway, with a port49 login that may configure the switch: pasting the whole file again worked, with the switch in the inventory. This was measured once, after a paste that broke off at the enable line ([L98-stops-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-arista_eos.md)).
- What break-glass can do while a paste is stopped, measured with the paste stopped after the login list, the exec list, the enable line, and just before the last line ([L98-stops-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-arista_eos.md)):
    - **port49d runs:** it is refused over SSH and on the console. A port49 user can still log in over SSH ([L98-stops-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-arista_eos.md)).
    - **port49d is stopped:** it gets in over SSH with full control. After the login list alone it starts at level 1, and `enable` with the switch's own password raises it ([L98-stops-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-arista_eos.md)).
    - **port49d can't reach its store:** once the exec list is in, SSH gives it no prompt, and the console gives it level 1 ([L98-stops-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-stops-arista_eos.md)).

!!! warning "Unmeasured: pasting on a switch that already uses port49"
    With a port49 login, a whole paste was measured only after a paste that had broken off, not on a switch that already had a finished file. Stopping port49d so that it can't reach its store, pasting, then typing `end` and saving with `write memory` before starting port49d again was not measured either.

### TLS (RFC 9887)

- EOS dials 300 when no port is set, sends no server name, and offers a session ticket, which port49 accepted 11 of 11 times ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cells a, c and g).
- EOS sends its leaf certificate alone, so set [`tls_listener.intermediates_file`](../../reference/config/port49d.md#tls_listener-intermediates_file) in `port49d.yaml` to give port49 the intermediate it needs to verify that leaf ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell e).
- EOS refuses a server certificate that does not name the address it was configured with, with a `bad_certificate` alert ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell d).
- On cEOS 4.36.3M over RFC 9887, break-glass logged in in 2.3 s with port49d stopped and 2.4 s with its listeners closed, and a token login went through the second server in 2.9 s ([L88-arista_ceos-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos-tls.md)).
- The reference over TLS on cEOS 4.36.3M passed cells a, b, d, e and f. EOS shows a TLS host without `port 300`, the default ([L88-arista_ceos-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos-tls.md)).
- With `single-connection` set, cEOS 4.36.3M over RFC 9887 still opens a new connection for each login while another is in use, so a failing login never held up another session's command. Commands answered in 0.25 s with three failing logins under way ([L94-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-arista_ceos.md)).
- Break-glass with `single-connection` on, after port49d reset a de-admitted device's connection, was closed with the fix: on every declined path it logged in within 0.5 s of the key miss ([L31-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L31-arista_eos.md)).

### Taking port49 off

- The note calls the back-out lines an observation, a proposal for the reference configuration, and not part of its result. On vEOS-lab 4.31.2F over plain TCP, with port49d running and the switch out of the inventory, all 10 lines were accepted. The configuration read back showed no `aaa` line and no `tacacs-server` line, and break-glass reached configuration mode over SSH and on the console ([L98-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-arista_eos.md), cell A2b).

!!! warning "Unmeasured: parts of taking port49 off"
    Saving, a reload and the TLS file were not measured.

### TLS: a mixed list and an ERROR answer

- With no port set, EOS dials 300 and sends a leaf only ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell a).
- With a TLS server listed first and a plain one second, for the same device: the connection was reset before any header ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell j, case j2).
- Over TLS, when port49d answered an ERROR (store unavailable) to the login, break-glass logged in: EOS (cEOS) fell to its local login ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell i).
- Over TLS, when port49d refused the handshake with an alert, or declined for a window (certificate status unavailable), break-glass logged in on EOS (cEOS) ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell i).

!!! warning "Unmeasured: a header on the wire"
    Whether a device that reset the connection would have sent a header had the server stayed up was not measured. port49 refuses a `tls` device's packet on the RFC 8907 listener, so a device that falls back is not served, but a header on the wire is still one.

## Why the file looks as it does {#why-the-file}

- The break-glass account needs `role network-admin`. When port49 can't be reached, EOS falls back to the local role, and a privilege-15 account without one can't configure anything ([L4-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-arista_eos.md)).
- `enable` has no `local` after `group port49`. With it, a port49 user who knew the switch's own enable password reached privileged mode without port49's check, once port49d answered with errors at the password prompt ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)).
- The enable line comes after the login and exec lists. Ahead of them, a paste that stops there leaves break-glass at level 1 over SSH ([L98-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-arista_eos.md)).
- In the TLS file, `tls` comes right after the address, and each group member names `tls` and the port. A bare member means port 49 over plain TCP and matches no TLS host ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md)).

## Turn on the console lines {#turn-on-the-console-lines}

port49 [doesn't recommend this](../../install/device/index.md#break-glass): break-glass is for when port49 can't answer. The cost is that any local account's password gets in on the console while port49 works, and port49 decides nothing there. With both lines on and port49d running, break-glass logged in on the console, typed `enable` with the password and went to configuration mode, and the lab's list of port49's records for it is empty ([L97-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L97-arista_eos.md), cell k-bg-up). The note does not say whether that list would show accounting records. What port49's log gets for commands typed after that on the console was not measured.

The two console lines are on the [setup page](../../install/device/arista-eos.md#console-lines), not in the file. While port49d can't reach its store, break-glass has full access neither over SSH nor on the console without them. They ship off because they need the switch's own enable password: without it, anyone who can log in on the console can type `enable` and get full control without being asked for a password.

1. Check that the enable password is set: `show running-config | include ^enable password` must print a line. `show running-config sanitized` shows it too, without its value.
2. Log in over SSH, not on the console, and keep that session open. Type `enable` if the prompt ends in `>`, then `configure`. Paste the two lines below, in this order. Use a port49 login that may configure the switch, or break-glass after steps 1 and 2 of [Locked out partway](../../install/device/arista-eos.md#locked-out-partway). If the paste stops after the login line, the console is not open: break-glass logs in at level 1 and `enable` is refused.
3. On the console, log in as break-glass and type `enable`. It must ask for a password, and it must refuse a wrong one. If it asks for nothing, take both lines off at once from the SSH session, the enable line first.

```text title="The two lines"
aaa authentication login console local
aaa authentication enable console local
```

```text title="Take them off"
no aaa authentication enable console local
no aaa authentication login console local
```

Break-glass then logs in on the console, types `enable` and the password, and gets full control with port49d running, stopped, or unable to reach its store.

This was measured on vEOS-lab 4.31.2F, on its virtual console, over plain TCP ([L97-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L97-arista_eos.md)). cEOS has no serial console.

## Still on the earlier enable list? {#still-on-the-earlier-enable-list}

The earlier reference file had `aaa authentication enable default group port49 local`. With no enable password set, that switch is open. Set an enable password now, then change the list to the reference's. After that change, break-glass can't reach full control on the console until you [turn on the console lines](#turn-on-the-console-lines).

- With port49d stopped, anyone who can log in on the console can type `enable` and get full control without being asked for a password. If port49d can't reach its store, the console asks for a password and accepts an empty one.
- If port49d loses its store while a port49 user is at the `enable` password prompt over SSH, an empty answer gives them full control.

[`port49 devices check-config`](../../reference/commands/port49.md#port49-devices-check-config) reports the `local` on that list. It does not tell you that the password is missing. This was measured on vEOS-lab 4.31.2F, over plain TCP ([L97-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L97-arista_eos.md)).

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
