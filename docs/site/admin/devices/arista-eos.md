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

Load [`arista_eos.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/arista_eos.cfg) (TACACS+ on port 49) or [`arista_eos-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/arista_eos-tls.cfg) (RFC 9887, EOS 4.36.1F or later). The [placeholders table](index.md#placeholders) says what each placeholder is. Create the [break-glass](../../concepts/index.md#glossary) account (the device's local login) by hand. The lines that matter, quoted from the files:

```text
ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>
tacacs-server host <PORT49_1> vrf <MGMT_VRF> key 0 <KEY>
aaa group server tacacs+ port49
   server <PORT49_1> vrf <MGMT_VRF>
   server <PORT49_2> vrf <MGMT_VRF>
aaa authentication login default group port49 local
aaa authorization exec default group port49 local
aaa authorization commands all default group port49 local
```

Over TLS the host lines carry the profile and the port:

```text
tacacs-server tls ssl-profile port49-tacacs
tacacs-server host <PORT49_1> tls vrf <MGMT_VRF> single-connection port <TLS_PORT>
```

## Which login to paste with

Paste with a port49 login that may configure this switch, and keep port49d running.

If you have no such login, use break-glass:

1. Take this switch out of the inventory on every port49d it uses. If the inventory is synced from NetBox or Nautobot, change it there, or the next sync puts the device back. port49 users can't log in to the device until you put it back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. In a fleet of fewer than ten devices, the 10% limit refuses the removal. [Raise the limit for this change](../inventory.md#a-deliberate-large-removal).
3. Log in with break-glass, do the work, and save the configuration.
4. Put the device back in the inventory, lower the limit again if you raised it, and log in to the device as a port49 user.

While port49 serves this switch, it refuses break-glass's commands, so the lines after `aaa authorization commands all` probably won't go in. That was not measured on EOS.

In two cases only, stop port49d on every server this switch uses instead, do step 3, and start port49d again:

- port49d can't reach its store. port49 works for no device then anyway.
- This switch is the only device in the inventory. port49d refuses an empty inventory, and no other device loses anything.

## What the lab measured

- A deny port49 answers is never tried locally ([L4-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-arista_eos.md)).
- An ERROR does not make break-glass a way around port49: the login falls to the local account, then the exec authorization goes to port49, gets FAIL `store_unavailable`, and does not go on to local, so the person is thrown out ([L4-error-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-arista_eos.md)). [Troubleshooting](../../operate/troubleshooting/index.md#break-glass-does-not-work) says what to do.
- The reference's enable list is `aaa authentication enable default group port49`, with no local method. With one, a port49 user who knew the switch's enable password reached privileged mode when port49d started answering with errors at the password prompt ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)). If your switch is still on that list, [set an enable password now](#still-on-the-earlier-enable-list).
- The reference carries two console lines, commented out. With them off, break-glass on the console can't reach full control. With port49d stopped or unable to reach its store, it logs in at level 1 and `enable` is refused. With port49d running, it can't log in on the console at all ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)). [Turn them on in this order](#turn-on-the-console-lines).
- While port49d is stopped, break-glass logs in over SSH with full control. While port49d is running or unable to reach its store, SSH refuses it. With the console lines off, the way in is over SSH, after [the break-glass steps](#which-login-to-paste-with) ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)).
- With port49d stopped, break-glass logs in in 60 ms on vEOS and 2.4 s on cEOS; with port49d's listeners closed, in 150 ms and 2.5 s ([L88-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_eos.md); [L88-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos.md), cells b and d).
- While port49d has closed its listeners, commands in sessions that were already open ran under local authorization, so a command port49 would deny is then decided locally ([L41-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-arista_eos.md), cell 3).
- With the first server resetting at accept, a token login reached the second in 300 ms on vEOS and 2.1 s on cEOS ([L88-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_eos.md); [L88-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos.md), cell f).
- Over RFC 9887 on cEOS 4.36.3M: break-glass in 2.3 s with port49d stopped and 2.4 s with its listeners closed, and a token login through the second server in 2.9 s ([L88-arista_ceos-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos-tls.md)).
- Over RFC 9887 EOS sends no server name and offers a session ticket, which port49 accepted 11 of 11 times ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cells c and g).
- Break-glass with single-connection on, after port49d reset a de-admitted device's connection, was closed with the fix: on every declined path it logged in within 0.5 s of the key miss ([L31-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L31-arista_eos.md)).
- With `single-connection` set, cEOS 4.36.3M over RFC 9887 still opens a new connection for each login while another is in use, so a failing login never held up another session's command; commands answered in 0.25 s with three failing logins under way ([L94-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-arista_ceos.md)).

## Turn on the console lines

1. Set the switch's own enable password by hand, and keep it with the break-glass credentials. Without it, anyone who can log in on the console can type `enable` and get full control without being asked for a password. Check it is there: `show running-config | include ^enable password` must print a line. `show running-config sanitized` still shows that an enable password is set, without showing its value.
2. Paste the two lines over SSH, not the console, with [the right login](#which-login-to-paste-with), and keep that session open: `aaa authentication login console local` first, then `aaa authentication enable console local`. If the paste stops after the login line, the console is not open: break-glass logs in at level 1 and `enable` is refused. While port49d is stopped, the enable line by itself also opens the console if no password is set.
3. On the console, log in as break-glass and type `enable`. It must ask for a password, and it must refuse a wrong one. If it asks for nothing, take both lines off at once, the enable line first: `no aaa authentication enable console local`, then `no aaa authentication login console local`.

Break-glass then logs in on the console, types `enable` and the password, and gets full control with port49d running, stopped, or unable to reach its store.

This was measured on vEOS-lab 4.31.2F, on its virtual console, over plain TCP. cEOS has no serial console.

## Still on the earlier enable list?

The earlier reference file had `aaa authentication enable default group port49 local`. With no enable password set, that switch is open. Set an enable password now, then change the list to the reference's. After that change, break-glass can't reach full control on the console until you [turn on the console lines](#turn-on-the-console-lines).

- With port49d stopped, anyone who can log in on the console can type `enable` and get full control without being asked for a password. If port49d can't reach its store, the console asks for a password and accepts an empty one.
- If port49d loses its store while a port49 user is at the `enable` password prompt over SSH, an empty answer gives them full control.

`port49 devices check-config` reports the `local` on that list. It does not tell you that the password is missing. This was measured on vEOS-lab 4.31.2F, over plain TCP.

## Traps

- Set `intermediates_file` for EOS: it sends its leaf alone, and without the intermediate the chain does not verify ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell e).
- Set the TLS port explicitly. With none set EOS dials 300, so the `port` you set must match port49d's RFC 9887 listener ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell a).
- Configure the host by the address its certificate names: EOS refuses a server certificate that does not name the configured address, with a `bad_certificate` alert ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cell d).
- Keep a path that does not need port49 for an ERROR: the local account is thrown out by the exec authorization ([L4-error-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-arista_eos.md)).

## Unmeasured

!!! warning "Unmeasured: the source-interface clause"
    The EOS reference adds `ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>`; the lab's own startup config set none. The reference README reports that the clause loaded as shipped, in the default VRF, on vEOS and cEOS, which this page cannot confirm against a note line. Check that port49 sees the source address you pinned.

!!! warning "Unmeasured: other EOS releases and hardware"
    The lab ran vEOS-lab 4.31.2F over TCP and cEOS-lab 4.36.3M over TCP and RFC 9887. What other releases and hardware do is unknown.

## Lab evidence

--8<-- "docs/site/_snippets/evidence/arista-eos.md"
