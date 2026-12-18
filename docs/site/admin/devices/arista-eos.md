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

## What the lab measured

- A deny port49 answers is never tried locally ([L4-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-arista_eos.md)).
- An ERROR does not make break-glass a way around port49: the login falls to the local account, then the exec authorization goes to port49, gets FAIL `store_unavailable`, and does not go on to local, so the person is thrown out ([L4-error-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-arista_eos.md)). [Troubleshooting](../../operate/troubleshooting/index.md#break-glass-does-not-work) says what to do.
- The reference's enable list is `aaa authentication enable default group port49`, with no local method. With one, a port49 user who knew the enable secret reached privileged mode when port49d began answering ERROR at the password step. Break-glass does not need it: while port49d is stopped, it logs in over SSH at level 15 ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)).
- While port49d answers with errors and the two console lines are off, break-glass has no privileged access to the switch: there is no SSH session, and the console gives level 1 and refuses `enable`. The way back is to stop port49d on every server this switch uses and log in over SSH ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)).
- The reference carries two console lines commented out: `aaa authentication login console local` and `aaa authentication enable console local`. With them on and the switch's own enable password set, break-glass reaches privileged mode on the console with port49d up, stopped and answering ERROR, by typing `enable` with that password ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)). Without the password, `enable` on the console asks for nothing and gives full access to break-glass and to a level-1 account alike, so [turn them on in this order](#turn-on-the-console-lines).
- A switch still on the earlier reference's enable list, `aaa authentication enable default group port49 local`, with no enable password is open. On the console with port49d stopped, `enable` gives level 15 with no password asked, to break-glass and to a level-1 account. If port49d starts failing while `enable` is waiting for the password, `enable` takes an empty answer, for both. A port49 user over SSH in that window also reached privileged mode with an empty answer; it was refused with port49d stopped, and when port49d was already failing when `enable` was typed ([L96-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md) measured this list with the password set). Set an enable password now. `port49 devices check-config` reports the `local` on that default list as a method that does not ask port49; it does not tell you the password is missing, so set it either way. It reads a capture of `show running-config sanitized` too: the switch keeps the enable password line there and masks only its value.
- With port49d stopped, break-glass logs in in 60 ms on vEOS and 2.4 s on cEOS; with port49d's listeners closed, in 150 ms and 2.5 s ([L88-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_eos.md); [L88-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos.md), cells b and d).
- While port49d has closed its listeners, commands in sessions that were already open ran under local authorization, so a command port49 would deny is then decided locally ([L41-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-arista_eos.md), cell 3).
- With the first server resetting at accept, a token login reached the second in 300 ms on vEOS and 2.1 s on cEOS ([L88-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_eos.md); [L88-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos.md), cell f).
- Over RFC 9887 on cEOS 4.36.3M: break-glass in 2.3 s with port49d stopped and 2.4 s with its listeners closed, and a token login through the second server in 2.9 s ([L88-arista_ceos-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_ceos-tls.md)).
- Over RFC 9887 EOS sends no server name and offers a session ticket, which port49 accepted 11 of 11 times ([L73-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-arista_ceos.md), cells c and g).
- Break-glass with single-connection on, after port49d reset a de-admitted device's connection, was closed with the fix: on every declined path it logged in within 0.5 s of the key miss ([L31-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L31-arista_eos.md)).
- With `single-connection` set, cEOS 4.36.3M over RFC 9887 still opens a new connection for each login while another is in use, so a failing login never held up another session's command; commands answered in 0.25 s with three failing logins under way ([L94-arista_ceos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-arista_ceos.md)).

## Turn on the console lines

1. Set the switch's own enable password by hand, keep it with the break-glass credentials, and check it is there: `show running-config | include ^enable password` must print a line.
2. Paste the two lines over SSH, not the console, the login line first, and keep that session open. A paste that stops after the login line is safe.
3. On the console, log in as break-glass and type `enable`. It must ask for a password, and it must refuse a wrong one. If it asks for nothing, take both lines off at once, the enable line first: `no aaa authentication enable console local`, then `no aaa authentication login console local`.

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
