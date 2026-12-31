---
title: How Nokia SR Linux behaves, and how we tested it
description: Every measured fact about Nokia SR Linux and port49, with the release it was measured on and a link to the lab note.
platforms:
  - nokia_srlinux
---

# How Nokia SR Linux behaves, and how we tested it

This page holds the measurements behind the [Nokia SR Linux setup page](../../install/device/nokia-sr-linux.md). The lab ran SR Linux 26.7.2-519 in a container, over TACACS+ on port 49 only: there is no TLS reference file for this platform. SR Linux sends no command authorization to port49, so port49's command policy does not apply on it: a command the policy would deny still runs, and the roles configured on the device decide what a user may run. Accounting start and stop records still reach port49 ([L88-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux.md), cell e; [L76-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md)).

## What the lab measured

### Policy and privilege

- Without a [`platforms:`](../../reference/config/policy.md#platforms) block in the policy file every login is refused, because platform set 1.4.0 has no settings for `nokia_srlinux` and the generic settings send no priv-lvl ([QUAL-SR-Linux-26.7.2-519-nokia_srlinux-no-priv-lvl.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/QUAL-SR-Linux-26.7.2-519-nokia_srlinux-no-priv-lvl.md); [L76-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md)).
- With `priv-lvl-authorization true` the device asks port49 for the session's privilege level and for nothing per command, whatever the user types ([L76-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md), cell b).
- `priv-lvl-authorization` defaults to false, and then the device sends port49 no authorization at all (0 requests): every user port49 authenticates gets whatever the device grants without it ([L76-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md), section i).
- A command port49's policy denies on other platforms ran and printed output; port49 received no command authorization ([L88-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux.md), cell e).
- The operator level maps to priv-lvl 1, so an operator is read-only here: only levels 1 and 15 were measured ([L76-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md)).
- A local role grants no service unless `services` lists one, and a user whose roles grant none is refused and the session closed ([L76-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md)).

### Denies

- With `exit-on-reject true` a port49 deny is final. With the default, false, a person port49 denies still gets in if the device has a local account for them ([L76-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md), cell d).
- `exit-on-reject true` makes a port49 deny final, and costs one thing: the break-glass account is refused while port49 is up and denies it ([L76-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md), cell l).

### When port49d is stopped or closes its listeners

- Break-glass logs in with port49d stopped (50 ms), with port49d's listeners closed (2.4 s, and a command ran), and during a store hang (first login at once, 2.9 s). All three held with `exit-on-reject true` ([L88-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux.md), cells b, c, d; [L87-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L87-nokia_srlinux.md), cell b).
- With authentication answered ERROR by the lab's fault switch, break-glass logged in and ran a command in 2.4 s while a port49 user's token login was refused ([L87-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L87-nokia_srlinux.md), cell a). A login port49 authenticated whose session authorization is answered ERROR is refused (cell c).
- With port49d on a real etcd paused until it closed its listeners, break-glass logged in and ran a command in 2.3 s ([L87-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L87-nokia_srlinux.md), cell b).
- With the first server resetting every connection at accept, a token login reached the second server in 2.3 s ([L88-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux.md), cell f).

- With `exit-on-reject true`, break-glass logged in in 70 ms with port49d stopped ([L76-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md), cell l). Under the reference over a pty SSH login it took 50 ms ([L88-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux.md), cell b).
- No single-connection setting exists in the device's schema (`tree flat system aaa server-group`), so a reload has no shared connection to reset ([L88-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux.md), cell g, observed).

### Loading the file

- A script fed `enter candidate`, the file's lines and `commit now` to `sr_cli` as the container's root, and `sr_cli` took them. The device's startup config already had most of those lines ([L88-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux.md)).

### The source address

- `source-address` must be an address configured on an interface of the network instance. The management address is DHCP-learned and the commit refused it. The lab deleted the dhcp-client and set a static address in one commit, and its harness restores the dhcp-client at the end of the run ([L88-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux.md)).

### TLS

- One observation on 26.7.2: with a `tls-profile` set and port 300, the client sent plain TACACS+ (first byte `0xc0`, not `0x16`), and the default control-plane filter accepts a TACACS+ reply only from source port 49, so port 300 needs its own filter entry ([L88-nokia_srlinux-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux-tls.md)).

## Traps

- Set `priv-lvl-authorization true`: the default sends port49 nothing ([L76-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md), section i).
- List `services [ cli ]` on every role you map ([L76-nokia_srlinux.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md)).

## Unmeasured

!!! warning "Unmeasured: TLS on SR Linux"
    Whether SR Linux speaks RFC 9887 is unknown ([L92](../lab-register.md#l92), open). The schema has `server tls-profile`. One observation on 26.7.2: with a profile set and port 300 the client sent plain TACACS+ (first byte `0xc0`, not `0x16`) and the device logged no error and no TLS line in its aaa log, while the login failed ([the TLS observation](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux-tls.md)). That is not a finding that the device cannot do TLS, and it is not a promise that it can. Keep SR Linux on port 49 with the TACACS+ key, and do not count on a profile for confidentiality.

!!! warning "Unmeasured: a port49d whose machine gives no answer"
    A power cut or a dead link, where the device's connection gets no answer at all, is not measured on SR Linux. [The waits section of the break-glass page](../../troubleshoot/break-glass.md#no-answer) has the other platforms. We haven't tested SR Linux for it, and not the TLS files either.

!!! warning "Unmeasured: the console"
    What the SR Linux console does with this file was not measured. Every result on this page is over SSH. Test a break-glass login on the console before you count on it.

!!! warning "Unmeasured: a paste that stops partway, and taking port49 off"
    Nobody pasted the file over SSH. A paste that stops partway, a lockout after the commit, and removing the lines again were not measured. Neither was taking the device out of the inventory to get break-glass in.

!!! warning "Unmeasured: a timeout line, other releases and hardware"
    Every wait on this page was measured with the file as it ships, on SR Linux 26.7.2-519 in a container. What a timeout setting changes, and what other releases and hardware do, is unknown.

!!! warning "Unmeasured: commands in sessions already open"
    What SR Linux does with a session that is already open when port49 stops is unknown: the lab did not run it.

!!! warning "Unmeasured: the default is full admin"
    That `priv-lvl-authorization false` grants full admin comes from the image's own YANG, not from a run: the lab measured only reads as that user ([the SR Linux privilege note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md), section i). Treat it as true and set the option.

## Closing an open session

Tested on SR Linux 26.7.2-519 ([L106](../lab-register.md#l106)), from an admin's port49 session (priv-lvl 15) and from break-glass with port49d stopped:

- A revoked person's open session still ran `show version`; `port49 revoke` listed it as not reached.
- `show system aaa authentication session` lists each login twice: an `sshd` row and a `srlinux-cli` row. The device's own help, `tools system ?`, shows `aaa` and `disconnect`; `tools system aaa authentication session <id> ?` shows `disconnect` and `stop`.
- `tools system aaa authentication session <sshd id> stop` ends the session and the SSH connection: the channel ended 1.1 s after Enter and the client's connection was gone. The admin's session, another user's and a user whose name starts with the first's stayed open. New channels on the connection were refused (pty shell, exec, and OpenSSH `ControlMaster`), the connection was still gone 60 s later, and listing again showed no row of the user's.
- `disconnect` on the `srlinux-cli` row ends the CLI session (8 s in the last run) but not the connection. A revoked person who held it opened a new pty shell and an exec channel and ran `show version`, with no login and no request to port49d. The listing then shows no row of the user's either, so it does not show that the connection is open. Use `stop` on the `sshd` row.
- A person who closes the shell but keeps the SSH connection (OpenSSH `ControlMaster`) has no row in the list at all, so `stop` has nothing to name. After the revoke, a new shell and an exec channel on that connection still ran `show version`. Nothing ended the connection, which was still up 60 s later with the admin's, another user's and a similar-named user's sessions untouched. Tried, as an admin from port49 unless noted:
    - `tools system disconnect user <name>` found no session of that person and ended another user's whose name starts with the typed one. `info from state system ssh-server` and `tools system ssh-server` offer nothing to list or end connections.
    - From `bash`: `ps` lists the person's `sshd-session ... [priv]` processes, but `kill` answered `Operation not permitted` and `sudo -n` printed nothing, as an admin and as break-glass.
    - Disabling and enabling `system ssh-server mgmt` (`admin-state`) and `tools system app-management application sshd-mgmt restart` left the connection up.
    - A reload of the device was not tried.
- One command ends one login. With two logins open, the one named ended and the other stayed.

## Lab evidence

--8<-- "docs/site/_snippets/evidence/nokia-sr-linux.md"
