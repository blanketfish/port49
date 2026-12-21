---
title: Cisco IOS XR
description: Configuring Cisco IOS XR to authenticate and authorize logins through port49, and what the lab measured on XRd.
platforms:
  - cisco_xrd
---

# Cisco IOS XR

With no `port` set, XR's TLS client dials 49, not the RFC's 300, so you always set the TLS server's `port` to match port49d's RFC 9887 listener ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell a). XR also needs a `platforms:` block in the port49 policy file: without it the login works and every command is then refused locally on the device ([QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md); [L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md)). Measured on XRd control plane 26.1.1, over TACACS+ on port 49 and over RFC 9887.

!!! warning "Break-glass refused, on the console too? Stop port49d"
    With the reference configuration, XR's console asks port49 as well. Your [break-glass](../../concepts/index.md#glossary)
    account is refused there, as over SSH, while any port49d in the router's server list answers, even if its store is down.
    This is [what port49 intends](index.md#break-glass): break-glass is for when port49 can't answer.
    The console then shows `port49: authentication failed` or `not authorized to start an EXEC shell`
    ([how it was measured](#break-glass-while-port49d-answers); over SSH: [L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md)).

    1. If port49 works, log in over SSH as a port49 user ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell e).
    2. If not, stop every port49d in the router's server list. Then log in with break-glass ([L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md), cell b). Until you
       start port49d again, nobody can log in with a token on any device that uses it. If the machines give no answer
       at all (a power cut, a dead link), break-glass gets in the same way, in under a second
       ([L103-both-silent-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_xrd.md)). After port49d is back, XR refused users for about half a minute
       ([L103-first-silent-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_xrd.md), cell H0):
       [When port49d's machine gives no answer](index.md#no-answer).

    On etcd, port49d also stops listening by itself,
    [about 5 seconds](../../operate/stores.md#when-the-session-store-is-the-one-that-is-down) after the store stops answering, and break-glass then
    logs in over SSH ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell d). If it is still refused after 15 seconds, stop port49d:
    [in some cases it goes on answering](../../operate/stores.md#port49d-stays-open).

    If you want break-glass on the console at all times, the files carry [console lines](#console-lines), turned off
    ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md)).

## Reference configuration

Load [`cisco_iosxr.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxr.cfg) (TACACS+ on port 49) or [`cisco_iosxr-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxr-tls.cfg) (RFC 9887; XRd 26.1.1 has the client, and the oldest release that has it is not known here: [L71-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-cisco_xrd.md)). The [placeholders table](index.md#placeholders) says what each placeholder is. Create the [break-glass](../../concepts/index.md#glossary) account (the device's local login) first, by hand, with a secret only you know.

Add the [`policy-platforms.yaml`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/policy-platforms.yaml) block to your policy file. Without it, platform set 1.4.0 has no `cisco_iosxr` adapter, the generic adapter sends no priv-lvl, and XR refuses every command locally with `% This command is not authorized` while asking port49 about none; it fails safe, but nothing works ([QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md)). The block:

```yaml
platforms:
  cisco_iosxr:
    privilege:
      readonly: ["priv-lvl=1"]
      operator: ["priv-lvl=1"]
      admin: ["priv-lvl=15"]
```

Only `priv-lvl=15` was measured. Level 1 for `readonly` and `operator` can only grant less than the role says, and on XR that holds only with command authorization configured on the device. [Platform sets](../platform-sets.md) says how platform sets work. The lines that matter, quoted from the files:

```text
tacacs source-interface <SOURCE_INTERFACE> vrf <MGMT_VRF>
tacacs-server host <PORT49_1> key 0 <KEY>
aaa group server tacacs+ port49
 server <PORT49_1>
 server <PORT49_2>
aaa authentication login default group port49 local
aaa authorization exec default group port49 local
aaa authorization commands default group port49 local
```

Over TLS each host carries its port and options, one option per line:

```text
tacacs-server host <PORT49_1> port <TLS_PORT> tls trustpoint <CERT_ID>
tacacs-server host <PORT49_1> port <TLS_PORT> single-connection
```

## Paste the file {#first-paste}

Measured on XRd 26.1.1 over plain TCP, as break-glass over SSH, on a router with no AAA ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md)).

On a router that doesn't use port49 yet:

1. By hand, create the break-glass account, with a secret only you know, and add the `platforms:` block to your policy. [Reference configuration](#reference-configuration) has both.
2. Choose the safe order: paste with the router out of the inventory or with port49d stopped, read the config back, and then add the router. Every line was accepted and read back both ways ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cells A and C).
3. Log in over SSH with break-glass, go to configuration mode, and paste the whole file. Before you `commit`, read the paste for `% Invalid input`: a wrong line doesn't stop the `commit` (under "What you may see").
4. Type `commit`. Nothing changes before the `commit`. A session that closed before it left none of the file's lines ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell B-cut). Don't use `commit confirmed` (under "What you may see").
5. Read the configuration back, and check that every line of the file is there.
6. Add the router to the inventory on every port49d it uses, or start port49d again if you stopped it. The IOS XE and EOS pages wait a minute at this step. A wait here was not measured on XR. In the lab, the pasting session's first command after the router joined the inventory was refused by port49 at the first try ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell A).
7. Log in over SSH as a port49 user. The IOS XE and EOS pages end with a save. XR has none: the `commit` is what put the file in.

On a router that uses port49 already, a port49 user who may configure it pastes the file and commits. The lab did that once, to put a corrected file in ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell B-bad).

What you may see, and why:

- The whole file went in as one write too, with its comments, with port49d running and the router in the inventory ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell F).
- After the `commit`, with the router in the inventory, the session you pasted in can do nothing more: port49 refuses its commands. It could not undo the command authorization line, and `rollback configuration last 1` was refused ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cells A, A-undo, A-roll). Break-glass is refused on the console too ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell A).
- A wrong line doesn't stop the `commit`. One of eleven lines was refused with `% Invalid input detected`, and `show configuration`, `show configuration failed` and `show configuration merge` did not show it. The `commit` was accepted without that line: the candidate shown before the commit lacked it, and the running config could not be read afterwards. Break-glass could not repair it. A port49 user committed the corrected file ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell B-bad). So read the paste for `% Invalid input` before you `commit`.
- Don't use `commit confirmed` for this paste. In all four runs the file was gone after the timer. Two of them tried to confirm: the session that typed it was refused its `commit`, and a port49 user's own `commit` was accepted, said `No configuration changes to commit`, and changed nothing ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cells E1 to E4).

### Locked out partway

**If your session is refused after the `commit`**, use the first of these that you can ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md)):

1. A port49 user who may configure the router logs in and repairs it ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cells B-bad and F).
2. If there is no such user, take the router out of the inventory on every port49d it uses. Wait for `inventory reloaded` in each port49d's log, then wait a minute, and log in as break-glass. The lab restarted port49d with the changed inventory instead of reloading it ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell B1).
3. Or stop every port49d the router uses. Break-glass logs in then ([L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md), cell b).

Once you are in: remove `aaa authorization commands default group port49 local` and `commit`, as the lab did 1 minute 54 seconds after the inventory change ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell B1). Then fix the file, paste it again, and put the router back in the inventory. [To get in with break-glass](../../operate/troubleshooting/index.md#no-token-way-in) has the cases of a synced inventory and a small fleet.

### Break-glass while port49d answers {#break-glass-while-port49d-answers}

Both columns are XRd 26.1.1 with the reference configuration, over plain TCP. The SSH results are in [L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md). The console
results are in [L100-cisco_xrd-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), cell B. Over RFC 9887 the console gave the
same three answers, and SSH the same answer on an `ERROR` ([L100-cisco_xrd-tls-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-tls-console.md), cell B).

| port49d | Over SSH | On the console |
|---|---|---|
| Answers, store healthy | Refused ([L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md), cell c) | Refused ([L100-cisco_xrd-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), cell B) |
| Answers `ERROR` | Refused, in three tries ([L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md), cell a) | Refused ([L100-cisco_xrd-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), cell B) |
| Stopped | Logged in ([L93-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L93-cisco_xrd.md), cell b) | Logged in ([L100-cisco_xrd-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), cell B) |

On an `ERROR`, XR does accept the local password, over SSH and on the console. It then asks port49 whether the account may open a session, and port49 refuses. Over SSH this was tried with the right and with a wrong password: XR asked port49 for a session only after the right one ([L100-cisco_xrd-console.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), cell B).

Not measured on the console: a login after port49d has closed its own listeners. Over SSH,
break-glass logs in then ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell d).

### Break-glass on the console at all times {#console-lines}

port49 [doesn't recommend this](index.md#break-glass). Both files end with seven console lines, commented out. They
give the console a list of its own that names only the router's local accounts. Measured on XRd 26.1.1 over plain
TCP ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L) and over RFC 9887 ([L100-cisco_xrd-tls-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-tls-console-lines.md), cell L), with the same results. With the lines on:

- Break-glass logs in on the console and configures, with port49d answering, answering `ERROR` or stopped ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L).
- Over SSH nothing changes: break-glass is refused while port49d answers ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L).
- Any local account's password gets in on the console (the lab used the break-glass account), and port49 decides nothing there. Its log has no login and no command decision from the console, only accounting records while port49d can be reached ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L).
- A port49 user can't log in on the console: the token was refused there ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L).

To turn them on, remove the `! ` from the seven lines, paste them in configuration mode in the file's order, and
`commit`. In the lab they were committed together with the rest of the file. While port49d answers, a port49 user types them over SSH, because break-glass is refused then. To turn them off, paste the eight
lines the file gives for it and `commit`; the lab did that on the console with port49d stopped ([L100-cisco_xrd-console-lines.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), cell L).

The whole file, comments and the seven commented lines included, went in as one write over SSH, was committed,
and read back with every line ([L100-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md), cell F, XRd 26.1.1 over plain TCP).

!!! warning "Unmeasured: a paste of these lines that stops partway"
    `commit` only when all seven lines are in, or all eight when you turn them off. If the paste stopped partway,
    type `abort` and start again. After you turn them on, keep your SSH session open and log in on the console as
    break-glass, with port49d running, before you close it. This is read from the lines: a list with no line
    that uses it, or a line that names a list that isn't there, is not what the lab committed.

!!! warning "Unmeasured: a hardware router's console, and adding the lines later"
    XRd is a container, and its console is not a serial port. Nothing here says what the lines do on a hardware
    router. Adding the lines to a router that already has the file was not measured.

## What the lab measured

- After earlier failures XR answers locally and asks port49 nothing for a while: the user port49 denies was tried once before an attempt reached port49, and logged in at +12 s without port49 seeing it. In that window a local account can log in without port49, so keep local accounts to break-glass only ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell a).
- When XR asks port49, a user port49 does not know is refused, local account or not. With port49d answering, a user who also had a local account tried to log in: the login was refused in 2 s, and port49's log shows a deny with `token_not_found`. This was the second try; the first is the one in the bullet above. `token_not_found` is port49's answer to a password that is none of its credentials, so the cell shows nothing about a valid credential that policy refuses ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), [L88-cisco_xrd-named-vrf.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-named-vrf.md), [L88-cisco_xrd-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-tls.md), cell a).
- With port49d stopped, break-glass logs in in 120 ms; with port49d's listeners closed in 5.6 s ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cells b and d). [Troubleshooting](../../operate/troubleshooting/index.md#break-glass-does-not-work) has what to do when break-glass does not work.
- During a store hang the first break-glass login landed at once (500 ms) ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell c). That cell ran inside the device's dead window and did not exercise an ERROR reply, so it shows nothing about one.
- With the first server resetting at accept, a token login reached the second server only after 36 s of local answers: the named-VRF run took 31 s ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell f; [L88-cisco_xrd-named-vrf.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-named-vrf.md), cell f).
- XR sends command authorization: one command port49 permitted ran and one it denied was refused, over TLS ([L88-cisco_xrd-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-tls.md), cell e; [L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell a).
- The named-VRF form of the group (`vrf <MGMT_VRF>`, with the management interface and the SSH server moved into that VRF) passed cells a, b, d, e and f ([L88-cisco_xrd-named-vrf.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-named-vrf.md)).
- Over RFC 9887 XR dials 49 with no port, sends no server name, uses an RSA key, and sends its leaf and its intermediate, so no `intermediates_file` is needed. `single-connection` opens its connection when the configuration is committed. It refuses a server certificate naming only a DNS name (no alert, cause unproven), and refuses one naming another address, an expired one and one from a CA it was never given, the last three with `certificate_unknown` ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cells a, c, d, e, h).
- After a refused handshake and then an ERROR reply, the login was refused and break-glass failed (862 ms, the SSH session closed). Don't count on the console: it [refuses break-glass too](#break-glass-while-port49d-answers), over plain TCP and over TLS ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell i).
- With `single-connection` over TLS, XR notices port49d's idle close only on its next request, even 5 s later. That request is reset, XR resends it on a new connection, and it is answered about 0.35 s later. No command or logout record was lost or answered locally in 27 cycles ([L95-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L95-cisco_xrd.md)).
- The reference over TLS, applied unchanged over a lab enrolment: break-glass in 120 ms with port49d stopped and 470 ms with its listeners closed, and a token login through the second server after 26 s, the device's dead window as over plain TCP ([L88-cisco_xrd-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-tls.md)).
- XR's CLI offers a `timeout` and a `holddown-time` for each TACACS+ server ([L71-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-cisco_xrd.md)). The files set neither.

## Traps

- The group's `vrf` line is for a named management VRF; a device managing in the default VRF leaves it out. The file ships both forms and both passed the reference cells ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md); [L88-cisco_xrd-named-vrf.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd-named-vrf.md)).
- Keep `aaa authorization commands default group port49 local` in the configuration: with it XRd sent a permitted command authorization to port49 ([L73-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_xrd.md), cell a).
- A refused token login after port49d returns is XR's dead window, not port49: break-glass logged in while the token login waited ([L88-cisco_xrd.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), cell f).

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
    Removing the file's lines again was not measured on XR. [Locked out partway](#locked-out-partway) has what the lab did measure: one line removed and committed by break-glass, with the router out of the inventory.

!!! warning "Unmeasured: a timeout or hold-down line"
    The files set no `timeout` and no `holddown-time`. XR offers both per server, and every wait on this page was measured with the defaults. What other values change was not measured.

!!! warning "Unmeasured: other XR releases and hardware"
    The lab ran XRd control plane 26.1.1, a container, over TCP and RFC 9887. What other releases and hardware routers do is unknown.

## Lab evidence

--8<-- "docs/site/_snippets/evidence/cisco-ios-xr.md"
