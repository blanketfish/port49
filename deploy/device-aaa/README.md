# Reference AAA configurations

<!-- --8<-- [start:reference] -->
One file per platform and transport. Replace each placeholder, create the break-glass
account by hand (with a password only you know: no file here holds one), and paste.

| Platform | TCP (RFC 8907) | TLS (RFC 9887) |
|---|---|---|
| Arista EOS | `arista_eos.cfg` | `arista_eos-tls.cfg` |
| Cisco IOS XE | `cisco_iosxe.cfg` | `cisco_iosxe-tls.cfg` |
| Cisco NX-OS | `cisco_nxos.cfg` | `cisco_nxos-tls.cfg` |
| Juniper Junos | `juniper_junos.set` | `juniper_junos-tls.set` |
| Cisco IOS XR | `cisco_iosxr.cfg` | `cisco_iosxr-tls.cfg` |
| Nokia SR Linux | `nokia_srlinux.cli` | none |

`policy-platforms.yaml` is the `platforms:` block XR and SR Linux need in the policy file.

## Placeholders

| Placeholder | What it is |
|---|---|
| `<PORT49_1>`, `<PORT49_2>` | The two port49 servers' addresses. Always two, and distinct. |
| `<KEY>` | The device's shared key (TCP only; an RFC 9887 server carries none). |
| `<SOURCE_INTERFACE>` | EOS, IOS XE, NX-OS and XR: the interface TACACS+ is sourced from. |
| `<SOURCE_ADDRESS>` | Junos and SR Linux: the source address. |
| `<MGMT_VRF>` | The management VRF or routing instance (`management`, `mgmt_junos`, `Mgmt-intf`...). |
| `<BREAKGLASS_USER>` | The local account that works when port49 does not. Put the same name in `decision_log.local_usernames` in `port49d.yaml`, or port49's log leaves it out. |
| `<TLS_PORT>` | port49d's RFC 9887 listener port. Always set it: the defaults differ (below). |
| `<SERVER_NAME>` | This device's own name (hostname or FQDN), which its certificate carries. Not port49's hostname. |
| `<CERT_ID>` | The device certificate's trustpoint or certificate id. |

Pin the source (spec section 10): port49 keys a device by its source address, so it must not
change with the route.
<!-- --8<-- [end:reference] -->

## Paste the file

For IOS XE and EOS. On a device that doesn't use port49 yet:

1. By hand, create the break-glass account and set the device's own enable secret (EOS: enable password). Keep both
   credentials together. For the `-tls` files, install the device certificate now too. Each file has the steps. On IOS XE
   they need the file's first lines, the two trustpoints, as a paste of their own. The rest, from `aaa new-model` on, is
   the paste of step 3. The lab never ran it in two pastes.
2. Log in over SSH with break-glass. On IOS XE type `configure terminal`. On EOS type `enable`, then `configure`. Keep that
   session open.
3. Paste the whole file without a pause. When it has finished, look for refused lines. A refused line shows
   `port49: this session was not authenticated by port49`: see [Locked out partway](#locked-out-partway). Or it shows
   `% Invalid input`: if break-glass still works in this session, probably a placeholder wasn't replaced. Correct it and paste
   again. On IOS XE two warnings are harmless, and the file names them.
4. If the device isn't in the inventory yet, add it on every port49d it uses. Then wait 1 minute over TCP, or 2 minutes
   over TLS. IOS XE can answer by itself that long without asking port49: 30 to 39 s over TCP (L88), 57 to 67 s over TLS
   (L73, measured once). For EOS the wait is only a precaution.
5. Log in over SSH as a port49 user, and save with `write memory`. Do that before you close the session you pasted in.
   Once port49 serves the device, it refuses break-glass's commands over SSH, also in the session you pasted in. On IOS XE
   it refuses break-glass on the console too.

On a device that uses port49 already, paste with a port49 login that may configure it. With a port49 login, a whole paste was
measured only after a paste that had broken off, not on a device that already had a finished file. If you have no such login,
do the next steps.

### Locked out partway

On EOS, if you have a port49 login that may configure the switch, use it first: log in over SSH, type `configure`, and paste
the whole file again. The switch can stay in the inventory. If the prompt ends in `>`, type `enable` before `configure`: it
asks for the switch's own enable password. This was measured once, after a paste that broke off at the enable line (L98).

On IOS XE, log in again, type `configure terminal`, and paste the whole file again. For the `-tls` file, start at
`aaa new-model`. If the prompt ends in `>`, type `enable` first. It asks for the router's own secret. The router can stay in
the inventory, and port49d can keep running. Use a port49 login over SSH that may configure the router, which works once the
default exec list is in. This was measured on 17.13.01a and 17.18.02, over plain TCP, at three places where the paste had
stopped, with the file as it ships (L102, `tests/lab/results/L102-stops-cisco_iosxe.md`), and at two with the console's own lists in the file (L98). Break-glass can't do it while port49d answers the router, on the
console either.

Without such a login:

1. Take the device out of the inventory on every port49d it uses. If the inventory is synced from NetBox or Nautobot, change it there, or the next sync puts the device back. port49 users can't log in to the device until you put it back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. In a fleet of fewer than ten devices, the 10% limit refuses the removal. [Raise the limit for this change](../../docs/site/admin/inventory-removals.md#a-deliberate-large-removal). Then wait 1 minute over TCP, or 2 minutes over TLS. On IOS XE 17.18.02, SSH once in five tries gave break-glass no session for about four minutes after this. The cause isn't known. Wait and try again.
3. Log in over SSH with break-glass, enter configuration mode as in step 2 above, and paste the whole file again.
4. Put the device back in the inventory, lower the limit again if you raised it, and go on with the steps after the paste.

In two cases only, stop port49d on every server the device uses, in place of steps 1 and 2. Start it again in place of
putting the device back:

- port49d can't reach its store. port49 works for no device then anyway. After the paste, type `end` and save with `write memory` in that session before you start port49d again: while port49d can't reach its store, port49 users can't log in to do it. That wasn't measured.
- The device is the only device in the inventory. port49d refuses an empty inventory, and no other device loses anything.

The back-outs need the same: a port49 login that may configure the device, or break-glass after steps 1 and 2.

To take port49 off an IOS XE router, follow
[Take port49 off the router](../../docs/site/admin/devices/cisco-ios-xe.md#take-port49-off-the-router).

The steps and the order of the lines were measured over plain TCP only (L98), on IOS XE 17.13.01a and 17.18.02 and on vEOS-lab
4.31.2F, with one port49d that was restarted to load each change of the inventory.

## Lines the lab never ran

L88 loaded these files on every lab image, plain TCP and RFC 9887, and they worked (the notes
below cite them). The enable and console lines of the IOS XE and EOS files, and the order of their lines, changed after that. L98 pasted the
new order over plain TCP, on IOS XE with the console's own lists turned on. The IOS XE files now ship those twelve lines
commented out. L102 pasted that file on 17.13.01a and 17.18.02 over plain TCP: the first paste, the places where a paste can stop,
and the twelve lines turned on and off (`tests/lab/results/L102-cisco_iosxe.md`, `L102-stops-cisco_iosxe.md`, `L102-console-lists-cisco_iosxe.md`, and the same with `-iosxe1718`). Still unshown: the Junos TLS enrolment through the PKI store, which the lab
did through a root shell.

Two device facts the lab found: the Junos `source-address` must be an address the box holds
on the routing instance (in the lab, fxp0's own address, because vrnetlab NATs the VM's address);
an address the box does not hold never leaves it. On XR the group `vrf` clause is for a named VRF only: XR reserves
the name `default`, so the default-VRF form omits it (the file ships both, and L88 measured both). The Junos
PKI-store method is not shown to work: the lab placed the trust files and client key through a lab-only root shell. The IOS XE and XR revocation settings are left to you: the
lab used `revocation-check none` and `crl optional` because its CAs publish no CRL.

## What is measured

Cells cite the note that measured them. A cell that says "not measured" cites its open register entry
(L92); treat it as unknown, not as a promise.

**How long a device keeps answering locally after its servers failed** (measured by the
retries in L88 cells a, f, e, f2, f3): vJunos, vSRX, vEOS, cEOS and NX-OS: none beyond the
go-dark bound; XR 26.1.1: about 24 to 46 s; IOS XE: 30 to 39 s over TCP (L88 f2, f3), 57 to 67 s over TLS on 17.18.02, measured
once, after port49d declined or reset the handshakes (L73), the device's own dead-time
(it has no configurable `deadtime`: `deadtime 1` is "Invalid input" and `aaa dead-criteria` is
"Unrecognized", L4-error-cisco_iosxe.md). Inside that window a token login is refused with nothing
sent to port49, and break-glass works. After port49d returns from a stop expect it. On XR, in that window any
local account's password also logs in, including one whose user port49 denies (L88 a, `L88-cisco_xrd.md`: a
login at +12 s succeeded on a local account while port49d was up and saw no request), so keep local
accounts to break-glass only. A deny port49 answers is refused (L88 a; Junos: see its row).

### Junos

Order is `authentication-order tacplus` alone. With `password` listed a port49 deny falls
through to the local password (L4, both Junos images).

**The cost, at 3am:** while port49 answers ERROR (its store is failing), an ERROR is final.
Break-glass waits until go-dark closes the listener, about 5.5 s at the defaults, bounded at 10.5 s (L41), then
logs in. A store restore does not add to the wait: port49d refuses a restored token with a `FAIL`, which is final for that login (the user mints again) and adds no wait to break-glass, and only a port49d that cannot read `meta/witness` answers `ERROR` (`port49_redemption_restore_unjudged`), which go-dark ends only when the store itself is failing; if the store answers and the daemon's role cannot read `meta/witness`, break-glass waits until that is fixed or port49d is stopped.

Login classes are not in the file. Run
`port49 platform export --classes --config port49d.yaml juniper_junos` and load its `set` and `delete` lines;
each class's `idle-timeout` is the least ceiling of the sessions landing in it.

| What | Measured | Note |
|---|---|---|
| A deny | With `authentication-order [ tacplus password ]` the device accepts the local password after port49 replied FAIL; with `tacplus` alone it refuses the login with no fall-through (vSRX; the vJunos-router note shows the same) | `tests/lab/results/L4-juniper_vsrx.md`, `tests/lab/results/L4-juniper_vjunos-router.md` |
| port49 stopped | Break-glass logs in. Junos asks port49 for no command authorization (decision 21), dark or not | `tests/lab/results/L41-juniper_vjunos-router.md`, `L41-juniper_vsrx.md`, `tests/lab/results/L4-juniper_vjunos-router.md`, under the reference: break-glass in 20 to 40 ms (L88 b) |
| ERROR | Final until go-dark, then break-glass, on the measured images. On 26.2R1.7 the note records, with the store hung, the first break-glass login at +0 s and port49d's close line at +5.5 s (L88 c, `L88-juniper_vjunos-router-vjunos26.md`); it does not record what port49 answered the device in that window. The +7 s figures on 23.4 and on vSRX are not confirmed here against a note line | `tests/lab/results/L4-error-juniper_vjunos-router.md`; bound from L41; `tests/lab/results/L88-juniper_vjunos-router-vjunos26.md` (cell c), other L88 notes |
| Dark | Break-glass logs in (L41, both images). Junos asks port49 for no command authorization (decision 21), dark or not. | `L41-juniper_vjunos-router.md`, `L41-juniper_vsrx.md`; under the reference: break-glass logs in and runs a command, 160 to 190 ms (L88 d) |
| Second server | The first server resetting at Accept, the second answering: token login succeeded in 160 to 180 ms (L88 f) | L88 notes |
| Key retire / reload | Session survives; next login break-glass | `tests/lab/results/L29-reload-juniper_vjunos-router.md` (23.4). On 26.2R1.7 the device held no connection open across the reload; on vSRX the in-flight and second command printed, and the next token login was refused for about 5 s with break-glass working (L88 g) |
| Largest `idle-timeout` | 4294967295 minutes; the next value fails the commit (L88 i). `platform export --classes` caps there | `tests/lab/results/L88-juniper_vsrx.md` |
| TLS | Enrolment through the PKI store: not shown (L73 and L88 h placed the trust files and client key through a lab-only root shell). Port, `trusted-ca-group`, `mutual-authentication certificate-id`, `single-connection`. No port: dials 49. SNI: the literal server address. | `tests/lab/results/L73-juniper_vjunos-router.md` (26.2R1.7; not SRX) |
| Reference over TLS | vJunos 26.2R1.7: a, b, d, e, f passed. Break-glass 40 ms stopped, 190 ms dark; token login through the second server in 190 ms (L88 h). The lab placed the trust files and client key through its root shell, so the PKI-store enrolment above is still unshown | `tests/lab/results/L88-juniper_vjunos-router-vjunos26-tls.md` |

### Cisco IOS XE

| What | Measured | Note |
|---|---|---|
| A deny | Never falls through | `tests/lab/results/L4-cisco_iosxe.md` |
| port49 stopped | Break-glass in 20 to 30 ms under the reference (L88 b). Commands in sessions already open are refused `% Authorization failed.` (L35, L41) | `tests/lab/results/L88-cisco_iosxe.md`, `L41-cisco_iosxe.md`, `L35-cisco_iosxe.md` |
| ERROR | Final: the login is refused, not tried locally. The console is no way around it as the file ships: it refused break-glass too (L102, `tests/lab/results/L102-stops-cisco_iosxe.md`). During a store hang the local account works once port49d closes its listener: +6 s (L88 c) | `tests/lab/results/L4-error-cisco_iosxe.md`. Over TLS it was final too (L73 cell i) |
| Enable and the console | Set an enable secret first: with `aaa new-model` on and no `aaa authentication enable` line, anyone who can log in on the console can type `enable` and get full control without a password. With a secret set, `enable` asks for it and refuses a wrong or empty answer. The console follows the same lists as SSH: while port49d answers, or answers `ERROR` because it can't reach its store, it refuses break-glass. With port49d stopped it takes break-glass at level 15, and `configure terminal` opened configuration mode: after each paste the lab finished again, and at the three places where it stopped a paste after the exec list (L102). Not measured: the console with the router out of the inventory. The file carries twelve lines, commented out, that give the console lists of its own: with them on, break-glass gets full control on the console with port49d running, stopped, or unable to reach its store, and a level-1 account stays at level 1 (L96, L98). port49 recommends leaving them off: a shared account doesn't say who logged in, and port49 decides nothing there. It records no login and no command decision from the console then, only accounting records while it can be reached (L102, console-lists). The file says how to turn them on and off; a port49 user did both over SSH with port49d running (L102, console-lists). Measured on a Catalyst 8000V running IOS XE 17.13.01a and 17.18.02, on its virtual console, over plain TCP | `tests/lab/results/L96-cisco_iosxe.md`, `L97-cisco_iosxe.md`, `L97-cisco_iosxe-iosxe1718.md`, `L98-cisco_iosxe.md`, `L98-cisco_iosxe-iosxe1718.md`, `L102-cisco_iosxe.md`, `L102-stops-cisco_iosxe.md`, `L102-console-lists-cisco_iosxe.md`, and the three L102 notes with `-iosxe1718` |
| Dark | Break-glass logs in, 780 ms (L88 d). Commands in sessions already open are refused `% Authorization failed.` (L35, L41) | L88 notes, `L41-cisco_iosxe.md`, `L35-cisco_iosxe.md` |
| Second server | Token login through the second in under 3 s on a fresh device (L88 f). After a break-glass session with port49d stopped, the next token login took 39 s to reach the second (L88 f3, the device's dead window); a session opened before f made f choose no server and f FAILed, which is why the evidence is read after f (`L88-cisco_iosxe-f-evidence-run.md`). One earlier full run failed f unexplained and did not repeat in the three after it; that stays open (L52 is the intermittent-skip entry) | `tests/lab/results/L88-cisco_iosxe.md` (f, f3), `L88-cisco_iosxe-f-evidence-run.md` |
| After port49d returns from a stop | The device answers locally for 30 s measured in f2 (and 39 s in f3): a token login in that window is refused with nothing sent to port49, break-glass works (L88 f2) | `tests/lab/results/L88-cisco_iosxe.md` (f2) |
| Key retire / reload | Session survives; a served device's FAIL is final | `tests/lab/results/L29-reload-cisco_iosxe.md` (17.13). On 17.18.02 the device held no connection open across the reload (L88 g, `L88-cisco_iosxe-iosxe1718.md`) |
| TLS | `tls trustpoint server` names the root (L73 ran it). Port 6049 with none set. Two server objects need two distinct addresses (17.18.02 drops a shared one). On 17.18.02, measured once, after port49d declined or reset the handshakes the client sent port49d nothing and answered locally for 57 to 67 s. SNI: none. Sends leaf and intermediate | `tests/lab/results/L73-cisco_iosxe.md` (17.18.02) |
| Reference over TLS | IOS XE 17.18.02: a, b, d, e, f passed. Break-glass 20 ms stopped, 770 ms dark; token login through the second server in 790 ms (L88 h) | `tests/lab/results/L88-cisco_iosxe-iosxe1718-tls.md` |

### Cisco NX-OS

Paste the file in its order: `aaa accounting` before `aaa authorization config-commands`, because after that line port49 decides every configuration line and refuses an accounting line that follows (L100, `tests/lab/results/L100-cisco_nxos-nxos106.md`, plain TCP; the TLS paste was not measured). After the paste, `show running-config aaa` must show the line. A switch pasted with the old file may lack it: see the NX-OS page, "You pasted the file before the order changed". `end` does not leave configuration mode for break-glass afterwards: expected. Save as a port49 user with `copy running-config startup-config`.

The file sets no list for the console, so the console follows the default login list: with port49d healthy, break-glass is refused there too (10.6(2)F and 10.4(2)F, L100, `tests/lab/results/L100-cisco_nxos-nxos106.md`, `L100-cisco_nxos.md`). On an ERROR or with port49d stopped, the console logs in and takes `show version`. `configure`, a change and its undo, `end` and a save were accepted too, but typed only with `aaa authentication login console local` added to the file (cell L). The switch accepts that line, but it changes nothing for the console: it kept asking port49 and refused break-glass while port49d was healthy (cell L); the shipped file does not have it.

No `deadtime`: with one configured the device does not ask a server again until its minute has passed after the server returns, measured at 50 to 67 s (`L4-error-cisco_nxos.md`, section d). It is an opt-in: the NX-OS page of the docs says what you gain and lose.

| What | Measured | Note |
|---|---|---|
| A deny | Never falls through | `tests/lab/results/L4-cisco_nxos.md` |
| port49 stopped | Break-glass in 140 to 210 ms under the reference (L88 b). While port49 is dark, commands in sessions already open ran under local authorization (L41 cell 3); a command port49 would deny is then decided locally | `tests/lab/results/L88-cisco_nxos.md`, `L41-cisco_nxos.md` |
| ERROR | Over SSH the break-glass login lands (5.2 s over TLS), then port49's authorization FAIL `store_unavailable` refuses its commands. Under the reference the login landed at once, in 2.1 s on 10.4 and 2.4 s on 10.6 (L88 c) | `tests/lab/results/L4-error-cisco_nxos.md`, `tests/lab/results/L73-cisco_nxos.md` |
| Dark | Break-glass logs in, about 1.1 to 1.3 s (L88 d). While port49 is dark, commands in sessions already open ran under local authorization (L41 cell 3); a command port49 would deny is then decided locally | L88 notes, `L41-cisco_nxos.md` |
| Second server | Token login through the second in 1.1 s on 10.4 and 1.2 s on 10.6 (L88 f) | L88 notes |
| Key retire / reload | Session survives; a served device's FAIL is final | `tests/lab/results/L29-reload-cisco_nxos.md` (10.4). On 10.6(2)F the commands after the reload printed, the next token login was refused for 30 s, and break-glass logged in (L88 g, `L88-cisco_nxos-nxos106.md`) |
| TLS | `tacacs-server secure tls` is required (L73 typed it). 10.6(2)F offered no server-trustpoint keyword, so none is set. No port: dials 49. RSA key. SNI: none. Sends leaf and intermediate. With `single-connection` the login reused the probe's connection | `tests/lab/results/L73-cisco_nxos.md` (10.6(2)F); per-request commands `tests/lab/results/L80-cisco_nxos.md` |
| Reference over TLS | NX-OS 10.6(2)F: a, b, d, e, f passed. Break-glass 6.7 s stopped, 1.2 s dark; token login through the second server in 6.2 s, after five connection attempts to the first (L88 h). | `tests/lab/results/L88-cisco_nxos-nxos106-tls.md` |

### Arista EOS

The EOS reference adds `ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>`; the lab's
startup config pinned none. L88 loaded the clause as shipped (default VRF) on vEOS and cEOS.

| What | Measured | Note |
|---|---|---|
| A deny | Never falls through | `tests/lab/results/L4-arista_eos.md` |
| port49 stopped | Break-glass in 60 ms on vEOS, 2.4 s on cEOS under the reference (L88 b). While port49 is dark, commands in sessions already open ran under local authorization (L41 cell 3); a command port49 would deny is then decided locally | `tests/lab/results/L88-arista_eos.md`, `L41-arista_eos.md` |
| ERROR | The login falls to local, then exec authorization goes to port49, gets FAIL `store_unavailable`, and does not go on to local. Under the reference the login landed at once (1.1 s) (L88 c) | `tests/lab/results/L4-error-arista_eos.md` |
| Enable and the console | Set the switch's own enable password first. The file carries two console lines, commented out. While port49d can't reach its store, break-glass has full access neither over SSH nor on the console without them. With the lines on and the password set, break-glass logs in on the console, types `enable` and the password, and gets full control with port49d running, stopped, or unable to reach its store. With the lines on and no password, anyone who can log in on the console can type `enable` and get full control without being asked for one. Over SSH, break-glass gets full control only while port49d is stopped, or the switch is out of the inventory. **A switch still on the earlier enable list, `group port49 local`, with no enable password set is open: set one now.** `arista_eos.cfg` has the steps and the cases. Measured on vEOS-lab 4.31.2F, on its virtual console, over plain TCP; cEOS has no serial console | `tests/lab/results/L96-arista_eos.md`, `L97-arista_eos.md`, `L98-arista_eos.md`, `L98-stops-arista_eos.md` |
| Dark | Break-glass logs in, 150 ms on vEOS and 2.5 s on cEOS (L88 d). While port49 is dark, commands in sessions already open ran under local authorization (L41 cell 3); a command port49 would deny is then decided locally | L88 notes, `L41-arista_eos.md` |
| Second server | Token login through the second in 300 ms on vEOS and 2.1 s on cEOS (L88 f) | L88 notes |
| Key retire / reload | Session survives; a served device's FAIL is final | `tests/lab/results/L29-reload-arista_eos.md` (4.31). cEOS 4.36.3M: the commands after the reload were refused, the next token login was refused for 6 s, break-glass logged in (L88 g, `L88-arista_ceos.md`) |
| TLS | Dials 300 with none set. SNI: none. EOS sends its leaf alone, so set `intermediates_file` under `tls_listener` in `port49d.yaml`. Refuses a server certificate that does not name the configured address | `tests/lab/results/L73-arista_ceos.md` (4.36.3M) |
| Reference over TLS | cEOS 4.36.3M: a, b, d, e, f passed. Break-glass 2.3 s stopped, 2.4 s dark; token login through the second server in 2.9 s (L88 h). EOS shows a TLS host without `port 300`, the default | `tests/lab/results/L88-arista_ceos-tls.md` |

### Cisco IOS XR

Needs the `policy-platforms.yaml` block. XR enrols nothing until a `domain name` is configured (seen during development; unmeasured).

| What | Measured | Note |
|---|---|---|
| A deny | The denied user was tried once before an attempt reached port49, and logged in at +12 s without port49 seeing it (L88 cell a). After earlier failures XR answers locally for about 24 to 46 s and asks port49 nothing. In that window any local account's password logs in, including one whose user port49 denies, so keep local accounts to break-glass only | `tests/lab/results/L88-cisco_xrd.md`, `L88-cisco_xrd-named-vrf.md` |
| port49 stopped | Break-glass in 120 ms (L88 b). Commands in sessions already open: unmeasured | L88 notes |
| ERROR | Break-glass fails, over SSH and on the console: the console asks port49 too, so stop every port49d in the server list to get in. Over TLS: refused after a refused handshake and then an ERROR (L73, `L73-cisco_xrd.md`). Over plain TCP: refused in 3 of 3 tries while port49 answered ERROR (XR closed the SSH connection), and logged in once port49d was stopped (L93, `tests/lab/results/L93-cisco_xrd.md`). On the console, measured 2026-12-19 over plain TCP and over TLS: refused while port49d answered, healthy or with an ERROR, and logged in once it was stopped. On the ERROR, XR accepted the local password, over SSH and on the console, and port49 refused the exec request that followed (L100, `tests/lab/results/L100-cisco_xrd-console.md`, `tests/lab/results/L100-cisco_xrd-tls-console.md`). L88 c ran inside the device's dead window and did not exercise an ERROR, so it shows nothing about one | `tests/lab/results/L100-cisco_xrd-console.md`, `tests/lab/results/L73-cisco_xrd.md`, `tests/lab/results/QUAL-XRd-control-plane-26.1.1-cisco_xrd.md`, `tests/qual/profiles/cisco_iosxr/XRd-control-plane-26.1.1.yaml` |
| Dark | Break-glass logs in, 5.6 s (L88 d). Commands in sessions already open: unmeasured | L88 notes |
| The first paste | As break-glass over SSH, on a router with no AAA. Nothing changes before `commit`: a session cut before it left nothing. After the `commit`, with the router in the inventory, the pasting session is refused every command: it can neither undo nor roll back, and break-glass is refused on the console. A wrong line (`% Invalid input`) doesn't stop the `commit`, and no `show configuration` view showed it: read the paste before you commit. The way out with no port49 user: take the router out of the inventory, wait a minute, log in as break-glass. Don't use `commit confirmed`: the file was gone after the timer in all four runs, and in the two that tried to confirm, the pasting session's `commit` was refused and a port49 user's own `commit` changed nothing. The whole file with its comments went in as one write. XRd 26.1.1, plain TCP | `tests/lab/results/L100-cisco_xrd.md` |
| The console lines | Both files carry seven console lines, commented out. port49 doesn't recommend them: break-glass is for when port49 can't answer. With them on, break-glass logs in on the console and configures with port49d answering, answering ERROR or stopped; port49 records no decision from the console, only accounting records; a port49 user's token is refused there; over SSH nothing changes. The eight lines that take them out again were accepted on the console with port49d stopped. XRd 26.1.1 only: a hardware router's console is unmeasured | `tests/lab/results/L100-cisco_xrd-console-lines.md`, `tests/lab/results/L100-cisco_xrd-tls-console-lines.md` |
| Second server | Token login through the second after 36 s of local answers (L88 f; 31 s with the named VRF; XR's dead window runs 24 to 46 s) | L88 notes |
| Key retire / reload | The command in flight was refused (the reset hit an authorization packet), the second after 5 s, the next token login was refused and break-glass logged in (16 s for three commands) (L88 g) | `tests/lab/results/L88-cisco_xrd.md` |
| Named VRF | The `vrf mgmt` form of the group, with the management interface and SSH server moved into vrf mgmt: a, b, d, e, f passed (L88) | `tests/lab/results/L88-cisco_xrd-named-vrf.md` |
| TLS | No port: dials 49. RSA key. SNI: none. Sends leaf and intermediate. `single-connection` opens its connection at commit. Refused handshake then ERROR: break-glass refused | `tests/lab/results/L73-cisco_xrd.md` (26.1.1) |
| Reference over TLS | XRd 26.1.1, the reference applied unchanged over a lab enrolment: a, b, d, e, f passed. Break-glass 120 ms stopped and 470 ms dark. A token login reached the second server after 26 s (the device's dead window, as over plain TCP) (L88 h). The group `vrf` line is for a named VRF only, as over plain TCP | `tests/lab/results/L88-cisco_xrd-tls.md` |

### Nokia SR Linux

**Warning: on 26.7.2 a `tls-profile` was seen to send plain TACACS+ to the TLS port.** With a profile
set and port 300, the device sent plain TACACS+ with no error and no TLS line in its aaa log (L88 h,
`tests/lab/results/L88-nokia_srlinux-tls.md`; L92 is open). Do not count on it for confidentiality.
Keep SR Linux on port 49 with the shared key until L92 closes.

**SR Linux sends no command authorization to port49**, so port49's command policy does not apply
on SR Linux: a command the policy would deny still runs, and the roles on the device decide what a
user may run. Accounting START and STOP still reach port49 (L76; `tests/lab/results/L88-nokia_srlinux.md`,
cell e).

**`source-address` needs a statically configured address.** The management address is
DHCP-learned, and the commit refuses a `source-address` that is not configured on an interface of
the network instance. A static address cannot be set while the `dhcp-client` is present, so one
commit deletes the dhcp-client and sets the address. The lab harness does this for the run and
restores the dhcp-client at the end.

`exit-on-reject true` makes a port49 deny final. Without it a deny falls through to local
(L76 cell d). `priv-lvl-authorization true` and `services [ cli ]` on each mapped role are
required (L76): with the default, port49 is never asked. The operator level maps to priv-lvl 1,
so an operator is read-only here.

**Measured (L87, 2026-11-04):** with `exit-on-reject true` the break-glass account still logs in
when port49d answers ERROR and once port49d is dark. In 3am terms: break-glass logs in at once.

| What | Measured | Note |
|---|---|---|
| A deny | Final with `exit-on-reject true`; break-glass is refused while port49 is up and denies it | `tests/lab/results/L76-nokia_srlinux.md` (cells d, l) |
| port49 stopped | With `exit-on-reject true`, break-glass logged in (70 ms). Under the reference over a pty SSH login: 50 ms (L88 b). Commands in sessions already open: unmeasured | `tests/lab/results/L76-nokia_srlinux.md` (cell l), `L88-nokia_srlinux.md` |
| ERROR | Under the reference the break-glass login landed at once during a store hang, in 2.9 s (L88 c). With authentication answered ERROR by the lab fault switch it logged in and ran a command in 2.4 s while a port49 user's token login was refused (L87 a). A login port49 authenticated whose session authorization is answered ERROR is refused (L87 c) | `tests/lab/results/L87-nokia_srlinux.md`, `L88-nokia_srlinux.md` |
| Dark | Break-glass logs in and runs a command, 2.1 to 2.4 s (L88 d); with port49d on a real etcd paused until it closed its listeners, it logged in and ran a command in 2.3 s (L87 b, PASS). Commands in sessions already open: unmeasured | `L87-nokia_srlinux.md`, L88 notes |
| Commands | SR Linux asks port49 for no command, so port49 cannot deny one: the command port49's policy denies elsewhere ran, and accounting recorded START and STOP (L88 e). The roles decide what a user may run | L88 notes |
| Second server | The first server resetting at Accept, the second answering: token login in 2.0 to 2.3 s (L88 f) | L88 notes |
| Key retire / reload | No single-connection setting exists in the device's schema (`tree flat system aaa server-group`), so a reload has no shared connection to reset (L88 g, observed) | L88 notes |
| Source address | `source-address` must be configured on an interface of the network instance; the commit refused the DHCP-learned management address and took it once configured statically (L88) | L88 notes |
| TLS | Not measured (register entry L92); the schema has `server tls-profile`. One observation on 26.7.2: with a profile set and port 300 the client sent plain TACACS+ (first byte `0xc0`, not `0x16`), and the default CPM filter accepts a TACACS+ reply only from source port 49 (entry 110), so port 300 needs its own entry (L88 h). That is not a finding that the device cannot do TLS | `tests/lab/results/L88-nokia_srlinux-tls.md` |
