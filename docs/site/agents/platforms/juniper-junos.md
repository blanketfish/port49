---
title: How Juniper Junos behaves, and how we tested it
description: Every measured fact about Juniper Junos and port49, with the release it was measured on and a link to the lab note.
platforms:
  - juniper_vjunos-router
  - juniper_vjunos
  - juniper_vsrx
  - juniper_srx
---

# How Juniper Junos behaves, and how we tested it

This page holds the measurements behind the [Juniper Junos setup page](../../install/device/juniper-junos.md). The lab ran vSRX3 21.4R3.15 and vJunos-router 23.4R2-S2.1 and 26.2R1.7, all virtual. It measured nothing on hardware. Setting `authentication-order tacplus` alone, as the reference file does, leaves no local password behind port49: listing `password` after it makes a denied login fall through to the local password ([vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-juniper_vsrx.md), [vJunos-router](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-juniper_vjunos-router.md)).

## What the lab measured

### Denies and errors

- An ERROR is final. [Break-glass](../../reference/glossary.md) waits until port49d closes its listener (about 5.5 s at the defaults, bounded at 10.5 s) and then logs in. On 26.2R1.7 the first break-glass login landed at once ([L4-error-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-juniper_vsrx.md), [L88-juniper_vjunos-router-vjunos26.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vjunos-router-vjunos26.md), cell c, [L41-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-juniper_vjunos-router.md)). [Troubleshooting](../../troubleshoot/break-glass.md) and the [failure matrix](../failure-matrix.md#when-logins-fail) say what to do while you wait.
- In a store hang on vJunos-router 23.4R2-S2.1 and on vSRX3 21.4R3.15, break-glass first logged in 7 s after the hang began. port49d's log line that it closed its listeners came at 5.5 s ([L88-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vjunos-router.md), [L88-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vsrx.md), cell c).

### When port49d is stopped or closes its listeners

- With port49d stopped, break-glass logs in in 20 to 40 ms. With port49d's listeners closed it logs in and runs a command in 160 to 190 ms. Junos asks port49 for no command authorization either way ([L88-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vjunos-router.md), cells b and d; [L41-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-juniper_vjunos-router.md), [L41-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-juniper_vsrx.md)).
- If no port49d in the list gives any answer (a power cut, a dead link), break-glass logs in after about 6 seconds, and commands do not wait ([L103-both-silent-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-juniper_vsrx.md), vSRX 21.4). With one silent and one healthy, a user's login takes about 3 seconds and break-glass is refused after about 13 seconds ([L103-first-silent-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-juniper_vsrx.md)). On Junos the first login worked, but the lab does not show that Junos had found port49d dead before. A login may itself keep the device from asking again, which the lab did not exclude. Measured over plain TCP, by SSH, in December 2026, with the timeouts of the file as shipped. The break-glass page's [waits section](../../troubleshoot/break-glass.md#no-answer) lists the other platforms.
- A store restore does not add to the wait: port49d refuses a restored token with a `FAIL`, which is final for that login (the user mints again) and adds no wait to break-glass. Only a port49d that cannot read `meta/witness` answers `ERROR` (`port49_redemption_restore_unjudged`), until port49d closes its listeners: after about 5.5 seconds when the store itself is failing, and after about a minute when the store answers and the daemon's role cannot read `meta/witness` ([when etcd takes no writes](../problems.md#writes); from the code, not measured on Junos). A stopped port49d ends the wait at once ([L4-error-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-juniper_vjunos-router.md)).
- Session survives a key retire or reload; the next login is break-glass ([L29-reload-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L29-reload-juniper_vjunos-router.md), 23.4). On 26.2R1.7 the device held no connection open across the reload. On vSRX the in-flight and second command printed, and the next token login was refused for about 5 s with break-glass working ([L88-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vsrx.md), cell g).
- The first server resetting at accept, the second answering: a token login succeeded in 160 to 180 ms ([L88-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vjunos-router.md), cell f).
- Junos's CLI offers a `timeout` of 1 to 90 seconds for each TACACS+ server ([L71-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-juniper_vjunos-router.md)). The files set none.

### Sessions, classes and replies

- `idle-timeout` per login class: the largest value the device accepts is 4294967295 minutes, and the next value fails the commit. [`port49 platform export --classes`](../../reference/commands/port49.md#port49-platform-export) stops there ([L88-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vsrx.md), cell i). It is set per login class, so it comes from that command, not from the reference file.
- A live shell keeps its access until logout. Junos asks port49 only at login unless `authorization-time-interval` is set; with it set, Junos asked again once, a revoked principal was denied there, and the denial did not end the session ([L36-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L36-juniper_vjunos-router.md), [L36-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L36-juniper_vsrx.md)). [Revocation](../../start/background/revocation.md#what-revocation-cannot-do) has the consequence.
- A permit reply of up to 375 bytes, every attribute at most 255, logged in with no lockout on vJunos-router 23.4R2-S2.1 and 26.2R1.7, and break-glass logged in before and after every step. That is a VM; hardware is below ([L78-vJunos-router-26.2R1.7-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L78-vJunos-router-26.2R1.7-juniper_vjunos-router.md)).
- port49 adds `junoscript **` and `op **` denies (`rpc_entry_denies`) to a reply where a deny is the only guard beneath a sent bit. `view-configuration` is among the bits a reply may send with its reach denied (`deny_reach_bits`). Over an SSH exec channel, `xml-mode netconf need-trailer` was refused with port49's reply and reached NETCONF with a deny of `show configuration` alone and with no deny ([L26c-entries-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L26c-entries-juniper_vjunos-router.md); [L26c-junoscript-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L26c-junoscript-juniper_vjunos-router.md)). [Move to a newer platform set](../../operate/policy/platform-sets.md) says how to pin a set and [`port49 platform upgrade`](../../reference/commands/port49.md#port49-platform-upgrade) how to move one.
- A `junoscript` deny closes the CLI's `xml-mode` route and that session's NETCONF on the images the lab ran. port49 sends it ([L26c-junoscript-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L26c-junoscript-juniper_vjunos-router.md)).

!!! note "Measured: how far the junoscript deny reaches"
    Under port49's reply, REST, the XML API (`xnm-clear-text`, `xnm-ssl`) and `outbound-ssh` were closed on both images, and `xnm-ssh` is not on these releases ([L59](../lab-register.md#l59), closed). On REST and the XML API the denied user logs in and then gets an empty reply: HTTP 200 with an empty multipart body on REST, and on the XML API the line `error: unknown command: xml-mode` and a closed session with no `rpc-reply`. A user without the deny gets the configuration ([L59-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L59-juniper_vjunos-router.md), [L59-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L59-juniper_vsrx.md)).

    [`port49 devices check-config`](../../reference/commands/port49.md#port49-devices-check-config) passes `rest`, `xnm-clear-text`, `xnm-ssl` and `outbound-ssh`. It still reports `xnm-ssh`, `web-management` and `extension-service`, which the lab has not measured. On vSRX the REST result comes from one clean run, because `web-api` restarted during the other REST requests ([L59-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L59-juniper_vsrx.md)).

    Deleting `netconf ssh` leaves NETCONF reachable from the CLI. The control user opened it with `xml-mode netconf` and read the configuration; the entry deny refused it ([L59-cli-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L59-cli-juniper_vjunos-router.md)).

    A user with the measured bits (`view`, `view-configuration`, `clear`, `network`, `trace`) could not read `/config` over `scp`, `sftp` or `ftp`, with or without the deny. The class bits refuse the file ([L59-files-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L59-files-juniper_vjunos-router.md)).

    A readonly can write a file: `| save` and the pager's `s` both worked for the narrow readonly and for the readonly that denies `show configuration` ([L59-cli-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L59-cli-juniper_vjunos-router.md)). The lab measured vJunos-router 23.4R2-S2.1 and vSRX3 21.4R3.15 only; other releases and hardware are unmeasured.

### Loading the file

- Junos answers `unknown command: #` to every comment line in the file. That is harmless, and the other lines are loaded. The lab tried it with the file for port 49 on vSRX 21.4R3.15 ([L88-comments-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-comments-juniper_vsrx.md)) and vJunos-router 23.4R2-S2.1 ([L88-comments-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-comments-juniper_vjunos-router.md)).
- `source-address` must be an address the box holds on the routing instance (in the lab, fxp0's own address, because vrnetlab NATs the VM's address); an address it does not hold never leaves it. Accounting destinations need the routing instance too, or the records never leave ([L88-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vjunos-router.md)).

### TLS (RFC 9887)

- On vJunos-router 26.2R1.7, with no port set the device dials 49, it sends the literal server address as the SNI name, and it sends its leaf and its intermediate certificate ([L73-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-juniper_vjunos-router.md), cells a, c, e).
- Configured with port49d's address, a server certificate that had expired an hour before was refused with a `certificate_expired` alert, and one from a CA the device was never given with an `unknown_ca` alert. With a certificate that named only a DNS name, and with one that named only another address, the login failed and the cause is unproven ([L73-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-juniper_vjunos-router.md), cell d).
- The device sends the server's IP address as the SNI name. If you set [`tls_listener.server_names`](../../reference/config/port49d.md#tls_listener-server_names) in `port49d.yaml`, list every address the device may dial, or leave it unset: otherwise the device sees an `internal_error` alert and port49d logs `tls_refused` with `sni_mismatch` ([L73-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-juniper_vjunos-router.md), cell c). See [TLS](../../install/tls.md).
- Mutual TLS is `tls mutual-authentication certificate-id` on the server and on the accounting destination. Vendor documentation puts the TLS client at Junos 26.2R1 on routing and switching platforms ([L71-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-juniper_vjunos-router.md)).
- The reference over TLS on vJunos-router 26.2R1.7, loaded unchanged, passed cells a, b, d, e and f: break-glass in 40 ms with port49d stopped and 190 ms with its listeners closed, and a token login through the second server in 190 ms ([L88-juniper_vjunos-router-vjunos26-tls.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vjunos-router-vjunos26-tls.md)).
- With `single-connection` set, vJunos-router 26.2R1.7 over RFC 9887 still opens a new connection for each login and for its accounting, sends each accounting record only after the reply to the one before, and, with the reference configuration, asks port49 about no command: it decides commands locally from the login's attributes. A failing login never held up another session, and with every accounting reply held 1.5 s no record was lost ([L94-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L94-juniper_vjunos-router.md)).

### TLS: a mixed list and an ERROR answer

- With no port set, Junos dials 49 and sends a leaf and an intermediate ([L73-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-juniper_vjunos-router.md), cell a).
- With a TLS server listed first and a plain one second, for the same device: the connection was reset before any header ([L73-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-juniper_vjunos-router.md), cell j, case j2).
- Over TLS, when port49d answered an ERROR (store unavailable) to the login, break-glass logged in: Junos (vJunos-router) fell to its local login ([L73-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-juniper_vjunos-router.md), cell i). The lab's authentication order for that run was `tacplus password`, so the local password came after port49d. With `tacplus` alone, as the Junos file ships, an ERROR is final.
- Over TLS, when port49d refused the handshake with an alert, or declined for a window (certificate status unavailable), break-glass logged in on Junos (vJunos-router) ([L73-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-juniper_vjunos-router.md), cell i).

!!! warning "Unmeasured: a header on the wire"
    Whether a device that reset the connection would have sent a header had the server stayed up was not measured. port49 refuses a `tls` device's packet on the RFC 8907 listener, so a device that falls back is not served, but a header on the wire is still one.

## Why the file looks as it does {#why-the-file}

- `authentication-order` is `tacplus` alone. With `password` in it, someone port49 refuses can use a local password ([L4-juniper_vsrx.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-juniper_vsrx.md)).
- `set` adds to a list. So the file deletes `authentication-order` first, or a device that had `[ tacplus password ]` keeps `password` ([L88-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vjunos-router.md)).
- The accounting servers need the routing instance too, or the records never leave the device.
- For the TLS runs, the lab put the CA files under `/var/db/aaa_certs/tacplus_tls/port49`, and the device's key and certificate, through a root shell. The way with the PKI commands isn't tested ([L73-juniper_vjunos-router.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-juniper_vjunos-router.md)).

## Why the login classes go first {#classes-first}

The order is on [the setup page](../../install/device/juniper-junos.md#junos-classes-first): the classes on every device, then the policy.

- port49's reply names no template user, so everybody lands in the class of the user `remote`, and Junos adds port49's rights to that class. `p49-remote` is a class without rights.
- If the policy comes first and `remote` has a broader class, only the deny rules in the reply hold people back, and they are made for `p49-remote`. With `remote` in `super-user`,
  someone whose role permits `show **` and denies `show snmp **` could open configuration mode, and someone with a read-only role that permits `**` could do everything.
- If the device has no user `remote`, every new login of a port49 user ends at once. Its log says `User remote is authenticated successfully but no logical login-id configured`.
- Open sessions keep the rights they had at login, unless `authorization-time-interval` makes Junos ask again.
- Going back works in the reverse order. After `rollback`, read `show | compare`: it also takes back every other change made since.

The lab ran both orders on two virtual images, not on hardware ([L101](../lab-register.md#l101), closed).

## The size a policy test prints

[`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) prints the size of each reply to a device that gets its rules at login. It counts the whole body: 6 bytes, 1 for each attribute, and the attributes. The production report behind the limit does not say which total counts. port49 does not cap the total: it warns over 255 bytes and sends the reply.

- On platform set 1.4.0, a readonly role with `permit: ["show **"]` and `deny: ["show configuration **"]` gives 272 bytes. `permit: ["show version", "show interfaces **", "show route **"]` gives 118.
- `the reply is at least` means that the reply holds a name the test can't know, such as the user name of someone in a directory group. Its length comes on top.
- If `port49d.yaml` lists `juniper_junos`, or a Junos platform of your own, under [`session.ceiling_warning_platforms`](../../reference/config/port49d.md#session-ceiling_warning_platforms), port49 adds a warning of up to 52 bytes to a login shortly before the session ends. With `--config port49d.yaml` the test counts it. Junos didn't show that warning in the lab, so nothing is lost by taking Junos off that list.
- Someone who matches several subjects gets one reply made from all of them, and the test can't add it up. In a scratch copy of the policy, add one made-up subject with a `principal:` and a `username:` as long as that person's, copy every grant of those subjects to it, and run the test. Don't deploy that copy.
- To try a reply over 255 bytes, use a broker and a store of its own and one hardware device, with another session open and the console at hand. A second port49d on the live store proves nothing, because the live broker decides what is sent.

## Unmeasured

!!! warning "Unmeasured: a reply over 255 bytes on hardware"
    Whether Junos on hardware locks a user out when a permit session reply totals more than 255 bytes is unknown ([L78](../lab-register.md#l78), open). The lab ran two VM images only ([the 26.2R1.7 run](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L78-vJunos-router-26.2R1.7-juniper_vjunos-router.md)). The only evidence for hardware is a production prior, not a measurement: the operator's experience on hardware Junos is that a reply over 255 bytes locked the user out. port49 keeps its replies inside a budget for that reason; test any long policy on the hardware you run before you rely on it.

!!! warning "Unmeasured: the Junos TLS certificate enrolment and SRX"
    The documented enrolment through the PKI store (generate-key-pair, generate-certificate-request, local-certificate load, a trusted-ca-group) is not shown to work: the lab placed the trust files and the client key through a lab-only root shell, and the note does not record which of two issued certificates the device sent. Whether SRX speaks RFC 9887 at all, and on which releases, is unknown: the lab has not run it, and the vendor documentation quoted in [the lab's client check](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L71-juniper_vjunos-router.md) puts the TLS client on routing and switching platforms, not SRX.

!!! warning "Unmeasured: what `set` does to a list that is already there"
    That `set` on the list adds to it, so a device already holding `[ tacplus password ]` keeps `password` (the reference file deletes the list first), is reported in the reference README and the file's comments. It is not confirmed here against a note line, and no device debug was captured. Treat it as an expectation (the fall-through with and without `password` is measured: see above) and check the order with `show configuration system authentication-order` after you load the file.

!!! warning "Unmeasured: SRX hardware command denies"
    An operator reported, from SRX hardware running Junos 23.4R2-S8.7, that a deny naming a hierarchy such as `show configuration security` was not enforced and that regex denies of `xml-mode` did not stop `xml-mode netconf` ([operator-reported note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L26c-operator-juniper_srx.md)). The lab did not run those commands on hardware.

!!! warning "Unmeasured: the console"
    What the Junos console does with this file was not measured: whether it asks port49, and whether break-glass gets in there while port49d answers. Every result on this page is over SSH. Test a break-glass login on the console before you count on it.

!!! warning "Unmeasured: a load that stops partway, and taking port49 off"
    The lab loaded the whole file with `load set terminal` and took it back with `rollback 0`, which left the configuration as it was. Its other runs used the file committed whole. A load that stops partway, a lockout after the commit, and removing the lines again were not measured. Nothing changed before a `commit` in that run, so read the candidate with `show | compare` before you commit.

!!! warning "Unmeasured: a timeout line"
    The files set no `timeout`. Junos offers one per server, and every wait on this page was measured with the default. What another value changes was not measured.

!!! warning "Unmeasured: other Junos releases and hardware"
    The lab ran vSRX3 21.4R3.15 and vJunos-router 23.4R2-S2.1 and 26.2R1.7, all virtual. What other releases and hardware do is unknown, beyond the boxes above.

!!! warning "Only one re-authorization"
    Junos re-authorizes an open session once, one interval after login, and no second request came within 20 minutes on either image ([L40](../lab-register.md#l40), closed). A revocation made after that first check did not reach the session. Close it on the device with `request system process terminate <pid>`; see [Closing an open session](#closing-an-open-session). `request system logout user <name>` ends the session but leaves the SSH connection usable.

## Closing an open session

Tested on vJunos-router 23.4R2-S2.1 and vSRX 21.4R3.15 ([L106](../lab-register.md#l106)), with the person's login name, from an admin's port49 session and from break-glass with port49d stopped. The admin's login class has to allow the commands. The lab's `remote` template is `p49-readonly`, so the run gave it `super-user`, and break-glass is `super-user`.

- `request system logout user <name>` ends the session, as seen by the client, within 0.1 s on both images. The admin's own session and another user's session stay open.
- With two sessions of that user open, the same command is refused: `need to qualify <name> with terminal or use 'all' flag`. `request system logout user <name> all` ends every session of that user; `request system logout terminal <pts/N>` ends one.
- The command takes the login name. Two users that share the template user `remote` are told apart by their login names, and closing one left the other open.
- **The SSH connection stays up.** After `request system logout`, a revoked person who holds the connection open (a script, or OpenSSH `ControlMaster`) opened a new pty shell and an exec channel on it and ran `show version`, with no login and no request to port49d, and could 60 s later.
- What ends the connection is `request system process terminate <pid>` for each pid of the user's `sshd: <name> [priv]` process. `show system processes | match "sshd: <name> \[priv"` lists them and only them: with a second user logged in whose name starts with the first's (`slice012` beside `slice01`), that user was not listed and stayed in. The session ended in 3.8 s on both images, new channels were refused, OpenSSH's master was gone, the connection was still gone 60 s later, the admin's session and another user's stayed, and listing again showed no line of the user's. The same form worked from break-glass with port49d stopped.
- `request system process terminate` prints nothing, so list again after it.
- What did not end the connection, each answer in the note: `request system logout pid <pid>` of the `[priv]` process or of its child answers `error: pid must be of mgd`, before and after `request system logout user <name> all`. `request system logout ?` and `request system process ?` offer nothing else.
- `ps` shows two processes per login: `sshd: <name> [priv]` as root, and `sshd: remote@<tty>` under it as the template user.

## Lab evidence

--8<-- "docs/site/_snippets/evidence/juniper-junos.md"
