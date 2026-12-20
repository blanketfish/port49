# L100: the reference AAA configuration on XRd control plane 26.1.1

Platform: cisco_xrd. Image: XRd control plane 26.1.1. Transport: tls. Measured 2026-12-19 by TestL100.

- Before the enrolment the lab set `domain name lab.port49.test` by break-glass: XR will not enrol a certificate without one, and L100's startup config has none. It is not part of the file under test. The two startup configs (`xrd-startup.cfg`, which L73 enrols on, and `l100-xrd-startup.cfg`) otherwise differ only in the TACACS+ and AAA lines, which L100's leaves out on purpose.
- RFC 9887 enrolment by L73's machinery (its own PKI; the device's key and certificate id `l73-dev`, the root trusted as `port49-root`); port49d's tls_listener on 172.100.100.1:300. The reference TLS file was then applied over it unchanged.
- The router already had its trustpoints and its certificate (L73's enrolment) before the shipped file was committed; the file's own `crypto ca trustpoint` lines were committed over them, and they are not compared when the running config is read back (XR may print them differently). The `aaa` and `tacacs-server` lines are.
- This note is the XRd console over RFC 9887 (TestL100ConsoleTLS), with the shipped file alone. The router was deployed and enrolled once (L73's enrolment) and the shipped TLS file was committed over it; there is one cell. The first-paste cells, the plain TCP file and an NX-OS switch are in the other L100 notes; a hardware router's console and a second port49d are not covered.

Capture: `tests/lab/evidence/L100-xrd261-tls-console-cisco_xrd.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| B | OBSERVED | router in the inventory, port49d stopped: the commit was accepted; after the commit, a probe in the pasting session: refused_with_record; break-glass on the console after the commit, port49d answering: refused; break-glass over SSH, port49d answering ERROR: try 1, right password: no session (ssh: handshake failed: EOF), with its own store_unavailable record, followed by authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]; try 2, wrong password: no session (ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain), with its own store_unavailable record, no authorize_session followed; try 3, right password, again: no session (ssh: handshake failed: EOF), with its own store_unavailable record, followed by authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]; proved: the router sent the exec request only after the right password, so it had taken the password before port49 refused it; break-glass on the console after the commit, port49d answering ERROR (counted only with a store_unavailable record): refused; port49 recorded redeem deny store_unavailable [rem_addr console], then authorize_session deny store_unavailable [rem_addr console, method local]: the router took the local password and port49 answered the exec request; break-glass on the console after the commit, port49d stopped: session; after the undo on the console: missing 1 of 21: aaa authorization commands default group port49 local; command authorization still on: false |

### Cell B evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s) | 13: accepted (0.1 s) | 14: accepted (0.1 s) | 15: accepted (0.1 s) | 16: accepted (0.1 s) | 17: accepted (0.1 s) | 18: accepted (0.1 s) | 19: accepted (0.1 s) | 20: accepted (0.1 s) | 21: accepted (0.1 s)
commit (`commit`): Sat Dec 19 15:50:54.014 UTC
end (`end`)
probe 1 (`show version`): % Command authorization failed % Incomplete command. [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
new break-glass login: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain
port49 user (alice01) (`show version`): Sat Dec 19 15:51:39.064 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [port49: authorize_command permit permit_dominates [rem_addr 172.100.100.1, method tacacsplus]]
after the commit, port49d answering: console before the login: the console showed: Username:
after the commit, port49d answering: break-glass on the console: refused: port49: authentication failed, mint a new token with `port49 token` Username: [port49: redeem deny token_not_found [rem_addr console]]
after the commit, port49d answering: typed on the console: attached 15:51:39.678 | 15:51:39.678 | 15:51:40.310 breakglass | 15:51:40.780 <secret> | detached about 15:51:44.305
port49d answering ERROR: a new break-glass login over SSH (right password): no session: ssh: handshake failed: EOF [port49: redeem deny store_unavailable [rem_addr 172.100.100.1], authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]]
port49d answering ERROR: a new break-glass login over SSH (wrong password): no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain [port49: redeem deny store_unavailable [rem_addr 172.100.100.1], redeem deny store_unavailable [rem_addr 172.100.100.1]]
port49d answering ERROR: a new break-glass login over SSH (right password, again): no session: ssh: handshake failed: EOF [port49: redeem deny store_unavailable [rem_addr 172.100.100.1], authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]]
after the commit, port49d answering ERROR: console before the login: the console showed: Username:
after the commit, port49d answering ERROR: break-glass on the console: refused: not authorized to start an EXEC shell is now available Press RETURN to get started [port49: redeem deny store_unavailable [rem_addr console], authorize_session deny store_unavailable [rem_addr console, method local]]
after the commit, port49d answering ERROR: typed on the console: attached 15:51:49.232 | 15:51:49.232 | 15:51:50.412 breakglass | 15:51:50.883 <secret> | detached about 15:51:51.896
read back with port49d stopped (`show running-config`): the file's lines shown: all
after the commit, port49d stopped: console before the login: the console showed: User Access Verification Username:
after the commit, port49d stopped: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
after the commit, port49d stopped: on the console (`show version`): Sat Dec 19 15:51:55.087 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
console: logout (`exit`): the login prompt came back (return)
after the commit, port49d stopped: typed on the console: attached 15:51:53.495 | 15:51:53.495 | 15:51:54.129 breakglass | 15:51:54.602 <secret> | 15:51:55.077 show version | 15:51:55.178 exit | detached about 15:51:55.624
undo on the console, port49d stopped: console before the login: the console showed: User Access Verification Username:
undo on the console, port49d stopped: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
undo on the console, port49d stopped: on the console (`configure`): Sat Dec 19 15:51:57.479 UTC
undo on the console, port49d stopped: on the console (`no aaa authorization commands default group port49 local`)
undo on the console, port49d stopped: on the console (`commit`): Sat Dec 19 15:51:57.780 UTC
end (`end`)
console: logout (`exit`): the login prompt came back (return)
undo on the console, port49d stopped: typed on the console: attached 15:51:55.916 | 15:51:55.916 | 15:51:56.532 breakglass | 15:51:57.002 <secret> | 15:51:57.470 configure | 15:51:57.671 no aaa authorization commands default group port49 local | 15:51:57.771 commit | 15:51:57.872 end | 15:51:57.973 ...
```
