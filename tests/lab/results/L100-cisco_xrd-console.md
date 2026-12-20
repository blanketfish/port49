# L100: the reference AAA configuration on XRd control plane 26.1.1

Platform: cisco_xrd. Image: XRd control plane 26.1.1. Transport: tcp. Measured 2026-12-19 by TestL100.

- This note is the XRd console part of L100 (TestL100Console), run alone. The console is reached with `docker attach` (detach keys, no signal proxying), never with `docker exec` into the CLI, which would skip the login. A hardware router's console, the SSH cells, TLS and a second port49d are not covered.

Capture: `tests/lab/evidence/L100-xrd261-console-cisco_xrd.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| S | OBSERVED | router in the inventory, port49d running: break-glass on the console of a router with no AAA: session |
| B | OBSERVED | router in the inventory, port49d stopped: the commit was accepted; after the commit, a probe in the pasting session: refused_with_record; break-glass on the console after the commit, port49d answering: refused; break-glass over SSH, port49d answering ERROR: try 1, right password: no session (ssh: handshake failed: EOF), with its own store_unavailable record, followed by authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]; try 2, wrong password: no session (ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain), with its own store_unavailable record, no authorize_session followed; try 3, right password, again: no session (ssh: handshake failed: EOF), with its own store_unavailable record, followed by authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]; proved: the router sent the exec request only after the right password, so it had taken the password before port49 refused it; break-glass on the console after the commit, port49d answering ERROR (counted only with a store_unavailable record): refused; port49 recorded redeem deny store_unavailable [rem_addr console], then authorize_session deny store_unavailable [rem_addr console, method local]: the router took the local password and port49 answered the exec request; break-glass on the console after the commit, port49d stopped: session; after the undo on the console: missing 1 of 11; command authorization still on: false |

### Cell S evidence

```
no AAA: console before the login: the console showed: User Access Verification Username:
no AAA: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
no AAA: on the console (`show version`): Sat Dec 19 08:45:23.999 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
console: logout (`exit`): the login prompt came back (return)
no AAA: typed on the console: attached 08:45:21.943 | 08:45:21.943 | 08:45:22.557 breakglass | 08:45:23.024 <secret> | 08:45:23.995 show version | 08:45:24.597 exit | detached about 08:45:25.043
```

### Cell B evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
commit (`commit`): Sat Dec 19 08:46:07.461 UTC
end (`end`)
probe 1 (`show version`): % Command authorization failed % Incomplete command. [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
new break-glass login: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain
port49 user (alice01) (`show version`): Sat Dec 19 08:46:52.308 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [port49: authorize_command permit permit_dominates [rem_addr 172.100.100.1, method tacacsplus]]
after the commit, port49d answering: console before the login: the console showed: Username:
after the commit, port49d answering: break-glass on the console: refused: port49: authentication failed, mint a new token with `port49 token` Username: [port49: redeem deny token_not_found [rem_addr console]]
after the commit, port49d answering: typed on the console: attached 08:46:52.865 | 08:46:52.865 | 08:46:53.512 breakglass | 08:46:53.979 <secret> | detached about 08:46:57.534
port49d answering ERROR: a new break-glass login over SSH (right password): no session: ssh: handshake failed: EOF [port49: redeem deny store_unavailable [rem_addr 172.100.100.1], authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]]
port49d answering ERROR: a new break-glass login over SSH (wrong password): no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain [port49: redeem deny store_unavailable [rem_addr 172.100.100.1], redeem deny store_unavailable [rem_addr 172.100.100.1]]
port49d answering ERROR: a new break-glass login over SSH (right password, again): no session: ssh: handshake failed: EOF [port49: redeem deny store_unavailable [rem_addr 172.100.100.1], authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]]
after the commit, port49d answering ERROR: console before the login: the console showed: Username:
after the commit, port49d answering ERROR: break-glass on the console: refused: is now available Press RETURN to get started [port49: redeem deny store_unavailable [rem_addr console], authorize_session deny store_unavailable [rem_addr console, method local]]
after the commit, port49d answering ERROR: typed on the console: attached 08:47:02.842 | 08:47:02.842 | 08:47:04.073 breakglass | 08:47:04.546 <secret> | detached about 08:47:05.616
read back with port49d stopped (`show running-config`): the file's lines shown: all
after the commit, port49d stopped: console before the login: the console showed: User Access Verification Username:
after the commit, port49d stopped: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
after the commit, port49d stopped: on the console (`show version`): Sat Dec 19 08:47:18.547 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
console: logout (`exit`): the login prompt came back (return)
after the commit, port49d stopped: typed on the console: attached 08:47:16.993 | 08:47:16.993 | 08:47:17.601 breakglass | 08:47:18.067 <secret> | 08:47:18.536 show version | 08:47:18.637 exit | detached about 08:47:19.082
undo on the console, port49d stopped: console before the login: the console showed: User Access Verification Username:
undo on the console, port49d stopped: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
undo on the console, port49d stopped: on the console (`configure`): Sat Dec 19 08:47:20.669 UTC
undo on the console, port49d stopped: on the console (`no aaa authorization commands default group port49 local`)
undo on the console, port49d stopped: on the console (`commit`): Sat Dec 19 08:47:20.968 UTC
end (`end`)
console: logout (`exit`): the login prompt came back (return)
undo on the console, port49d stopped: typed on the console: attached 08:47:19.117 | 08:47:19.117 | 08:47:19.726 breakglass | 08:47:20.191 <secret> | 08:47:20.660 configure | 08:47:20.861 no aaa authorization commands default group port49 local | 08:47:20.961 commit | 08:47:21.062 end | 08:47:21.163 ...
```
