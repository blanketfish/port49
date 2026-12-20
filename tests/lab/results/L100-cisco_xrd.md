# L100: the reference AAA configuration on XRd control plane 26.1.1

Platform: cisco_xrd. Image: XRd control plane 26.1.1. Transport: tcp. Measured 2026-12-20 by TestL100.

- The console was measured, on XRd 26.1.1 only, in cells S, A, B (`docker attach` to the container's terminal, never `docker exec`); a cell not named gave no console result. Whatever it says is about XRd, not about a hardware router.
- L100 is observed, not graded: every cell lists the device's words and port49's records, and the entry stays open until a reader has judged them (spec section 15).
- The probe every cell types is `show version`: the lab's authorizer denies `show clock` to everyone (deny_prefixes in tests/lab/port49d-lab.yaml), so it could not tell a port49 user's access from a rule. Break-glass's refusal counts only with a port49 record whose reason is `context_missing`.
- This run does not test the XR block of deploy/device-aaa/policy-platforms.yaml: the lab's authorizer sends priv-lvl=15 itself and reads no policy file. An operator still adds the block before the paste, because without it a port49 user's login works and XR then refuses every command (measured in the qualification run tests/lab/results/QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md).
- Not covered: a hardware router, TLS, and the way a router that two port49d servers know of behaves.

Capture: `tests/lab/evidence/L100-xrd261-cisco_xrd.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| S | OBSERVED | router in the inventory, port49d running: break-glass on the console of a router with no AAA: session |
| C | OBSERVED | router in the inventory, port49d stopped: of 11 lines typed: 0 refused, 0 asked, 0 with no answer; the commit was accepted; the config read back: all |
| A | OBSERVED | router in the inventory, port49d running: the config read back, router outside the inventory: all; port49d was stopped and started again with the router in the inventory; it was away 300ms and listening again at the end of that; port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 7 devices admitted; after the router joined the inventory, a probe in the pasting session: refused_with_record (1 tries); break-glass on the console after the commit, port49d answering: refused |
| A-undo | OBSERVED | router in the inventory, port49d running: port49d was stopped and started again with the router in the inventory; it was away 300ms and listening again at the end of that; port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 7 devices admitted; after the router joined the inventory, a probe in the pasting session: refused_with_record (1 tries); undo line 1 (`no aaa authorization commands default group port49 local`) in the pasting session: refused; undo line 2 (`commit`) in the pasting session: refused; after the undo, read by a port49 user: all; command authorization still on: true |
| A-roll | OBSERVED | router in the inventory, port49d running: port49d was stopped and started again with the router in the inventory; it was away 300ms and listening again at the end of that; port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 7 devices admitted; after the router joined the inventory, a probe in the pasting session: refused_with_record (1 tries); `rollback configuration last 1` in the pasting session: refused; after the undo, read by a port49 user: all; command authorization still on: true |
| B | OBSERVED | router in the inventory, port49d stopped: the commit was accepted; after the commit, a probe in the pasting session: refused_with_record; break-glass on the console after the commit, port49d answering: refused; break-glass over SSH, port49d answering ERROR: try 1, right password: no session (ssh: handshake failed: EOF), with its own store_unavailable record, followed by authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]; try 2, wrong password: no session (ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain), with its own store_unavailable record, no authorize_session followed; try 3, right password, again: no session (ssh: handshake failed: EOF), with its own store_unavailable record, followed by authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]; proved: the router sent the exec request only after the right password, so it had taken the password before port49 refused it; break-glass on the console after the commit, port49d answering ERROR (counted only with a store_unavailable record): refused; port49 recorded redeem deny store_unavailable [rem_addr console], then authorize_session deny store_unavailable [rem_addr console, method local]: the router took the local password and port49 answered the exec request; break-glass on the console after the commit, port49d stopped: session; after the undo on the console: missing 1 of 11: aaa authorization commands default group port49 local; command authorization still on: false |
| B-bad | OBSERVED | router in the inventory, port49d running: `show configuration` before the commit: it shows the bad line: false; 1 of the file's 11 lines are missing from it; `show configuration failed` before the commit: it shows the bad line: false; 11 of the file's 11 lines are missing from it; `show configuration merge` before the commit: it shows the bad line: false; 1 of the file's 11 lines are missing from it; the commit's answer was read as: accepted; `show configuration failed` after the commit: it shows the bad line: false; 11 of the file's 11 lines are missing from it; the views that showed the bad line: none; the config read back after the bad commit: unknown; a port49 user logged in after the bad commit; break-glass's repair: the pasting session could not enter configuration mode again; the port49 user's repair (break-glass could not): the commit was accepted; the config read back after the repair, by a port49 user: all |
| B-cut | OBSERVED | router in the inventory, port49d running: the config read back after the cut: none |
| B1 | OBSERVED | router outside the inventory, port49d running: the lockout, a probe in the pasting session after the commit: refused_with_record; port49d was stopped and started again with the router taken out of the inventory; it was away 300ms and listening again at the end of that; port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 6 devices admitted; waited 1m0s after the inventory change before the first login; the way out took 1m54s from the inventory change to the undo's commit, which was accepted; after the undo, read by the pasting session: missing 1 of 11: aaa authorization commands default group port49 local; command authorization still on: false; after the undo, a new break-glass login ran `show version`: accepted |
| F | OBSERVED | router in the inventory, port49d running: after the one write, the commit was accepted; after the commit, a probe in the pasting session: refused_with_record; the config read back by a port49 user: all |
| E1 | OBSERVED | router in the inventory, port49d running: after the timer break-glass reads the config: none |
| E2 | OBSERVED | router in the inventory, port49d running: the pasting session's `commit` was refused; after the timer break-glass reads the config: none |
| E3 | OBSERVED | router in the inventory, port49d running: a port49 user (alice01) logged in 5s after the commit confirmed; the lists are on; the port49 user's `commit` was accepted; after the timer break-glass reads the config: none |
| E4 | OBSERVED | router in the inventory, port49d running: after the timer break-glass reads the config: none |

### Cell S evidence

```
no AAA: console before the login: the console showed: User Access Verification Username:
no AAA: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
no AAA: on the console (`show version`): Sun Dec 20 02:09:41.142 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
console: logout (`exit`): the login prompt came back (return)
no AAA: typed on the console: attached 02:09:39.082 | 02:09:39.082 | 02:09:39.709 breakglass | 02:09:40.173 <secret> | 02:09:41.139 show version | 02:09:41.740 exit | detached about 02:09:42.685
```

### Cell C evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
commit (`commit`): Sun Dec 20 02:10:20.518 UTC
end (`end`)
a command after the commit (`show version`): Sun Dec 20 02:10:31.133 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
read back (`show running-config`): the file's lines shown: all
```

### Cell A evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
before the commit: the AAA lines in the running config (`do show running-config aaa`): Sun Dec 20 02:11:14.418 UTC username breakglass group root-lr group cisco-support secret 10 <redacted> !
before the commit: a command in configuration mode (`do show version`): Sun Dec 20 02:11:15.120 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
commit (`commit`): Sun Dec 20 02:11:15.724 UTC
after the commit, in configuration mode: a command (`do show version`): Sun Dec 20 02:11:26.859 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [port49: unvalidated deny unadmitted_source, unvalidated deny unadmitted_source, unvalidated deny unadmitted_source]
end (`end`)
read back (`show running-config`): the file's lines shown: all
probe 1 (`show version`): % Command authorization failed % Incomplete command. [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
after the router joined: what the commit changed (`show configuration commit changes last 1`): % Command authorization failed % Incomplete command. [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
after the router joined: configure (`configure`): % Command authorization failed % Incomplete command. [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
end (`end`): ^ % Invalid input detected at '^' marker.
new break-glass login: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain
port49 user (alice01) (`show version`): Sun Dec 20 02:12:23.405 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [port49: authorize_command permit permit_dominates [rem_addr 172.100.100.1, method tacacsplus]]
port49 user: configure (`configure`): Sun Dec 20 02:12:24.007 UTC [port49: authorize_command permit permit_dominates [rem_addr 172.100.100.1, method tacacsplus]]
end (`end`)
after the commit, port49d answering: console before the login: the console showed: Username:
after the commit, port49d answering: break-glass on the console: refused: port49: authentication failed, mint a new token with `port49 token` Username: [port49: redeem deny token_not_found [rem_addr console]]
after the commit, port49d answering: typed on the console: attached 02:12:25.362 | 02:12:25.362 | 02:12:26.034 breakglass | 02:12:26.510 <secret> | detached about 02:12:30.077
```

### Cell A-undo evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
before the commit: the AAA lines in the running config (`do show running-config aaa`): Sun Dec 20 02:13:13.212 UTC username breakglass group root-lr group cisco-support secret 10 <redacted> !
before the commit: a command in configuration mode (`do show version`): Sun Dec 20 02:13:13.913 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
commit (`commit`): Sun Dec 20 02:13:14.513 UTC
after the commit, in configuration mode: a command (`do show version`): Sun Dec 20 02:13:25.644 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [port49: unvalidated deny unadmitted_source, unvalidated deny unadmitted_source, unvalidated deny unadmitted_source]
probe 1 (`do show version`): Command authorization failed [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
undo 1 (`no aaa authorization commands default group port49 local`): Command authorization failed [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
undo 2 (`commit`): Command authorization failed [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
end (`end`)
read back after the undo (the pasting session) (`show running-config`): could not be read
read back after the undo (a port49 user alice01) (`show running-config`): the file's lines shown: all
```

### Cell A-roll evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
before the commit: the AAA lines in the running config (`do show running-config aaa`): Sun Dec 20 02:14:54.251 UTC username breakglass group root-lr group cisco-support secret 10 <redacted> !
before the commit: a command in configuration mode (`do show version`): Sun Dec 20 02:14:54.952 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
commit (`commit`): Sun Dec 20 02:14:55.552 UTC
end (`end`)
probe 1 (`show version`): % Command authorization failed % Incomplete command. [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
rollback (`rollback configuration last 1`): % Command authorization failed % Incomplete command. [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
read back after the undo (the pasting session) (`show running-config`): could not be read
read back after the undo (a port49 user alice01) (`show running-config`): the file's lines shown: all
```

### Cell B evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
commit (`commit`): Sun Dec 20 02:16:23.861 UTC
end (`end`)
probe 1 (`show version`): % Command authorization failed % Incomplete command. [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
new break-glass login: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain
port49 user (alice01) (`show version`): Sun Dec 20 02:17:09.551 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [port49: authorize_command permit permit_dominates [rem_addr 172.100.100.1, method tacacsplus]]
after the commit, port49d answering: console before the login: the console showed: Username:
after the commit, port49d answering: break-glass on the console: refused: port49: authentication failed, mint a new token with `port49 token` Username: [port49: redeem deny token_not_found [rem_addr console]]
after the commit, port49d answering: typed on the console: attached 02:17:10.110 | 02:17:10.110 | 02:17:10.782 breakglass | 02:17:11.254 <secret> | detached about 02:17:14.834
port49d answering ERROR: a new break-glass login over SSH (right password): no session: ssh: handshake failed: EOF [port49: redeem deny store_unavailable [rem_addr 172.100.100.1], authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]]
port49d answering ERROR: a new break-glass login over SSH (wrong password): no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain [port49: redeem deny store_unavailable [rem_addr 172.100.100.1], redeem deny store_unavailable [rem_addr 172.100.100.1]]
port49d answering ERROR: a new break-glass login over SSH (right password, again): no session: ssh: handshake failed: EOF [port49: redeem deny store_unavailable [rem_addr 172.100.100.1], authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]]
after the commit, port49d answering ERROR: console before the login: the console showed: Username:
after the commit, port49d answering ERROR: break-glass on the console: refused: not authorized to start an EXEC shell is now available Press RETURN to get started [port49: redeem deny store_unavailable [rem_addr console], authorize_session deny store_unavailable [rem_addr console, method local]]
after the commit, port49d answering ERROR: typed on the console: attached 02:17:19.906 | 02:17:19.906 | 02:17:21.147 breakglass | 02:17:21.621 <secret> | detached about 02:17:22.717
read back with port49d stopped (`show running-config`): the file's lines shown: all
after the commit, port49d stopped: console before the login: the console showed: User Access Verification Username:
after the commit, port49d stopped: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
after the commit, port49d stopped: on the console (`show version`): Sun Dec 20 02:17:35.919 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
console: logout (`exit`): the login prompt came back (return)
after the commit, port49d stopped: typed on the console: attached 02:17:34.349 | 02:17:34.349 | 02:17:34.962 breakglass | 02:17:35.435 <secret> | 02:17:35.909 show version | 02:17:36.011 exit | detached about 02:17:36.482
undo on the console, port49d stopped: console before the login: the console showed: User Access Verification Username:
undo on the console, port49d stopped: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
undo on the console, port49d stopped: on the console (`configure`): Sun Dec 20 02:17:38.336 UTC
undo on the console, port49d stopped: on the console (`no aaa authorization commands default group port49 local`)
undo on the console, port49d stopped: on the console (`commit`): Sun Dec 20 02:17:38.637 UTC
end (`end`)
console: logout (`exit`): the login prompt came back (return)
undo on the console, port49d stopped: typed on the console: attached 02:17:36.766 | 02:17:36.766 | 02:17:37.377 breakglass | 02:17:37.851 <secret> | 02:17:38.327 configure | 02:17:38.527 no aaa authorization commands default group port49 local | 02:17:38.627 commit | 02:17:38.728 end | 02:17:38.829 ...
```

### Cell B-bad evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: refused (0.1 s): ^ % Invalid input detected at '^' marker. | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 1: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 2: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 3: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 4: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 5: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 6: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 7: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 8: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 9: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 10: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 11: accepted (0.1 s) [port49: authorize_command permit permit_dominates]
before the commit (`show configuration`): Sun Dec 20 02:18:23.694 UTC !! Building configuration... !! IOS XR Configuration 26.1.1 tacacs source-interface MgmtEth0/RP0/CPU0/0 vrf default tacacs-server host 172.100.100.1 port 49 key 7 <redacted> ! tacacs-server host 172.100.100.2 por...
before the commit (`show configuration failed`): Sun Dec 20 02:18:24.395 UTC % No such configuration item(s)
before the commit (`show configuration merge`): Sun Dec 20 02:18:25.298 UTC !! Building configuration... !! IOS XR Configuration 26.1.1 !! Last configuration change at Sun Dec 20 02:18:04 2026 by ZTP ! ! XRd 26.1.1 startup configuration for L100 (the first paste of the shipped file on IO...
commit (`commit`): Sun Dec 20 02:18:26.000 UTC
after the commit (`show configuration failed`): Command authorization failed [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
end (`end`)
read back after the bad commit (`show running-config`): could not be read
port49 user (alice01) (`show version`): Sun Dec 20 02:18:29.280 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [port49: authorize_command permit permit_dominates [rem_addr 172.100.100.1, method tacacsplus]]
port49 user: repair: commit the file with the line corrected (`commit`): Sun Dec 20 02:18:36.903 UTC [port49: authorize_command permit permit_dominates [rem_addr 172.100.100.1, method tacacsplus]]
end (`end`)
read back after the repair (the pasting session) (`show running-config`): could not be read
read back after the repair (a port49 user alice02) (`show running-config`): the file's lines shown: all
```

### Cell B-cut evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
the pasting session was closed before any commit
new break-glass login (`show configuration`): % Incomplete command.
read back (`show running-config`): the file's lines shown: none
```

### Cell B1 evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
commit (`commit`): Sun Dec 20 02:21:02.190 UTC
end (`end`)
probe 1 (`show version`): % Command authorization failed % Incomplete command. [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
break-glass after the router left the inventory (`show version`): Sun Dec 20 02:22:41.446 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [port49: unvalidated deny unadmitted_source]
undo (`no aaa authorization commands default group port49 local`) [port49: unvalidated deny unadmitted_source]
undo: commit (`commit`): Sun Dec 20 02:22:58.290 UTC [port49: unvalidated deny unadmitted_source]
end (`end`)
read back after the undo (the pasting session) (`show running-config`): the file's lines shown: missing 1 of 11: aaa authorization commands default group port49 local
after the undo: a new break-glass login (`show version`): Sun Dec 20 02:23:11.003 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
```

### Cell F evidence

```
pasted: 1: accepted (3.2 s): RP/0/RP0/CPU0:xrd1(config)#! / RP/0/RP0/CPU0:xrd1(config)#! Replace each angle-bracket placeholder before you paste this...
commit (`commit`): Sun Dec 20 02:23:51.154 UTC
end (`end`)
probe 1 (`show version`): % Command authorization failed % Incomplete command. [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
read back (the pasting session) (`show running-config`): could not be read
read back (a port49 user alice01) (`show running-config`): the file's lines shown: all
new break-glass login: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain
port49 user (alice02) (`show version`): Sun Dec 20 02:25:22.309 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [port49: authorize_command permit permit_dominates [rem_addr 172.100.100.1, method tacacsplus]]
```

### Cell E1 evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
the help for commit confirmed (`commit confirmed ?`): commit confirmed ? <30-65535> Seconds until rollback unless there is a confirming commit comment Assign a comment to this commit force Override the memory checks label Assign a label to this commit minutes Specify the rollback timer in the ...
commit confirmed (`commit confirmed 120`): Sun Dec 20 02:26:08.852 UTC
proof the lists are on: a probe in the pasting session (`do show version`): Command authorization failed [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
after the timer: a command (`show version`): Sun Dec 20 02:28:54.787 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
read back after the timer (`show running-config`): the file's lines shown: none
```

### Cell E2 evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
commit confirmed (`commit confirmed 120`): Sun Dec 20 02:29:47.459 UTC
proof the lists are on: a probe in the pasting session (`do show version`): Command authorization failed [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
the pasting session confirms (`commit`): Command authorization failed [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
after the timer: a command (`show version`): Sun Dec 20 02:32:33.505 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
read back after the timer (`show running-config`): the file's lines shown: none
```

### Cell E3 evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
commit confirmed (`commit confirmed 120`): Sun Dec 20 02:33:17.410 UTC
port49 user: configure (`configure`): Sun Dec 20 02:33:22.468 UTC Current Configuration Session Line User Date Lock 00000000-000012e1-00000000 vty0 breakgla Sun Dec 20 02:33:10 2026 00000000-00001325-00000000 vty0 breakgla Sun Dec 20 02:33:17 2026 [port49: authorize_command permit permit_dominates [rem_addr 172.100.100.1, method tacacsplus]]
port49 user: confirm (`commit`): Sun Dec 20 02:33:23.372 UTC No configuration changes to commit. [port49: authorize_command permit permit_dominates [rem_addr 172.100.100.1, method tacacsplus]]
port49 user: leave (`end`)
after the timer: a command (`show version`): Sun Dec 20 02:36:03.356 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
read back after the timer (`show running-config`): the file's lines shown: none
```

### Cell E4 evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
commit confirmed (`commit confirmed 120`): Sun Dec 20 02:36:48.178 UTC
proof the lists are on: a probe in the pasting session (`do show version`): Command authorization failed [port49: authorize_command deny context_missing [rem_addr 172.100.100.1, method local]]
the pasting session was dropped after commit confirmed
after the timer: a command (`show version`): Sun Dec 20 02:39:34.105 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
read back after the timer (`show running-config`): the file's lines shown: none
```
