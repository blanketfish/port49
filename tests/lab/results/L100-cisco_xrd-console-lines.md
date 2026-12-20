# L100: the reference AAA configuration on XRd control plane 26.1.1

Platform: cisco_xrd. Image: XRd control plane 26.1.1. Transport: tcp. Measured 2026-12-19 by TestL100.

- This note is the console lines test (TestL100ConsoleLines): the shipped XR file plus a list of its own for the console, as candidate lines kept in the test only. They are documented by Cisco for other XR platforms and releases; nothing here says what they do on a hardware router, and nothing in deploy/ or the docs changes on this result alone.
- Accounting records from the console are not counted as decisions: the file's accounting lists still apply to the console, so port49 may get those.
- A console that works with no port49 record from it (`port49 decisions recorded from the console: 0`) means port49 was not asked. A console record for the login or the commands means the lists reached port49.

Capture: `tests/lab/evidence/L100-xrd261-console-lines-cisco_xrd.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| L | OBSERVED | router in the inventory, port49d stopped: the shipped file and the console lines were committed: the commit was accepted; port49d answering: break-glass over SSH: no session; port49d's state is proved by a denial record; port49d answering: break-glass on the console: session; commands on the console: `show version` accepted, `configure` accepted, `domain name l100.example` accepted, `commit` accepted, `no domain name l100.example` accepted, `commit` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 8); port49d answering: a port49 user's token on the console: refused; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); port49d answering ERROR: break-glass over SSH: no session; port49d's state is proved by a store_unavailable record; port49d answering ERROR: break-glass on the console: session; commands on the console: `show version` accepted, `configure` accepted, `domain name l100.example` accepted, `commit` accepted, `no domain name l100.example` accepted, `commit` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 8); port49d stopped: break-glass over SSH: session; no record is expected with port49d stopped; port49d stopped: break-glass on the console: session; commands on the console: `show version` accepted, `configure` accepted, `domain name l100.example` accepted, `commit` accepted, `no domain name l100.example` accepted, `commit` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); before the back-out, read over SSH: console lines in the config: true; the back-out on the console, port49d stopped: session; `configure` accepted, `line console` accepted, ` no login authentication CONSOLE` accepted, ` no authorization exec CONSOLE` accepted, ` no authorization commands CONSOLE` accepted, `!` accepted, `no aaa authentication login CONSOLE local` accepted, `no aaa authorization exec CONSOLE local` accepted, `no aaa authorization commands CONSOLE local` accepted, `commit` accepted; after the back-out, read over SSH: console list still in the config: false; the shipped file's lines: all; port49 recorded 16 accounting record(s) from the console in this cell; they are not counted as decisions |

### Cell L evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s) | 13: accepted (0.1 s) | 14: accepted (0.1 s) | 15: accepted (0.1 s) | 16: accepted (0.1 s) | 17: accepted (0.1 s) | 18: accepted (0.1 s) | 19: accepted (0.1 s) | 20: accepted (0.1 s)
asking the router (`line console ?`): line console ? absolute-timeout Set absolute timeout for line disconnection. access-class Filter connections based on an IP access list accounting Accounting parameters apply-group Apply configuration from a group authorization Authorizatio...
enter line console (`line console`)
asking the router, in line console (`login authentication ?`): login authentication ? WORD Use an authentication list with this name default Use the default authentication list RP/0/RP0/CPU0:xrd1(config-line)#login authentication
asking the router, in line console (`authorization ?`): authorization ? commands For exec (shell) commands eventmanager Set eventmanager authorization method exec For starting an exec (shell) RP/0/RP0/CPU0:xrd1(config-line)#authorization
end (`end`)
commit (`commit`): Sat Dec 19 08:43:59.570 UTC
end (`end`)
port49d answering: a new break-glass login over SSH: no session [port49: redeem deny token_not_found [rem_addr 172.100.100.1], redeem deny token_not_found [rem_addr 172.100.100.1]]
console lines, port49d answering: console before the login: the console showed: User Access Verification Username:
console lines, port49d answering: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
console lines, port49d answering: on the console (`show version`): Sat Dec 19 08:44:05.825 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
console lines, port49d answering: on the console (`configure`): Sat Dec 19 08:44:06.424 UTC
console lines, port49d answering: on the console (`domain name l100.example`)
console lines, port49d answering: on the console (`commit`): Sat Dec 19 08:44:07.729 UTC
console lines, port49d answering: on the console (`no domain name l100.example`)
console lines, port49d answering: on the console (`commit`): Sat Dec 19 08:44:09.031 UTC
end (`end`)
console: logout (`exit`): the login prompt came back (return)
console lines, port49d answering: typed on the console: attached 08:44:03.758 | 08:44:03.758 | 08:44:04.372 breakglass | 08:44:04.845 <secret> | 08:44:05.815 show version | 08:44:06.417 configure | 08:44:07.120 domain name l100.example | 08:44:07.722 commit | 08:44:08.423 no domain name l100.exa...
console lines, port49d answering, a port49 user: console before the login: the console showed: User Access Verification Username:
console lines, port49d answering, a port49 user: break-glass on the console: refused: User Access Verification Username:
console lines, port49d answering, a port49 user: typed on the console: attached 08:44:10.733 | 08:44:10.733 | 08:44:11.341 alice01 | 08:44:11.807 <secret> | detached about 08:44:13.310
port49d answering ERROR: a new break-glass login over SSH: no session [port49: redeem deny store_unavailable [rem_addr 172.100.100.1], authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]]
console lines, port49d answering ERROR: console before the login: the console showed: Username:
console lines, port49d answering ERROR: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
console lines, port49d answering ERROR: on the console (`show version`): Sat Dec 19 08:44:17.231 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
console lines, port49d answering ERROR: on the console (`configure`): Sat Dec 19 08:44:17.831 UTC
console lines, port49d answering ERROR: on the console (`domain name l100.example`)
console lines, port49d answering ERROR: on the console (`commit`): Sat Dec 19 08:44:19.136 UTC
console lines, port49d answering ERROR: on the console (`no domain name l100.example`)
console lines, port49d answering ERROR: on the console (`commit`): Sat Dec 19 08:44:20.339 UTC
end (`end`)
console: logout (`exit`): the login prompt came back (return)
console lines, port49d answering ERROR: typed on the console: attached 08:44:14.600 | 08:44:14.600 | 08:44:15.777 breakglass | 08:44:16.244 <secret> | 08:44:17.222 show version | 08:44:17.824 configure | 08:44:18.527 domain name l100.example | 08:44:19.129 commit | 08:44:19.730 no domain name l100.exa...
port49d stopped: a new break-glass login over SSH: session
console lines, port49d stopped: console before the login: the console showed: User Access Verification Username:
console lines, port49d stopped: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
console lines, port49d stopped: on the console (`show version`): Sat Dec 19 08:44:33.970 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
console lines, port49d stopped: on the console (`configure`): Sat Dec 19 08:44:34.068 UTC
console lines, port49d stopped: on the console (`domain name l100.example`)
console lines, port49d stopped: on the console (`commit`): Sat Dec 19 08:44:34.370 UTC
console lines, port49d stopped: on the console (`no domain name l100.example`)
console lines, port49d stopped: on the console (`commit`): Sat Dec 19 08:44:34.570 UTC
end (`end`)
console: logout (`exit`): the login prompt came back (return)
console lines, port49d stopped: typed on the console: attached 08:44:32.399 | 08:44:32.399 | 08:44:33.025 breakglass | 08:44:33.493 <secret> | 08:44:33.961 show version | 08:44:34.062 configure | 08:44:34.262 domain name l100.example | 08:44:34.362 commit | 08:44:34.463 no domain name l100.exa...
back-out on the console, port49d stopped: console before the login: the console showed: User Access Verification Username:
back-out on the console, port49d stopped: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
back-out on the console, port49d stopped: on the console (`configure`): Sat Dec 19 08:44:37.959 UTC
back-out on the console, port49d stopped: on the console (`line console`)
back-out on the console, port49d stopped: on the console (` no login authentication CONSOLE`)
back-out on the console, port49d stopped: on the console (` no authorization exec CONSOLE`)
back-out on the console, port49d stopped: on the console (` no authorization commands CONSOLE`)
back-out on the console, port49d stopped: on the console (`!`)
back-out on the console, port49d stopped: on the console (`no aaa authentication login CONSOLE local`)
back-out on the console, port49d stopped: on the console (`no aaa authorization exec CONSOLE local`)
back-out on the console, port49d stopped: on the console (`no aaa authorization commands CONSOLE local`)
back-out on the console, port49d stopped: on the console (`commit`): Sat Dec 19 08:44:38.966 UTC
end (`end`)
console: logout (`exit`): the login prompt came back (return)
back-out on the console, port49d stopped: typed on the console: attached 08:44:36.402 | 08:44:36.402 | 08:44:37.010 breakglass | 08:44:37.479 <secret> | 08:44:37.950 configure | 08:44:38.152 line console | 08:44:38.253 no login authentication CONSOLE | 08:44:38.354 no authorization exec CONSOLE | 08:44:...
```
