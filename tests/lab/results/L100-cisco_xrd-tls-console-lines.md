# L100: the reference AAA configuration on XRd control plane 26.1.1

Platform: cisco_xrd. Image: XRd control plane 26.1.1. Transport: tls. Measured 2026-12-19 by TestL100.

- Before the enrolment the lab set `domain name lab.port49.test` by break-glass: XR will not enrol a certificate without one, and L100's startup config has none. It is not part of the file under test. The two startup configs (`xrd-startup.cfg`, which L73 enrols on, and `l100-xrd-startup.cfg`) otherwise differ only in the TACACS+ and AAA lines, which L100's leaves out on purpose.
- RFC 9887 enrolment by L73's machinery (its own PKI; the device's key and certificate id `l73-dev`, the root trusted as `port49-root`); port49d's tls_listener on 172.100.100.1:300. The reference TLS file was then applied over it unchanged.
- The router already had its trustpoints and its certificate (L73's enrolment) before the shipped file was committed; the file's own `crypto ca trustpoint` lines were committed over them, and they are not compared when the running config is read back (XR may print them differently). The `aaa` and `tacacs-server` lines are.
- This note is the XRd console over RFC 9887 (TestL100ConsoleTLS), with the console lines of TestL100ConsoleLines pasted after the file. The router was deployed and enrolled once (L73's enrolment) and the shipped TLS file was committed over it; there is one cell. The first-paste cells, the plain TCP file and an NX-OS switch are in the other L100 notes; a hardware router's console and a second port49d are not covered.

Capture: `tests/lab/evidence/L100-xrd261-tls-console-lines-cisco_xrd.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| L | OBSERVED | router in the inventory, port49d stopped: the shipped file and the console lines were committed: the commit was accepted; port49d answering: break-glass over SSH: no session; port49d's state is proved by a denial record; port49d answering: break-glass on the console: session; commands on the console: `show version` accepted, `configure` accepted, `domain name l100.example` accepted, `commit` accepted, `no domain name l100.example` accepted, `commit` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 8); seen: rem_addr "console" port "/dev/pts/1" x8; port49d answering: a port49 user's token on the console: refused; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); port49d answering ERROR: break-glass over SSH: no session; port49d's state is proved by a store_unavailable record; port49d answering ERROR: break-glass on the console: session; commands on the console: `show version` accepted, `configure` accepted, `domain name l100.example` accepted, `commit` accepted, `no domain name l100.example` accepted, `commit` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 8); seen: rem_addr "console" port "/dev/pts/1" x8; port49d stopped: break-glass over SSH: session; no record is expected with port49d stopped; port49d stopped: break-glass on the console: session; commands on the console: `show version` accepted, `configure` accepted, `domain name l100.example` accepted, `commit` accepted, `no domain name l100.example` accepted, `commit` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); before the back-out, read over SSH: console lines in the config: true; the back-out on the console, port49d stopped: session; `configure` accepted, `line console` accepted, ` no login authentication CONSOLE` accepted, ` no authorization exec CONSOLE` accepted, ` no authorization commands CONSOLE` accepted, `!` accepted, `no aaa authentication login CONSOLE local` accepted, `no aaa authorization exec CONSOLE local` accepted, `no aaa authorization commands CONSOLE local` accepted, `commit` accepted; after the back-out, read over SSH: console list still in the config: false; the shipped file's lines: all; port49 recorded 16 accounting record(s) from the console in this cell; they are not counted as decisions |

### Cell L evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s) | 13: accepted (0.1 s) | 14: accepted (0.1 s) | 15: accepted (0.1 s) | 16: accepted (0.1 s) | 17: accepted (0.1 s) | 18: accepted (0.1 s) | 19: accepted (0.1 s) | 20: accepted (0.1 s) | 21: accepted (0.1 s) | 22: accepted (0.1 s) | 23: accepted (0.1 s) | 24: accepted (0.1 s) | 25: accepted (0.1 s) | 26: accepted (0.1 s) | 27: accepted (0.1 s) | 28: accepted (0.1 s) | 29: accepted (0.1 s) | 30: accepted (0.1 s)
asking the router (`line console ?`): line console ? absolute-timeout Set absolute timeout for line disconnection. access-class Filter connections based on an IP access list accounting Accounting parameters apply-group Apply configuration from a group authorization Authorizatio...
enter line console (`line console`)
asking the router, in line console (`login authentication ?`): login authentication ? WORD Use an authentication list with this name default Use the default authentication list RP/0/RP0/CPU0:xrd1(config-line)#login authentication
asking the router, in line console (`authorization ?`): authorization ? commands For exec (shell) commands eventmanager Set eventmanager authorization method exec For starting an exec (shell) RP/0/RP0/CPU0:xrd1(config-line)#authorization
end (`end`)
commit (`commit`): Sat Dec 19 15:55:25.787 UTC
end (`end`)
port49d answering: a new break-glass login over SSH: no session [port49: redeem deny token_not_found [rem_addr 172.100.100.1], redeem deny token_not_found [rem_addr 172.100.100.1]]
console lines, port49d answering: console before the login: the console showed: User Access Verification Username:
console lines, port49d answering: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
console lines, port49d answering: on the console (`show version`): Sat Dec 19 15:55:31.661 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
console lines, port49d answering: on the console (`configure`): Sat Dec 19 15:55:32.259 UTC
console lines, port49d answering: on the console (`domain name l100.example`)
console lines, port49d answering: on the console (`commit`): Sat Dec 19 15:55:33.566 UTC
console lines, port49d answering: on the console (`no domain name l100.example`)
console lines, port49d answering: on the console (`commit`): Sat Dec 19 15:55:34.765 UTC
end (`end`)
console: logout (`exit`): the login prompt came back (return)
console lines, port49d answering: typed on the console: attached 15:55:29.588 | 15:55:29.588 | 15:55:30.203 breakglass | 15:55:30.675 <secret> | 15:55:31.651 show version | 15:55:32.253 configure | 15:55:32.955 domain name l100.example | 15:55:33.558 commit | 15:55:34.159 no domain name l100.exa...
console lines, port49d answering, a port49 user: console before the login: the console showed: User Access Verification Username:
console lines, port49d answering, a port49 user: a port49 user on the console: refused: User Access Verification Username:
console lines, port49d answering, a port49 user: typed on the console: attached 15:55:37.207 | 15:55:37.207 | 15:55:37.820 alice01 | 15:55:38.296 <secret> | detached about 15:55:39.812
port49d answering ERROR: a new break-glass login over SSH: no session [port49: redeem deny store_unavailable [rem_addr 172.100.100.1], authorize_session deny store_unavailable [rem_addr 172.100.100.1, method not_set]]
console lines, port49d answering ERROR: console before the login: the console showed: Username:
console lines, port49d answering ERROR: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
console lines, port49d answering ERROR: on the console (`show version`): Sat Dec 19 15:55:43.745 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
console lines, port49d answering ERROR: on the console (`configure`): Sat Dec 19 15:55:44.346 UTC
console lines, port49d answering ERROR: on the console (`domain name l100.example`)
console lines, port49d answering ERROR: on the console (`commit`): Sat Dec 19 15:55:45.650 UTC
console lines, port49d answering ERROR: on the console (`no domain name l100.example`)
console lines, port49d answering ERROR: on the console (`commit`): Sat Dec 19 15:55:46.849 UTC
end (`end`)
console: logout (`exit`): the login prompt came back (return)
console lines, port49d answering ERROR: typed on the console: attached 15:55:41.117 | 15:55:41.117 | 15:55:42.289 breakglass | 15:55:42.762 <secret> | 15:55:43.736 show version | 15:55:44.338 configure | 15:55:45.040 domain name l100.example | 15:55:45.641 commit | 15:55:46.243 no domain name l100.exa...
port49d stopped: a new break-glass login over SSH: session
console lines, port49d stopped: console before the login: the console showed: User Access Verification Username:
console lines, port49d stopped: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
console lines, port49d stopped: on the console (`show version`): Sat Dec 19 15:55:51.440 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca...
console lines, port49d stopped: on the console (`configure`): Sat Dec 19 15:55:51.539 UTC
console lines, port49d stopped: on the console (`domain name l100.example`)
console lines, port49d stopped: on the console (`commit`): Sat Dec 19 15:55:51.842 UTC
console lines, port49d stopped: on the console (`no domain name l100.example`)
console lines, port49d stopped: on the console (`commit`): Sat Dec 19 15:55:52.043 UTC
end (`end`)
console: logout (`exit`): the login prompt came back (return)
console lines, port49d stopped: typed on the console: attached 15:55:49.896 | 15:55:49.896 | 15:55:50.502 breakglass | 15:55:50.968 <secret> | 15:55:51.433 show version | 15:55:51.534 configure | 15:55:51.735 domain name l100.example | 15:55:51.836 commit | 15:55:51.936 no domain name l100.exa...
back-out on the console, port49d stopped: console before the login: the console showed: User Access Verification Username:
back-out on the console, port49d stopped: break-glass on the console: session: RP/0/RP0/CPU0:xrd1#
back-out on the console, port49d stopped: on the console (`configure`): Sat Dec 19 15:55:55.663 UTC
back-out on the console, port49d stopped: on the console (`line console`)
back-out on the console, port49d stopped: on the console (` no login authentication CONSOLE`)
back-out on the console, port49d stopped: on the console (` no authorization exec CONSOLE`)
back-out on the console, port49d stopped: on the console (` no authorization commands CONSOLE`)
back-out on the console, port49d stopped: on the console (`!`)
back-out on the console, port49d stopped: on the console (`no aaa authentication login CONSOLE local`)
back-out on the console, port49d stopped: on the console (`no aaa authorization exec CONSOLE local`)
back-out on the console, port49d stopped: on the console (`no aaa authorization commands CONSOLE local`)
back-out on the console, port49d stopped: on the console (`commit`): Sat Dec 19 15:55:56.671 UTC
end (`end`)
console: logout (`exit`): the login prompt came back (return)
back-out on the console, port49d stopped: typed on the console: attached 15:55:54.114 | 15:55:54.114 | 15:55:54.721 breakglass | 15:55:55.190 <secret> | 15:55:55.657 configure | 15:55:55.859 line console | 15:55:55.959 no login authentication CONSOLE | 15:55:56.061 no authorization exec CONSOLE | 15:55:...
```
