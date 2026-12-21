# L103: the reference AAA configuration on XRd control plane 26.1.1

Platform: cisco_xrd. Image: XRd control plane 26.1.1. Transport: tcp. Measured 2026-12-20 by TestL103Paste.

- This note is L103's first paste on IOS XR (TestL103Paste): break-glass when no port49d machine answers. The shipped file (deploy/device-aaa/cisco_iosxr.cfg, plain TCP) was pasted onto a router with no AAA, with 172.100.100.253 and 172.100.100.254 as its two servers. Each address is held by a container on the lab network that answers ARP and nothing else: it has no route back, so a SYN gets no SYN-ACK, no RST and no ICMP. No firewall rule was changed on the lab host. The cell is observed, not graded.
- The capture is `tcp port 49`, and ICMP from the two server addresses, on every interface of the lab host, 71 packets. Counted by IP and TCP header only, no payload read: no packet came from 172.100.100.253 or 172.100.100.254, TCP or ICMP (ARP is not captured and does not count); the router sent 20 packets to them, 20 of them SYNs (a packet seen on two interfaces counts twice); 32 more came from the lab host's own check of the addresses.
- Every time is from the line typed to the prompt that followed it, read every 100 ms; the SSH login is from the dial to the prompt, read every 250 ms; the console's two waits are each less the 400ms the test waits for the console to stand still.
- The file has no `timeout` line, so the wait for each server is XR's default; `show tacacs` in the cell's evidence is the router's own account of its servers.
- Measured on XRd 26.1.1 only (`docker attach` to the container's terminal for the console, never `docker exec`). Not covered: a server address that does not answer ARP either (a machine gone from the router's own subnet), a hardware router and its serial console, TLS, one silent server with the other answering, a server that stops answering while a session is open, and a port49 user (there is no port49d to ask). The two states on a router that already has the file, with the first server silent and the second healthy, are in the other L103 notes.

Capture: `tests/lab/evidence/L103-paste-xrd261-cisco_xrd.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| N | OBSERVED | router in the inventory, port49d running: before the paste a connection from the lab host to 172.100.100.253 port 49: no answer within 4s; before the paste a connection from the lab host to 172.100.100.254 port 49: no answer within 4s; the commit of the file was accepted, after 0.3s; the pasting session after the commit: `do show version` in configuration mode took 10.3s, `end` 0.1s (left configuration mode: true), `show version` 0.1s; the config read back: all; the router's own `show tacacs` after all of that: Sun Dec 20 10:54:04.676 UTC Server: 172.100.100.253/49 opens=1 closes=0 aborts=1 errors=0 packets in=0 packets out=0 status=down single-connect=false family=IPv4 idle-timeout=0 on-hold=true connection-attempted=10:53:51 UTC Sun Dec 20 2026 connection-timeout=1 connection-failure=0 connection-disconnect=0 receive-error=0 receive-timeout=0 send-timeout=0 TLS enabled = false Server: 172.100.100.254/49 opens=1 closes=0 aborts=1 errors=0 packets in=0 packets out=0 status=down single-connect=false family=IPv4 idle-timeout=0 on-hold=true connection-attempted=10:53:56 UTC Sun Dec 20 2026 connection-timeout=1 connection-failure=0 connection-disconnect=0 receive-error=0 receive-timeout=0 send-timeout=0 TLS enabled = false; the router's own `show arp 172.100.100.253` after all of that: Sun Dec 20 10:54:05.287 UTC ------------------------------------------------------------------------------- 0/RP0/CPU0 ------------------------------------------------------------------------------- Address Age Hardware Addr State Type Interface 172.100.100.253 00:00:33 1eaf.695c.5919 Dynamic ARPA MgmtEth0/RP0/CPU0/0; over SSH break-glass logged in after 0.7s (from the dial to the prompt, read every 250 ms); `terminal length 0` took 0.1s; three `show version`: 0.1s, 0.1s, 0.1s; `configure`: 0.2s; `commit` of a harmless line: 0.2s; on the console break-glass: session; the password prompt came 0.1s after the name, and the answer 0.1s after the password; then three `show version`, `configure`, a harmless line and `commit` took 0.1s, 0.1s, 0.1s, 0.2s, 0.1s, 0.1s; port49 recorded nothing from the router in this cell: port49d ran on the lab host, and the file does not name it; after the cell a connection from the lab host to 172.100.100.253 port 49: no answer within 4s; after the cell a connection from the lab host to 172.100.100.254 port 49: no answer within 4s |

### Cell N evidence

```
pasted: 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
before the paste, no AAA (`show version`): Sun Dec 20 10:53:38.577 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [took 0.1s]
commit (`commit`): Sun Dec 20 10:53:45.997 UTC [took 0.3s]
the pasting session after the commit, in configuration mode (`do show version`): Sun Dec 20 10:53:57.021 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [took 10.3s]
end (`end`) [took 0.1s]
the pasting session after the commit (`show version`): Sun Dec 20 10:53:58.180 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [took 0.1s]
read back (`show running-config`): the file's lines shown: all
SSH: break-glass login: session [took 0.7s]
SSH: terminal length 0 (`terminal length 0`): Sun Dec 20 10:53:59.663 UTC [took 0.1s]
SSH: show version (`show version`): Sun Dec 20 10:54:00.261 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [took 0.1s]
SSH: show version (`show version`): Sun Dec 20 10:54:00.865 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [took 0.1s]
SSH: show version (`show version`): Sun Dec 20 10:54:01.467 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [took 0.1s]
SSH: configure (`configure`): Sun Dec 20 10:54:02.065 UTC [took 0.2s]
SSH: a harmless line (`interface Loopback149 description l103 ssh`) [took 0.1s]
SSH: commit (`commit`): Sun Dec 20 10:54:03.380 UTC [took 0.2s]
end (`end`) [took 0.1s]
SSH: show tacacs (`show tacacs`): Sun Dec 20 10:54:04.676 UTC Server: 172.100.100.253/49 opens=1 closes=0 aborts=1 errors=0 packets in=0 packets out=0 status=down single-connect=false family=IPv4 idle-timeout=0 on-hold=true connection-attempted=10:53:51 UTC Sun Dec 20 2026 ... [took 0.1s]
SSH: show arp 172.100.100.253 (`show arp 172.100.100.253`): Sun Dec 20 10:54:05.287 UTC ------------------------------------------------------------------------------- 0/RP0/CPU0 ------------------------------------------------------------------------------- Address Age Hardware Addr State Type Inte... [took 0.1s]
console: console before the login: the console showed: User Access Verification Username:
console: break-glass on the console: session: RP/0/RP0/CPU0:xrd1# [took 0.2s]
console: on the console (`show version`): Sun Dec 20 10:54:08.042 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [took 0.1s]
console: on the console (`show version`): Sun Dec 20 10:54:08.641 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [took 0.1s]
console: on the console (`show version`): Sun Dec 20 10:54:09.242 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built On : Thu Feb 26 03:41:18 UTC 2026 Build Host : iox-lnx-054 Workspace : /auto/srca... [took 0.1s]
console: on the console (`configure`): Sun Dec 20 10:54:09.846 UTC [took 0.2s]
console: on the console (`interface Loopback149 description l103 console`) [took 0.1s]
console: on the console (`commit`): Sun Dec 20 10:54:11.151 UTC [took 0.1s]
end (`end`) [took 0.1s]
console: logout (`exit`): the login prompt came back (return)
console: typed on the console: attached 10:54:05.883 | 10:54:05.883 | 10:54:06.558 breakglass | 10:54:07.026 <secret> | 10:54:08.033 show version | 10:54:08.635 show version | 10:54:09.236 show version | 10:54:09.838 configure | 10:54:10.541 interface Loopback149 descrip...
```
