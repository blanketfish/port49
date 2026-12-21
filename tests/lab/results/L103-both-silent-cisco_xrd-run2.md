# L103: the reference AAA configuration on XRd control plane 26.1.1

Platform: cisco_xrd. Image: XRd control plane 26.1.1. Transport: tcp. Measured 2026-12-20 by TestL103.

- L103, state `both`: run 2 of this state, on a new deploy of the same file with the same servers (the first run is in L103-both-silent-cisco_xrd.md). both servers of the file are silent: 172.100.100.253 and 172.100.100.254. The shipped file is unchanged apart from the addresses: no timeout and no dead time was set. A silent address is held by a container on the lab network that answers ARP and nothing else: it has no route back, so a SYN gets no SYN-ACK, no RST and no ICMP. No firewall rule was changed on the lab host. The cells are observed, not graded, with two exceptions: in `first`, H3 (break-glass must be refused while a healthy port49d is in the list); in `both`, a break-glass login that gets no session is a FAIL, since with every server silent that is a lockout.
- the reference loaded: `deploy/device-aaa/cisco_iosxr` (tcp), values: servers 172.100.100.253, 172.100.100.254, in that order; the lab startup config's own server lines were taken off first
- before the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- before the sessions a connection from the lab host to 172.100.100.254 port 49: no answer within 4s
- Before the first login the test waited 36.0s, until the capture had held no SYN of the device's to a silent address for 15s.
- after the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- after the sessions a connection from the lab host to 172.100.100.254 port 49: no answer within 4s
- The silent containers at the end of the run are the ones that were started, still running (same ID and creation time).
- The capture is `tcp port 49`, and ICMP from a silent address, on every interface of the lab host, 110 packets. Counted by IP and TCP header only, no payload read: no packet came from 172.100.100.253 or 172.100.100.254, TCP or ICMP (ARP is not captured and does not count). While the sessions ran the device sent 0 packets there, 0 of them SYNs: 0 to 172.100.100.253, 0 to 172.100.100.254. A SYN sent again counts again, and a packet seen on two interfaces counts twice. "While the sessions ran" is from the first login's dial to the end of the last session. In the 15s before the first login the device sent 8 SYNs to a silent address.
- The times of this run were taken while the device was also sending its own requests to the silent servers. A login or a command may have waited behind them, so a time here can be longer than the same step on a device that is doing nothing else, and two logins of one run can differ for that reason alone.
- What kept the device busy, from the capture's headers (times, ports and flags only): in the minute before the first login it sent 28 SYNs to a silent address from 7 different source ports. One port with many SYNs is one connection tried again; many ports are new connections, one after another, as a record sent again and again makes them.
- While the sessions ran the device sent 0 packets to port49d's own address, 172.100.100.1.
- Every login time is from the dial to the first prompt (or to the refusal), and every command's from the line typed to the prompt after its answer, the login read every 250 ms and a command every 20 ms. A command is taken as answered when the transcript ends at a prompt and has stood still for 500ms, which is not counted. The first line of a session takes paging off and is timed like any other. A session's SYN count is taken from one second before its login (the first session's from its login) to one second after its end, so a retry left over from the session before it is counted too.
- Not covered: the first login right after a server stops answering (here the servers have been silent since the file was loaded, a minute or more before the first login), a server address that does not answer ARP either (a machine gone from the device's own subnet), the console, TLS, the two servers in the other order, a server that stops answering while a session is open, how long a device goes on skipping a server it found dead, and SR Linux.

Capture: `tests/lab/evidence/L103-both-run2-cisco_xrd.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| N1 | OBSERVED | The device sent no SYN to a silent address during the sessions: it asked both before the sessions and neither during them. How long it goes on skipping them is not measured. Shown by this: before the first login it sent 16 SYNs to 172.100.100.253, the last one 5.5s before the first login and 16 SYNs to 172.100.100.254, the last one 0.4s before the first login, and none was answered; its own server list, read back from the device after the file was loaded, holds exactly these two (172.100.100.253, 172.100.100.254); port49 recorded nothing and no packet went to port49d while the sessions ran; and both addresses were still silent when they were looked at right before the first login and after the sessions. break-glass, first session (breakglass): logged in after 0.7s, at the `#` prompt; `terminal length 0`: done 0.1s; three `show version`: ran 0.1s, ran 0.0s, ran 0.0s; port49's records: none; the device's SYNs to a silent address in the capture meanwhile: 0 (the device asked no silent server in this session) |
| N2 | OBSERVED | The device sent no SYN to a silent address during the sessions: it asked both before the sessions and neither during them. How long it goes on skipping them is not measured. Shown by this: before the first login it sent 16 SYNs to 172.100.100.253, the last one 5.5s before the first login and 16 SYNs to 172.100.100.254, the last one 0.4s before the first login, and none was answered; its own server list, read back from the device after the file was loaded, holds exactly these two (172.100.100.253, 172.100.100.254); port49 recorded nothing and no packet went to port49d while the sessions ran; and both addresses were still silent when they were looked at right before the first login and after the sessions. break-glass, second session (breakglass): logged in after 0.7s, at the `#` prompt; `terminal length 0`: done 0.0s; three `show version`: ran 0.0s, ran 0.1s, ran 0.0s; `configure`: entered 0.2s; `end`: done 0.0s; port49's records: none; the device's SYNs to a silent address in the capture meanwhile: 0 (the device asked no silent server in this session) |

### Cell N1 evidence

```
login as breakglass at 11:00:18.650: 0.7s
`terminal length 0`: done, 0.1s: Sun Dec 20 11:00:19.344 UTC
`show version`: ran, 0.1s: Sun Dec 20 11:00:19.918 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
`show version`: ran, 0.0s: Sun Dec 20 11:00:20.490 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
`show version`: ran, 0.0s: Sun Dec 20 11:00:21.044 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
```

### Cell N2 evidence

```
login as breakglass at 11:00:25.588: 0.7s
`terminal length 0`: done, 0.0s: Sun Dec 20 11:00:26.283 UTC
`show version`: ran, 0.0s: Sun Dec 20 11:00:26.834 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
`show version`: ran, 0.1s: Sun Dec 20 11:00:27.390 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
`show version`: ran, 0.0s: Sun Dec 20 11:00:27.969 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
`configure`: entered, 0.2s: Sun Dec 20 11:00:28.527 UTC RP/0/RP0/CPU0:xrd1(config)#
`end`: done, 0.0s: 
```
