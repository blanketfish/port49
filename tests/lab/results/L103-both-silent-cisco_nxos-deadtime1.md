# L103: the reference AAA configuration on Nexus 9300v 10.4(2)F

Platform: cisco_nxos. Image: Nexus 9300v 10.4(2)F. Transport: tcp. Measured 2026-12-20 by TestL103.

- L103, state `both`: both servers of the file are silent: 172.100.100.253 and 172.100.100.254. This is a lab option and not the file as shipped: after the shipped file was loaded, with its addresses changed and nothing else, the test typed `deadtime 1` into the group `port49`, and the device printed the line back. The shipped file has no such line. No timeout was set. A silent address is held by a container on the lab network that answers ARP and nothing else: it has no route back, so a SYN gets no SYN-ACK, no RST and no ICMP. No firewall rule was changed on the lab host. The cells are observed, not graded, with two exceptions: in `first`, H3 (break-glass must be refused while a healthy port49d is in the list); in `both`, a break-glass login that gets no session is a FAIL, since with every server silent that is a lockout.
- the reference loaded: `deploy/device-aaa/cisco_nxos` (tcp), values: servers 172.100.100.253, 172.100.100.254, in that order; the lab startup config's own server lines were taken off first
- before the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- before the sessions a connection from the lab host to 172.100.100.254 port 49: no answer within 4s
- after the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- after the sessions a connection from the lab host to 172.100.100.254 port 49: no answer within 4s
- The silent containers at the end of the run are the ones that were started, still running (same ID and creation time).
- Before the first login the test waited 103.8s, until the capture had held no SYN of the device's to a silent address for 15s.
- The capture is `tcp port 49`, and ICMP from a silent address, on every interface of the lab host, 1236 packets. Counted by IP and TCP header only, no payload read: no packet came from 172.100.100.253 or 172.100.100.254, TCP or ICMP (ARP is not captured and does not count). While the sessions ran the device sent 40 packets there, 40 of them SYNs: 20 to 172.100.100.253, 20 to 172.100.100.254. A SYN sent again counts again, and a packet seen on two interfaces counts twice. "While the sessions ran" is from the first login's dial to the end of the last session. In the 15s before the first login the device sent 0 SYNs to a silent address.
- While the sessions ran the device sent 0 packets to port49d's own address, 172.100.100.1.
- Every login time is from the dial to the first prompt (or to the refusal), and every command's from the line typed to the prompt after its answer, the login read every 250 ms and a command every 20 ms. A command is taken as answered when the transcript ends at a prompt and has stood still for 500ms, which is not counted. The first line of a session takes paging off and is timed like any other. A session's SYN count is taken from one second before its login (the first session's from its login) to one second after its end, so a retry left over from the session before it is counted too.
- Not covered: the first login right after a server stops answering (here the servers have been silent since the file was loaded, a minute or more before the first login), a server address that does not answer ARP either (a machine gone from the device's own subnet), the console, TLS, the two servers in the other order, a server that stops answering while a session is open, how long a device goes on skipping a server it found dead, and SR Linux.

Capture: `tests/lab/evidence/L103-both-deadtime1-cisco_nxos.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| N1 | OBSERVED | break-glass, first session (breakglass): logged in after 12.7s, at the `#` prompt; `terminal length 0`: done 0.0s; three `show version`: ran 0.7s, ran 0.7s, ran 0.7s; port49's records: none; the device's SYNs to a silent address in the capture meanwhile: 36 |
| N2 | OBSERVED | break-glass, second session (breakglass): logged in after 0.4s, at the `#` prompt; `terminal length 0`: done 0.0s; three `show version`: ran 0.7s, ran 0.7s, ran 0.7s; `configure terminal`: entered 0.0s; `end`: done 0.0s; port49's records: none; the device's SYNs to a silent address in the capture meanwhile: 2 |

### Cell N1 evidence

```
login as breakglass at 12:30:15.033: 12.7s
`terminal length 0`: done, 0.0s: 
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
```

### Cell N2 evidence

```
login as breakglass at 12:30:36.011: 0.4s
`terminal length 0`: done, 0.0s: 
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
`configure terminal`: entered, 0.0s: Enter configuration commands, one per line. End with CNTL/Z. nx1(config)#
`end`: done, 0.0s: 
```
