# L103: the reference AAA configuration on Catalyst 8000V 17.13.01a

Platform: cisco_iosxe. Image: Catalyst 8000V 17.13.01a. Transport: tcp. Measured 2026-12-20 by TestL103.

- L103, state `both`: run 3 of this state, on a new deploy of the same file with the same servers (the first run is in L103-both-silent-cisco_iosxe.md). both servers of the file are silent: 172.100.100.253 and 172.100.100.254. The shipped file is unchanged apart from the addresses: no timeout and no dead time was set. A silent address is held by a container on the lab network that answers ARP and nothing else: it has no route back, so a SYN gets no SYN-ACK, no RST and no ICMP. No firewall rule was changed on the lab host. The cells are observed, not graded, with two exceptions: in `first`, H3 (break-glass must be refused while a healthy port49d is in the list); in `both`, a break-glass login that gets no session is a FAIL, since with every server silent that is a lockout.
- the reference loaded: `deploy/device-aaa/cisco_iosxe` (tcp), values: servers 172.100.100.253, 172.100.100.254, in that order; the lab startup config's own server lines were taken off first
- before the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- before the sessions a connection from the lab host to 172.100.100.254 port 49: no answer within 4s
- Before the first login the test waited 114.1s, until the capture had held no SYN of the device's to a silent address for 15s.
- after the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- after the sessions a connection from the lab host to 172.100.100.254 port 49: no answer within 4s
- The silent containers at the end of the run are the ones that were started, still running (same ID and creation time).
- The capture is `tcp port 49`, and ICMP from a silent address, on every interface of the lab host, 6343 packets. Counted by IP and TCP header only, no payload read: no packet came from 172.100.100.253 or 172.100.100.254, TCP or ICMP (ARP is not captured and does not count). While the sessions ran the device sent 2488 packets there, 2488 of them SYNs: 1264 to 172.100.100.253, 1224 to 172.100.100.254. A SYN sent again counts again, and a packet seen on two interfaces counts twice. "While the sessions ran" is from the first login's dial to the end of the last session. In the 15s before the first login the device sent 0 SYNs to a silent address.
- While the sessions ran the device sent 0 packets to port49d's own address, 172.100.100.1.
- Every login time is from the dial to the first prompt (or to the refusal), and every command's from the line typed to the prompt after its answer, the login read every 250 ms and a command every 20 ms. A command is taken as answered when the transcript ends at a prompt and has stood still for 500ms, which is not counted. The first line of a session takes paging off and is timed like any other. A session's SYN count is taken from one second before its login (the first session's from its login) to one second after its end, so a retry left over from the session before it is counted too.
- Not covered: the first login right after a server stops answering (here the servers have been silent since the file was loaded, a minute or more before the first login), a server address that does not answer ARP either (a machine gone from the device's own subnet), the console, TLS, the two servers in the other order, a server that stops answering while a session is open, how long a device goes on skipping a server it found dead, and SR Linux.

Capture: `tests/lab/evidence/L103-both-run3-cisco_iosxe.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| N1 | OBSERVED | break-glass, first session (breakglass): logged in after 80.1s, at the `#` prompt; `terminal length 0`: done 10.0s; three `show version`: ran 10.0s, ran 10.0s, ran 10.0s; port49's records: none; the device's SYNs to a silent address in the capture meanwhile: 844 |
| N2 | OBSERVED | break-glass, second session (breakglass): logged in after 15.1s, at the `#` prompt; `terminal length 0`: done 10.0s; three `show version`: ran 10.0s, ran 10.0s, ran 10.0s; `configure terminal`: entered 10.0s; `end`: done 0.0s; port49's records: none; the device's SYNs to a silent address in the capture meanwhile: 1538 |

### Cell N1 evidence

```
login as breakglass at 11:28:16.351: 80.1s
`terminal length 0`: done, 10.0s: 
`show version`: ran, 10.0s: Cisco IOS XE Software, Version 17.13.01a Cisco IOS Software [IOSXE], Virtual XE Software (<LONG>), Version 17.13.1a, RELEASE SOFTWARE (fc3) Technical Support: h...
`show version`: ran, 10.0s: Cisco IOS XE Software, Version 17.13.01a Cisco IOS Software [IOSXE], Virtual XE Software (<LONG>), Version 17.13.1a, RELEASE SOFTWARE (fc3) Technical Support: h...
`show version`: ran, 10.0s: Cisco IOS XE Software, Version 17.13.01a Cisco IOS Software [IOSXE], Virtual XE Software (<LONG>), Version 17.13.1a, RELEASE SOFTWARE (fc3) Technical Support: h...
```

### Cell N2 evidence

```
login as breakglass at 11:30:22.544: 15.1s
`terminal length 0`: done, 10.0s: 
`show version`: ran, 10.0s: Cisco IOS XE Software, Version 17.13.01a Cisco IOS Software [IOSXE], Virtual XE Software (<LONG>), Version 17.13.1a, RELEASE SOFTWARE (fc3) Technical Support: h...
`show version`: ran, 10.0s: Cisco IOS XE Software, Version 17.13.01a Cisco IOS Software [IOSXE], Virtual XE Software (<LONG>), Version 17.13.1a, RELEASE SOFTWARE (fc3) Technical Support: h...
`show version`: ran, 10.0s: Cisco IOS XE Software, Version 17.13.01a Cisco IOS Software [IOSXE], Virtual XE Software (<LONG>), Version 17.13.1a, RELEASE SOFTWARE (fc3) Technical Support: h...
`configure terminal`: entered, 10.0s: Enter configuration commands, one per line. End with CNTL/Z. xe1(config)#
`end`: done, 0.0s: 
```
