# L103: the reference AAA configuration on vEOS-lab 4.31.2F (image tagged 4.32.2F)

Platform: arista_eos. Image: vEOS-lab 4.31.2F (image tagged 4.32.2F). Transport: tcp. Measured 2026-12-20 by TestL103.

- L103, state `both`: both servers of the file are silent: 172.100.100.253 and 172.100.100.254. The shipped file is unchanged apart from the addresses: no timeout and no dead time was set. A silent address is held by a container on the lab network that answers ARP and nothing else: it has no route back, so a SYN gets no SYN-ACK, no RST and no ICMP. No firewall rule was changed on the lab host. The cells are observed, not graded, with two exceptions: in `first`, H3 (break-glass must be refused while a healthy port49d is in the list); in `both`, a break-glass login that gets no session is a FAIL, since with every server silent that is a lockout.
- the reference loaded: `deploy/device-aaa/arista_eos` (tcp), values: servers 172.100.100.253, 172.100.100.254, in that order; the lab startup config's own server lines were taken off first
- before the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- before the sessions a connection from the lab host to 172.100.100.254 port 49: no answer within 4s
- Before the first login the test waited 103.7s, until the capture had held no SYN of the device's to a silent address for 15s.
- after the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- after the sessions a connection from the lab host to 172.100.100.254 port 49: no answer within 4s
- The silent containers at the end of the run are the ones that were started, still running (same ID and creation time).
- The capture is `tcp port 49`, and ICMP from a silent address, on every interface of the lab host, 1864 packets. Counted by IP and TCP header only, no payload read: no packet came from 172.100.100.253 or 172.100.100.254, TCP or ICMP (ARP is not captured and does not count). While the sessions ran the device sent 950 packets there, 950 of them SYNs: 504 to 172.100.100.253, 446 to 172.100.100.254. A SYN sent again counts again, and a packet seen on two interfaces counts twice. "While the sessions ran" is from the first login's dial to the end of the last session. In the 15s before the first login the device sent 0 SYNs to a silent address.
- While the sessions ran the device sent 0 packets to port49d's own address, 172.100.100.1.
- Every login time is from the dial to the first prompt (or to the refusal), and every command's from the line typed to the prompt after its answer, the login read every 250 ms and a command every 20 ms. A command is taken as answered when the transcript ends at a prompt and has stood still for 500ms, which is not counted. The first line of a session takes paging off and is timed like any other. A session's SYN count is taken from one second before its login (the first session's from its login) to one second after its end, so a retry left over from the session before it is counted too.
- Not covered: the first login right after a server stops answering (here the servers have been silent since the file was loaded, a minute or more before the first login), a server address that does not answer ARP either (a machine gone from the device's own subnet), the console, TLS, the two servers in the other order, a server that stops answering while a session is open, how long a device goes on skipping a server it found dead, and SR Linux.

Capture: `tests/lab/evidence/L103-both-arista_eos.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| N1 | OBSERVED | break-glass, first session (breakglass): logged in after 26.0s, at the `#` prompt; `terminal length 0`: done 10.0s; three `show version`: ran 10.0s, ran 10.0s, ran 10.0s; port49's records: none; the device's SYNs to a silent address in the capture meanwhile: 346 |
| N2 | OBSERVED | break-glass, second session (breakglass): logged in after 26.0s, at the `#` prompt; `terminal length 0`: done 10.0s; three `show version`: ran 10.0s, ran 10.0s, ran 10.0s; `configure terminal`: entered 10.0s; `end`: done 0.0s; port49's records: none; the device's SYNs to a silent address in the capture meanwhile: 580 |

### Cell N1 evidence

```
login as breakglass at 10:03:34.654: 26.0s
`terminal length 0`: done, 10.0s: Pagination disabled.
`show version`: ran, 10.0s: Arista vEOS-lab Hardware version: Serial number: Hardware MAC address: 0c00.c096.df0f System MAC address: 0c00.c096.df0f Software image version: 4.31.2F Archite...
`show version`: ran, 10.0s: Arista vEOS-lab Hardware version: Serial number: Hardware MAC address: 0c00.c096.df0f System MAC address: 0c00.c096.df0f Software image version: 4.31.2F Archite...
`show version`: ran, 10.0s: Arista vEOS-lab Hardware version: Serial number: Hardware MAC address: 0c00.c096.df0f System MAC address: 0c00.c096.df0f Software image version: 4.31.2F Archite...
```

### Cell N2 evidence

```
login as breakglass at 10:04:46.808: 26.0s
`terminal length 0`: done, 10.0s: Pagination disabled.
`show version`: ran, 10.0s: Arista vEOS-lab Hardware version: Serial number: Hardware MAC address: 0c00.c096.df0f System MAC address: 0c00.c096.df0f Software image version: 4.31.2F Archite...
`show version`: ran, 10.0s: Arista vEOS-lab Hardware version: Serial number: Hardware MAC address: 0c00.c096.df0f System MAC address: 0c00.c096.df0f Software image version: 4.31.2F Archite...
`show version`: ran, 10.0s: Arista vEOS-lab Hardware version: Serial number: Hardware MAC address: 0c00.c096.df0f System MAC address: 0c00.c096.df0f Software image version: 4.31.2F Archite...
`configure terminal`: entered, 10.0s: leaf1(config)#
`end`: done, 0.0s: 
```
