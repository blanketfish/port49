# L103: the reference AAA configuration on Nexus 9300v 10.4(2)F

Platform: cisco_nxos. Image: Nexus 9300v 10.4(2)F. Transport: tcp. Measured 2026-12-20 by TestL103.

- L103, state `first`: the file's first server is 172.100.100.253, silent, and its second is port49d (172.100.100.1), healthy. This is a lab option and not the file as shipped: after the shipped file was loaded, with its addresses changed and nothing else, the test typed `deadtime 1` into the group `port49`, and the device printed the line back. The shipped file has no such line. No timeout was set. A silent address is held by a container on the lab network that answers ARP and nothing else: it has no route back, so a SYN gets no SYN-ACK, no RST and no ICMP. No firewall rule was changed on the lab host. The cells are observed, not graded, with two exceptions: in `first`, H3 (break-glass must be refused while a healthy port49d is in the list); in `both`, a break-glass login that gets no session is a FAIL, since with every server silent that is a lockout.
- the reference loaded: `deploy/device-aaa/cisco_nxos` (tcp), values: servers 172.100.100.253, 172.100.100.1, in that order; the lab startup config's own server lines were taken off first
- Cell H0 is how long the device went on refusing port49 users after port49d was back. Not excluded: a try may itself keep the device from asking port49d again (a timer that starts again with each refused login), so a device left alone may take port49d back sooner or later than the cell says. The last SYN to port49d before it was back can be the loading session's own logout: the test closes that session and then starts port49d, which takes about half a second, so that time says nothing about the device.
- before the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- after the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- The silent containers at the end of the run are the ones that were started, still running (same ID and creation time).
- Before the first login the test waited 41.2s, until the capture had held no SYN of the device's to a silent address for 15s.
- The capture is `tcp port 49`, and ICMP from a silent address, on every interface of the lab host, 1268 packets. Counted by IP and TCP header only, no payload read: no packet came from 172.100.100.253, TCP or ICMP (ARP is not captured and does not count). While the sessions ran the device sent 20 packets there, 20 of them SYNs: 20 to 172.100.100.253. A SYN sent again counts again, and a packet seen on two interfaces counts twice. "While the sessions ran" is from the first login's dial to the end of the last session. In the 15s before the first login the device sent 0 SYNs to a silent address.
- While the sessions ran the device sent 220 packets to port49d's own address, 172.100.100.1.
- H1 to H3 ran after H0's tries: the first of them was dialled 52.2s after the last try ended.
- Every login time is from the dial to the first prompt (or to the refusal), and every command's from the line typed to the prompt after its answer, the login read every 250 ms and a command every 20 ms. A command is taken as answered when the transcript ends at a prompt and has stood still for 500ms, which is not counted. The first line of a session takes paging off and is timed like any other. A session's SYN count is taken from one second before its login (the first session's from its login) to one second after its end, so a retry left over from the session before it is counted too.
- Not covered: the first login right after a server stops answering (here the servers have been silent since the file was loaded, a minute or more before the first login), a server address that does not answer ARP either (a machine gone from the device's own subnet), the console, TLS, the two servers in the other order, a server that stops answering while a session is open, how long a device goes on skipping a server it found dead, and SR Linux.

Capture: `tests/lab/evidence/L103-first-deadtime1-cisco_nxos.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| H0 | OBSERVED | After port49d came back, a port49 user got in after 63.3s, at try 9. Before that 8 tries were refused, 7 of them without port49d being asked (the device sent port49d no packet during the try, and port49 recorded nothing). A try is a login alone, one every 5.0s, each with a new token. The times are counted from the moment port49d was listening again; the first try began 0.0s after it. The device's own server list, read back: 172.100.100.253, 172.100.100.1. While port49d was stopped (71.3s, until it was listening again) the device sent 44 SYNs to its address (172.100.100.1): 44 before `deadtime 1` was taken and none in the 0.5s after it, the last one 1.7s before port49d was back. It sent 462 SYNs to the silent server (172.100.100.253) in that time. So the device had tried port49d and was refused (port49d was stopped); all of those SYNs were sent before the line was taken, none after it. After port49d was back, 7 tries were refused without a packet to port49d: for that long the device did not ask it. That reads as the dead time at work, and it is a reading. The comparison is the note of the same state without the line: this note's name without `-deadtime1`. |
| H1 | OBSERVED | a port49 user, first session (alice10): logged in after 8.5s, at the `#` prompt; `terminal length 0`: done 0.0s; three `show version`: ran 0.7s, ran 0.7s, ran 0.7s; port49's records: account (alice10) x3, authorize_command permit permit_dominates (alice10) x4, authorize_session permit context_matched (alice10) x1, redeem permit token_redeemed (alice10) x1; the device's SYNs to a silent address in the capture meanwhile: 18 |
| H2 | OBSERVED | a port49 user, second session (alice11): logged in after 0.5s, at the `#` prompt; `terminal length 0`: done 0.0s; three `show version`: ran 0.7s, ran 0.7s, ran 0.7s; port49's records: account (alice11) x3, authorize_command permit permit_dominates (alice11) x4, authorize_session permit context_matched (alice11) x1, redeem permit token_redeemed (alice11) x1; the device's SYNs to a silent address in the capture meanwhile: 2 |
| H3 | PASS | break-glass was refused, and port49 recorded the refusal. break-glass (breakglass): no session after 1.7s (unable to authenticate: ); port49's records: account x2, redeem deny token_not_found (breakglass) x2; the device's SYNs to a silent address in the capture meanwhile: 0 (the device asked no silent server in this session) |

### Cell H0 evidence

```
try 1 at 13:03:50.446 (+0.0s): refused after 5.9s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 2 at 13:03:59.385 (+8.9s): refused after 4.1s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 3 at 13:04:06.528 (+16.1s): refused after 4.9s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 4 at 13:04:14.434 (+24.0s): refused after 5.9s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 5 at 13:04:23.383 (+32.9s): refused after 4.3s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 6 at 13:04:30.676 (+40.2s): refused after 5.0s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 7 at 13:04:38.640 (+48.2s): refused after 5.0s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 8 at 13:04:46.596 (+56.1s): refused after 3.7s (unable to authenticate); the device sent port49d 0 packets; port49 recorded: redeem deny token_not_found x1
try 9 at 13:04:53.314 (+62.9s): logged in after 0.5s; the device sent port49d 30 packets; port49 recorded: account (alice09) x2, authorize_session permit context_matched (alice09) x1, redeem permit token_redeemed (alice09) x1
```

### Cell H1 evidence

```
login as alice10 at 13:05:46.011: 8.5s
`terminal length 0`: done, 0.0s: 
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
```

### Cell H2 evidence

```
login as alice11 at 13:06:02.872: 0.5s
`terminal length 0`: done, 0.0s: 
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
`show version`: ran, 0.7s: Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http:<LONG> Copyright (c) 2002-2023, Cisco Systems, Inc. All righ...
```

### Cell H3 evidence

```
login as breakglass at 13:06:11.679: 1.7s, no session: unable to authenticate: 
```
