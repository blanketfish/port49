# L103: the reference AAA configuration on XRd control plane 26.1.1

Platform: cisco_xrd. Image: XRd control plane 26.1.1. Transport: tcp. Measured 2026-12-20 by TestL103.

- L103, state `first`: run 2 of this state, on a new deploy of the same file with the same servers (the first run is in L103-first-silent-cisco_xrd.md). the file's first server is 172.100.100.253, silent, and its second is port49d (172.100.100.1), healthy. The shipped file is unchanged apart from the addresses: no timeout and no dead time was set. A silent address is held by a container on the lab network that answers ARP and nothing else: it has no route back, so a SYN gets no SYN-ACK, no RST and no ICMP. No firewall rule was changed on the lab host. The cells are observed, not graded, with two exceptions: in `first`, H3 (break-glass must be refused while a healthy port49d is in the list); in `both`, a break-glass login that gets no session is a FAIL, since with every server silent that is a lockout.
- the reference loaded: `deploy/device-aaa/cisco_iosxr` (tcp), values: servers 172.100.100.253, 172.100.100.1, in that order; the lab startup config's own server lines were taken off first
- Cell H0 is how long the device went on refusing port49 users after port49d was back. Not excluded: a try may itself keep the device from asking port49d again (a timer that starts again with each refused login), so a device left alone may take port49d back sooner or later than the cell says.
- before the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- after the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- The silent containers at the end of the run are the ones that were started, still running (same ID and creation time).
- Before the first login the test waited 30.8s, until the capture had held no SYN of the device's to a silent address for 15s.
- The capture is `tcp port 49`, and ICMP from a silent address, on every interface of the lab host, 831 packets. Counted by IP and TCP header only, no payload read: no packet came from 172.100.100.253, TCP or ICMP (ARP is not captured and does not count). While the sessions ran the device sent 4 packets there, 4 of them SYNs: 4 to 172.100.100.253. A SYN sent again counts again, and a packet seen on two interfaces counts twice. "While the sessions ran" is from the first login's dial to the end of the last session. In the 15s before the first login the device sent 0 SYNs to a silent address.
- While the sessions ran the device sent 308 packets to port49d's own address, 172.100.100.1.
- H1 to H3 ran after H0's tries: the first of them was dialled 41.8s after the last try ended.
- Every login time is from the dial to the first prompt (or to the refusal), and every command's from the line typed to the prompt after its answer, the login read every 250 ms and a command every 20 ms. A command is taken as answered when the transcript ends at a prompt and has stood still for 500ms, which is not counted. The first line of a session takes paging off and is timed like any other. A session's SYN count is taken from one second before its login (the first session's from its login) to one second after its end, so a retry left over from the session before it is counted too.
- Not covered: the first login right after a server stops answering (here the servers have been silent since the file was loaded, a minute or more before the first login), a server address that does not answer ARP either (a machine gone from the device's own subnet), the console, TLS, the two servers in the other order, a server that stops answering while a session is open, how long a device goes on skipping a server it found dead, and SR Linux.

Capture: `tests/lab/evidence/L103-first-run2-cisco_xrd.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| H0 | OBSERVED | After port49d came back, a port49 user got in after 25.9s, at try 6. Before that 5 tries were refused, 5 of them without port49d being asked (the device sent port49d no packet during the try, and port49 recorded nothing). A try is a login alone, one every 5.0s, each with a new token. The times are counted from the moment port49d was listening again; the first try began 0.0s after it. The device's own server list, read back: 172.100.100.253, 172.100.100.1. While port49d was stopped (15.5s, until it was listening again) the device sent 4 SYNs to its address (172.100.100.1), the last one 0.9s before port49d was back, and 8 SYNs to the silent server (172.100.100.253). |
| H1 | OBSERVED | a port49 user, first session (alice07): logged in after 1.0s, at the `#` prompt; `terminal length 0`: done 0.1s; three `show version`: ran 0.1s, ran 0.1s, ran 0.1s; port49's records: account (alice07) x7, authorize_command permit permit_dominates (alice07) x4, authorize_session permit context_matched (alice07) x2, redeem permit token_redeemed (alice07) x1; the device's SYNs to a silent address in the capture meanwhile: 4 |
| H2 | OBSERVED | a port49 user, second session (alice08): logged in after 0.9s, at the `#` prompt; `terminal length 0`: done 0.1s; three `show version`: ran 0.1s, ran 0.1s, ran 0.1s; port49's records: account (alice08) x7, authorize_command permit permit_dominates (alice08) x4, authorize_session permit context_matched (alice08) x2, redeem permit token_redeemed (alice08) x1; the device's SYNs to a silent address in the capture meanwhile: 0 (the device asked no silent server in this session) |
| H3 | PASS | break-glass was refused, and port49 recorded the refusal. break-glass (breakglass): no session after 2.1s (unable to authenticate: ); port49's records: redeem deny token_not_found (breakglass) x2; the device's SYNs to a silent address in the capture meanwhile: 0 (the device asked no silent server in this session) |

### Cell H0 evidence

```
try 1 at 12:16:03.827 (+0.0s): refused after 0.1s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 2 at 12:16:08.829 (+5.0s): refused after 0.1s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 3 at 12:16:13.830 (+10.0s): refused after 0.1s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 4 at 12:16:18.831 (+15.0s): refused after 0.1s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 5 at 12:16:23.833 (+20.0s): refused after 0.1s (unable to authenticate); the device sent port49d 0 packets; port49 recorded nothing
try 6 at 12:16:28.835 (+25.0s): logged in after 0.9s; the device sent port49d 42 packets; port49 recorded: account (alice06) x3, authorize_session permit context_matched (alice06) x2, redeem permit token_redeemed (alice06) x1
```

### Cell H1 evidence

```
login as alice07 at 12:17:11.539: 1.0s
`terminal length 0`: done, 0.1s: Sun Dec 20 12:17:12.569 UTC
`show version`: ran, 0.1s: Sun Dec 20 12:17:13.187 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
`show version`: ran, 0.1s: Sun Dec 20 12:17:13.800 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
`show version`: ran, 0.1s: Sun Dec 20 12:17:14.418 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
```

### Cell H2 evidence

```
login as alice08 at 12:17:18.979: 0.9s
`terminal length 0`: done, 0.1s: Sun Dec 20 12:17:19.905 UTC
`show version`: ran, 0.1s: Sun Dec 20 12:17:20.517 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
`show version`: ran, 0.1s: Sun Dec 20 12:17:21.138 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
`show version`: ran, 0.1s: Sun Dec 20 12:17:21.754 UTC Cisco IOS XR Software, Version 26.1.1 LNT Copyright (c) 2013-2026 by Cisco Systems, Inc. Build Information: Built By : cisco Built O...
```

### Cell H3 evidence

```
login as breakglass at 12:17:26.313: 2.1s, no session: unable to authenticate: 
```
