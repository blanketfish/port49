# L103: the reference AAA configuration on vSRX3 21.4R3.15

Platform: juniper_vsrx. Image: vSRX3 21.4R3.15. Transport: tcp. Measured 2026-12-20 by TestL103.

- L103, state `first`: the file's first server is 172.100.100.253, silent, and its second is port49d (172.100.100.1), healthy. The shipped file is unchanged apart from the addresses: no timeout and no dead time was set. A silent address is held by a container on the lab network that answers ARP and nothing else: it has no route back, so a SYN gets no SYN-ACK, no RST and no ICMP. No firewall rule was changed on the lab host. The cells are observed, not graded, with two exceptions: in `first`, H3 (break-glass must be refused while a healthy port49d is in the list); in `both`, a break-glass login that gets no session is a FAIL, since with every server silent that is a lockout.
- the reference loaded: `deploy/device-aaa/juniper_junos` (tcp), values: servers 172.100.100.253, 172.100.100.1, in that order; the lab startup config's own server lines were taken off first
- Cell H0 is how long the device went on refusing port49 users after port49d was back. Not excluded: a try may itself keep the device from asking port49d again (a timer that starts again with each refused login), so a device left alone may take port49d back sooner or later than the cell says. The last SYN to port49d before it was back can be the loading session's own logout: the test closes that session and then starts port49d, which takes about half a second, so that time says nothing about the device.
- before the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- after the sessions a connection from the lab host to 172.100.100.253 port 49: no answer within 4s
- The silent containers at the end of the run are the ones that were started, still running (same ID and creation time).
- Before the first login the test waited 25.6s: a look at the capture then showed no SYN of the device's to a silent address for 15s. The first login was dialled some seconds later (the silent addresses are checked once more first), and the finished capture holds 4 SYNs in the 15s before it. So the device had not gone quiet: it keeps asking by itself. The sessions were opened all the same, and each counts only by the rule its cell names.
- The capture is `tcp port 49`, and ICMP from a silent address, on every interface of the lab host, 1346 packets. Counted by IP and TCP header only, no payload read: no packet came from 172.100.100.253, TCP or ICMP (ARP is not captured and does not count). While the sessions ran the device sent 72 packets there, 72 of them SYNs: 72 to 172.100.100.253. A SYN sent again counts again, and a packet seen on two interfaces counts twice. "While the sessions ran" is from the first login's dial to the end of the last session. In the 15s before the first login the device sent 4 SYNs to a silent address.
- The times of this run were taken while the device was also sending its own requests to the silent servers. A login or a command may have waited behind them, so a time here can be longer than the same step on a device that is doing nothing else, and two logins of one run can differ for that reason alone.
- What kept the device busy, from the capture's headers (times, ports and flags only): in the minute before the first login it sent 40 SYNs to a silent address from 2 different source ports. One port with many SYNs is one connection tried again; many ports are new connections, one after another, as a record sent again and again makes them.
- While the sessions ran the device sent 194 packets to port49d's own address, 172.100.100.1.
- H1 to H3 ran after H0's tries: the first of them was dialled 36.6s after the last try ended.
- Every login time is from the dial to the first prompt (or to the refusal), and every command's from the line typed to the prompt after its answer, the login read every 250 ms and a command every 20 ms. A command is taken as answered when the transcript ends at a prompt and has stood still for 500ms, which is not counted. The first line of a session takes paging off and is timed like any other. A session's SYN count is taken from one second before its login (the first session's from its login) to one second after its end, so a retry left over from the session before it is counted too.
- Not covered: the first login right after a server stops answering (here the servers have been silent since the file was loaded, a minute or more before the first login), a server address that does not answer ARP either (a machine gone from the device's own subnet), the console, TLS, the two servers in the other order, a server that stops answering while a session is open, how long a device goes on skipping a server it found dead, and SR Linux.

Capture: `tests/lab/evidence/L103-first-juniper_vsrx.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| H0 | OBSERVED | After port49d came back, a port49 user got in after 3.3s, at the first try. A try is a login alone, one every 5.0s, each with a new token. The times are counted from the moment port49d was listening again; the first try began 0.0s after it. The device's own server list, read back: 172.100.100.253, 172.100.100.1. From the commit of the file until port49d was listening again (0.5s) the device sent no SYN to its address (172.100.100.1) and no SYN to the silent server (172.100.100.253): under the loaded file it did not try port49d before port49d was back (before the commit Junos asks its old servers), so this cell does not show how soon a dead server is taken back. |
| H1 | OBSERVED | the device never went quiet: 4 SYNs to a silent address in the 15s before the first login. The session counts because its own login waited: 3.3s, at least one timeout (2.5s or more counts: Junos' reply timeout was measured at about 3.3 s in tests/lab/results/L13-juniper_vjunos-router.md, and the shipped file sets none). Its commands were faster than a timeout: Junos decides about a command by its own classes and asks no server whether a command is allowed (decision 21; tests/lab/results/L41-juniper_vsrx.md). a port49 user, first session (alice02): logged in after 3.3s, at the `>` prompt; `set cli screen-length 0`: done 0.0s; three `show version`: ran 0.2s, ran 0.2s, ran 0.1s; port49's records: account (alice02) x6, authorize_session permit context_matched (alice02) x1, redeem permit token_redeemed (alice02) x1; the device's SYNs to a silent address in the capture meanwhile: 12 |
| H2 | OBSERVED | the device never went quiet: 4 SYNs to a silent address in the 15s before the first login. The session counts because its own login waited: 3.3s, at least one timeout (2.5s or more counts: Junos' reply timeout was measured at about 3.3 s in tests/lab/results/L13-juniper_vjunos-router.md, and the shipped file sets none). Its commands were faster than a timeout: Junos decides about a command by its own classes and asks no server whether a command is allowed (decision 21; tests/lab/results/L41-juniper_vsrx.md). a port49 user, second session (alice03): logged in after 3.3s, at the `>` prompt; `set cli screen-length 0`: done 0.0s; three `show version`: ran 0.1s, ran 0.1s, ran 0.1s; port49's records: account (alice03) x4, authorize_session permit context_matched (alice03) x1, redeem permit token_redeemed (alice03) x1; the device's SYNs to a silent address in the capture meanwhile: 14 |
| H3 | PASS | break-glass was refused, and port49 recorded the refusal. the device never went quiet: 4 SYNs to a silent address in the 15s before the first login. break-glass (breakglass): no session after 12.5s (unable to authenticate: ); port49's records: account (alice03) x2, redeem deny token_not_found (breakglass) x2; the device's SYNs to a silent address in the capture meanwhile: 40 |

### Cell H0 evidence

```
try 1 at 12:46:32.804 (+0.0s): logged in after 3.3s; the device sent port49d 22 packets; port49 recorded: account (alice01) x2, account (breakglass) x13, account (root) x7, authorize_session permit context_matched (alice01) x1, redeem permit token_redeemed (alice01) x1
```

### Cell H1 evidence

```
login as alice02 at 12:47:12.713: 3.3s
`set cli screen-length 0`: done, 0.0s: Screen length set to 0
`show version`: ran, 0.2s: Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information ...
`show version`: ran, 0.2s: Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information ...
`show version`: ran, 0.1s: Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information ...
```

### Cell H2 evidence

```
login as alice03 at 12:47:22.559: 3.3s
`set cli screen-length 0`: done, 0.0s: Screen length set to 0
`show version`: ran, 0.1s: Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information ...
`show version`: ran, 0.1s: Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information ...
`show version`: ran, 0.1s: Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information ...
```

### Cell H3 evidence

```
login as breakglass at 12:47:32.136: 12.5s, no session: unable to authenticate: 
```
