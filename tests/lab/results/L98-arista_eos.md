# L98: the reference AAA configuration on vEOS-lab 4.31.2F (image tagged 4.32.2F)

Platform: arista_eos. Image: vEOS-lab 4.31.2F (image tagged 4.32.2F). Transport: tcp. Measured 2026-12-18 by TestL98.

- The file pasted is deploy/device-aaa/arista_eos.cfg rendered by tests/deviceaaa (the harness carries no copy), last changed in commit 90b81798; the two server addresses are 172.100.100.1 and 172.100.100.2, and port49d listens on 0.0.0.0:49 so both reach it (the second address is added to the bridge by the harness). In this test port49d listens on ALL interfaces of the lab machine; it declines every source address that is not in its inventory, the inventory holds only the lab's own devices, and the tokens are throwaway. The router starts with no AAA at all (tests/lab/configs/l98-*-startup.cfg), is deployed fresh for each of the cells C, B, A, D, Dstop and F, and the config is saved only by the save check at the end of D, F and A1 (who can `write memory`), which erases the startup config again before a try that would not be credited otherwise; the router is destroyed afterwards and never reloaded.
- Changing the inventory under a running port49d: no reload of a running port49d is measured here. The harness writes the inventory file, stops port49d cleanly and starts it again on the same config, and waits until it listens and its own log names the number of devices the file holds. The time port49d was away is in the note, and the time it was listening again is where A1's wait for the first record starts.
- The file has 12 lines, and they are in the new order: the order was measured (cells D, F and the stop pass) before the files took it. Cells C and A (and A1 and A2 after A) paste the file as it is; cells D, Dstop and F paste the same lines. Cell B pastes the order the files had in commit f5c8f341 (the enable line second, right after the login list, and the line that turns command authorization on before accounting; EOS has no console block), which is kept so that B still shows the lockout the files warn of; B1 then pastes the shipped file, in the new order, onto what B's broken-off paste left, which is an operator with half of the old file who pastes the new one. Dstop pastes them up to, not including, the last line (`aaa authorization commands all ...`). A probe on IOS XE 17.13.01a chose the new order: at the three stops tried in it, break-glass could reach level 15 over SSH with port49d stopped; with the enable line ahead of the default login list, a paste that stopped between them left break-glass at level 1 over SSH, with port49d up or stopped. The new order is: servers and group; default login and exec lists; enable line; accounting; `commands all` last.
- Break-glass over SSH arrived at the user prompt; `enable` was needed and raised it, with the startup file's enable password.
- cell C took 2s.
- cell B took 8s.
- B1, before the inventory change: break-glass over SSH: refused login; the console was not tried here (it is tried on IOS XE only).
- B1, the change of inventory: port49d was stopped and started again with the router taken out of the inventory; it was away 300ms and listening again at the end of that | port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 6 devices admitted
- B1: after port49d was restarted without the router, the harness waited 45s before the first login: a router that tried port49d just before may answer by itself for 30 to 39 s, and would leave this cell with no record to prove the inventory. That time was measured on IOS XE (L88); the same wait is used on every image, and EOS's own time is not measured.
- cell B1 took 8s.
- cell A took 8s.
- A1, the change of inventory: port49d was stopped and started again with the router in the inventory; it was away 300ms and listening again at the end of that | port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 7 devices admitted
- A1: while the router was not in the inventory, port49d counted a strike against it for each connection it declined and refused its next ones (internal/daemon/server/conn.go, from the code, not measured here). That memory is lost when port49d is restarted. A running port49d that picks up the change by itself could refuse the router for up to 5 s more (`limits.malformed_backoff_max`), so the time to the first record below may be shorter than after such a change.
- A1, the save check: `write memory`: the pasting session was refused; a port49 user over SSH saved it (7 of 7 AAA lines are in startup-config)
- A1: the port49 user alice02 arrived at "#" over SSH.
- A1: the port49 user alice02: `show privilege` says 15.
- A1: the first port49 record for the router came under 1 s after port49d was listening again; the pasting session was then refused; port49 saw the pasting session as user "breakglass".
- A2, the change of inventory: port49d was stopped and started again with the router taken out of the inventory; it was away 300ms and listening again at the end of that | port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 6 devices admitted
- A2: after port49d was restarted without the router, the harness waited 45s before the first login: a router that tried port49d just before may answer by itself for 30 to 39 s, and would leave this cell with no record to prove the inventory. That time was measured on IOS XE (L88); the same wait is used on every image, and EOS's own time is not measured.
- A2b, the back-out of the whole file on this switch is not in the shipped file or the README, so these 10 lines are a proposal for the reference config (the file's top-level lines undone with `no`, in the exact reverse of the new paste order): no aaa authorization commands all default group port49 local | no aaa accounting commands all default start-stop group port49 | no aaa accounting exec default start-stop group port49 | no aaa authentication enable default group port49 | no aaa authorization exec default group port49 local | no aaa authentication login default group port49 local | no aaa group server tacacs+ port49 | no tacacs-server host 172.100.100.2 vrf default | no tacacs-server host 172.100.100.1 vrf default | no ip tacacs vrf default source-interface Management1.
- cell A2 took 15s.
- D: the port49 user alice01 arrived at "#" over SSH.
- D: the port49 user alice01: `show privilege` says 15.
- D, the save check: `write memory`: the pasting session was refused; a port49 user over SSH saved it (7 of 7 AAA lines are in startup-config)
- cell D took 16s.
- L98: the device's words (Dstop, SSH, port49d up, the error): ssh: handshake failed: ssh: unable to authenticate, attempted methods [none keyboard-interactive], no supported methods remain
- Dstop, SSH, port49d up: break-glass did not open a session: the SSH error was "refused".
- Dstop, SSH, port49d up: refused; port49 recorded redeem deny token_not_found; port49d was listening.
- L98: the device's words (console, port49d up: what the EOS console showed after `exit` (the first time)): exit leaf1 login:
- console, port49d up: before the user name was typed the console showed "leaf1 login:" (question).
- L98: the device's words (console, port49d up, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- Dstop, console, port49d up: refused (it asked for a user name and a password, and both were typed); port49 recorded redeem deny token_not_found; port49d was listening.
- Dstop, SSH, port49d stopped: in at level 15; no port49 record; port49d was not listening.
- console, port49d stopped: before the user name was typed the console showed "leaf1 login:" (question).
- Dstop, console, port49d stopped: in at level 1, it asked for a user name and a password, and both were typed; no port49 record; port49d was not listening.
- L98: the device's words (Dstop, SSH, port49d answering ERROR, the error): none of ["leaf1>" "leaf1#"] appeared on the SSH CLI as breakglass within 1m0s; what it said was: Last login: Fri Dec 18 23:09:44 2026 Authorization denied: port49: authorization store unavailable
- Dstop, SSH, port49d answering ERROR: no prompt (the switch gave none; port49 recorded store_unavailable); port49 recorded redeem deny store_unavailable, authorize_session deny store_unavailable; port49d was listening.
- console, port49d answering ERROR: before the user name was typed the console showed "leaf1 login:" (question).
- Dstop, dstop-console-error: console step started at 23:10:47 UTC (the login follows seconds later); port49 records from 5 s before it to 60 s after it, 6 records (offset from the start): -0.5s account; +0.4s account; +0.5s account; +1.3s redeem deny store_unavailable; +1.3s account; +1.8s account; kept: port49 records, port49d's own log, the console's words. The files are in the run's private folder; a second run on this platform overwrites them.
- Dstop, console, port49d answering ERROR: in at level 1, it asked for a user name and a password, and both were typed; port49 recorded redeem deny store_unavailable; port49d was listening.
- F, comment lines: 45 comment lines follow the file's last command, the line that turns command authorization on. port49 recorded 0 command authorizations in the paste's window, 0 of them not permitted; one of them may be that line itself, so the device did NOT ask port49 about the comment lines.
- F: the port49 user alice01 arrived at "#" over SSH.
- F: the port49 user alice01: `show privilege` says 15.
- F, the save check: `write memory`: the pasting session was refused; a port49 user over SSH saved it (7 of 7 AAA lines are in startup-config)
- cell F took 13s.
- Answer: Paste first, then add the router to the inventory: measured (A and A1). Locked out partway? Take the router out of the inventory on every port49d it uses, and make sure each one has loaded the change. Then log in with break-glass and paste the whole file again: measured (B1, with one port49d, restarted to load the change). A port49d that has a policy also loads the file by itself or at SIGHUP, unless the change removes more than `inventory.max_removed_percent` of the devices (10 by default); that was not measured here. If the router is the only device, stop port49d instead (not measured in B1; cell C pastes the file with port49d stopped). The new order finished with the router in the inventory from the start, a port49 user could log in, and the finished state held (every line was accepted and the config shows it (12 lines, read back with port49d stopped); a port49 user logged in over SSH and ran a command port49 recorded as permitted; `write memory`: the pasting session was refused; a port49 user over SSH saved it (7 of 7 AAA lines are in startup-config); the last command (level 15) typed in the pasting session was refused); where a paste can stop in it is measured separately. Pasting the whole file in the new order, comments included, in one write with the router in the inventory and port49d running, finished (the whole file, with its comments, was pasted in one write in the new order, and the config shows every line (read back with port49d stopped); a port49 user logged in over SSH and ran a command port49 recorded as permitted; `write memory`: the pasting session was refused; a port49 user over SSH saved it (7 of 7 AAA lines are in startup-config); the last command (level 15) typed in the pasting session was refused). The proposed whole back-out for EOS (A2b, not part of this result): A proposal for the reference config (the shipped file and README give no whole back-out for EOS), observed here and not part of L98's result: 10 of 10 lines were accepted; the config read back shows no `aaa `, `tacacs-server` or `ip tacacs` line; break-glass reached configuration mode over SSH; break-glass reached configuration mode on the console
- Not covered: TLS, a hardware console, a login by line password, a port49 host that is silent instead of resetting the connection, and a second port49d (the lab has one, so a router that two servers know of is not tried: the operator changes the inventory on every port49d the router uses).

Capture: `tests/lab/evidence/L98-arista_eos.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| C | PASS | C: pass, every line was accepted and the config shows it (12 lines, read back over SSH) |
| B | OBSERVED | B: observed, 10 lines accepted, then line 11 (`aaa accounting exec default start-stop group port49`) was refused: % Authorization denied for command 'aaa accounting exec default start-stop group port49': port49: this session was not authenticated by port49 |
| B1 | PASS | B1: pass, the paste was finished and the config shows every line (12 lines, read back over SSH); before the change break-glass was locked out (SSH: refused login) |
| A | PASS | A: pass, every line was accepted and the config shows it (12 lines, read back over SSH) |
| A1 | PASS | A1: pass, a port49 user logged in over SSH and ran a command port49 recorded as permitted; `write memory`: the pasting session was refused; a port49 user over SSH saved it (7 of 7 AAA lines are in startup-config) |
| A2 | PASS | A2: pass, the two console lines were turned on, read back as on, then taken off, the enable line first, and read back as gone (4 lines, read back over SSH) |
| A2b | OBSERVED | A2b: observed, A proposal for the reference config (the shipped file and README give no whole back-out for EOS), observed here and not part of L98's result: 10 of 10 lines were accepted; the config read back shows no `aaa `, `tacacs-server` or `ip tacacs` line; break-glass reached configuration mode over SSH; break-glass reached configuration mode on the console |
| D | PASS | D: pass, every line was accepted and the config shows it (12 lines, read back with port49d stopped); a port49 user logged in over SSH and ran a command port49 recorded as permitted; `write memory`: the pasting session was refused; a port49 user over SSH saved it (7 of 7 AAA lines are in startup-config); the last command (level 15) typed in the pasting session was refused |
| Dstop | OBSERVED | Dstop: observed, SSH, port49d up: refused; console, port49d up: refused (it asked for a user name and a password, and both were typed); SSH, port49d stopped: in at level 15; console, port49d stopped: in at level 1, it asked for a user name and a password, and both were typed; SSH, port49d answering ERROR: no prompt (the switch gave none; port49 recorded store_unavailable); console, port49d answering ERROR: in at level 1, it asked for a user name and a password, and both were typed |
| F | PASS | F: pass, the whole file, with its comments, was pasted in one write in the new order, and the config shows every line (read back with port49d stopped); a port49 user logged in over SSH and ran a command port49 recorded as permitted; `write memory`: the pasting session was refused; a port49 user over SSH saved it (7 of 7 AAA lines are in startup-config); the last command (level 15) typed in the pasting session was refused |
| L98 | PASS |  |

### Cell C evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s): TACACS+ host 172.100.100.1 with port 49 created | 3: accepted (0.1 s): TACACS+ host 172.100.100.2 with port 49 created | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s)
```

### Cell B evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s): TACACS+ host 172.100.100.1 with port 49 created | 3: accepted (0.1 s): TACACS+ host 172.100.100.2 with port 49 created | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: refused (0.1 s): % Authorization denied for command 'aaa accounting exec default start-stop group port49': port49: this session was not a... [port49: authorize_command deny context_missing] | 12: refused (0.1 s): % Authorization denied for command 'aaa accounting commands all default start-stop group port49': port49: this session w... [port49: authorize_command deny context_missing]
```

### Cell B1 evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s): TACACS+ host 172.100.100.1 with port 49 created [port49: unvalidated deny unadmitted_source] | 3: accepted (0.1 s): TACACS+ host 172.100.100.2 with port 49 created | 4: accepted (0.1 s) [port49: unvalidated deny unadmitted_source] | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) [port49: unvalidated deny unadmitted_source] | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s)
```

### Cell A evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s): TACACS+ host 172.100.100.1 with port 49 created | 3: accepted (0.1 s): TACACS+ host 172.100.100.2 with port 49 created | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s) [port49: unvalidated deny unadmitted_source]
```

### Cell A2 evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s)
```

### Cell A2b evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s)
```

### Cell D evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s): TACACS+ host 172.100.100.1 with port 49 created | 3: accepted (0.1 s): TACACS+ host 172.100.100.2 with port 49 created | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s)
```

### Cell Dstop evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s): TACACS+ host 172.100.100.1 with port 49 created | 3: accepted (0.1 s): TACACS+ host 172.100.100.2 with port 49 created | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s)
```

### Cell F evidence

```
1: accepted (3.3 s)
```
