# L102: the reference AAA configuration on Catalyst 8000V 17.18.02

Platform: cisco_iosxe. Image: Catalyst 8000V 17.18.02. Transport: tcp. Measured 2026-12-20 by TestL102.

- The file pasted is deploy/device-aaa/cisco_iosxe.cfg rendered by tests/deviceaaa (the harness carries no copy), last changed in commit 42f5cb60; the two server addresses are 172.100.100.1 and 172.100.100.2, and port49d listens on 0.0.0.0:49 so both reach it (the second address is added to the bridge by the harness). In this test port49d listens on ALL interfaces of the lab machine; it declines every source address that is not in its inventory, the inventory holds only the lab's own devices, and the tokens are throwaway. The router starts with no AAA at all (tests/lab/configs/l98-*-startup.cfg), is deployed fresh for each of the cells C, B, A, D, G and F, and the config is saved only by the save check at the end of D, F and A1 (who can `write memory`), which erases the startup config again before a try that would not be credited otherwise; the router is destroyed afterwards and never reloaded.
- Changing the inventory under a running port49d: no reload of a running port49d is measured here. The harness writes the inventory file, stops port49d cleanly and starts it again on the same config, and waits until it listens and its own log names the number of devices the file holds. The time port49d was away is in the note, and the time it was listening again is where A1's wait for the first record starts.
- The file has 27 lines, and they are in the new order: the order was measured (cells D, F and the stop pass) before the files took it. Cells C and A (and A1 and A2 after A) paste the file as it is; cells D and F paste the same lines. Cell B pastes the order the files had in commit f5c8f341 (the lines that turn command authorization on before accounting and the console block, and the enable line last), which is kept so that B still shows the lockout the files warn of; B1 then pastes the shipped file, in the new order, onto what B's broken-off paste left, which is an operator with half of the old file who pastes the new one. A probe on IOS XE 17.13.01a chose the new order: at the three stops tried in it, break-glass could reach level 15 over SSH with port49d stopped; with the enable line ahead of the default login list, a paste that stopped between them left break-glass at level 1 over SSH, with port49d up or stopped. The new order is: servers and group; console block; login and exec lists; enable line; accounting; `commands 1` and `7`; `config-commands`; `commands 15` last.
- This run pastes the IOS XE file as it ships: the console's own lists (twelve lines) are commented out, so the console follows the default lists, and `aaa authorization console` makes the router ask them for the level and the commands there too. With port49d answering, break-glass is expected to be refused on the console, as over SSH; the console is checked for that after the paste (A1, D, F), and nobody saves from it. Cell A2 is not needed: the file has nothing to turn off again. The file with the lists turned on is what L98 measured (PORT49_L98_CONSOLE_LISTS=on runs it again).
- Before the paste the console line has `login local` and `exec-timeout 0 0` (from the startup file), so it asks for a local user. A console with no login line at all, as on a router nobody has configured, is not measured, and G speaks only for the first kind.
- Break-glass over SSH arrived at the privileged prompt; `enable` was not needed.
- Lab scaffolding on IOS XE: `no logging console`, pushed over SSH after the launcher reported "Startup complete" (it is not in the startup file, which would hold the launcher's console). It is not the shipped file.
- cell C took 21s.
- cell B took 35s.
- break-glass on the console: before the user name was typed the console showed "Username:" (question).
- L102: the device's words (break-glass on the console, the console's words after the refusal): port49: authentication failed, mint a new token with `port49 token` Username:
- B1, before the inventory change: break-glass over SSH: refused login; on the console: refused.
- B1, the change of inventory: port49d was stopped and started again with the router taken out of the inventory; it was away 300ms and listening again at the end of that | port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 6 devices admitted
- B1: after port49d was restarted without the router, the harness waited 45s before the first login: a router that tried port49d just before may answer by itself for 30 to 39 s, and would leave this cell with no record to prove the inventory. That time was measured on IOS XE (L88); the same wait is used on every image, and EOS's own time is not measured.
- cell B1 took 19s.
- cell A took 34s.
- A1, the change of inventory: port49d was stopped and started again with the router in the inventory; it was away 300ms and listening again at the end of that | port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 7 devices admitted
- A1: while the router was not in the inventory, port49d counted a strike against it for each connection it declined and refused its next ones (internal/daemon/server/conn.go, from the code, not measured here). That memory is lost when port49d is restarted. A running port49d that picks up the change by itself could refuse the router for up to 5 s more (`limits.malformed_backoff_max`), so the time to the first record below may be shorter than after such a change.
- A1, the save check: `write memory`: the pasting session was refused; a port49 user over SSH saved it (14 of 14 AAA lines are in startup-config)
- A1: the port49 user alice02 arrived at "#" over SSH.
- A1: the port49 user alice02: `show privilege` says 15.
- break-glass on the console: before the user name was typed the console showed "Username:" (question).
- L102: the device's words (break-glass on the console, the console's words after the refusal): port49: authentication failed, mint a new token with `port49 token` Username:
- A1: the first port49 record for the router came under 1 s after port49d was listening again; the pasting session was then refused; port49 saw the pasting session as user "breakglass".
- D: the port49 user alice01 arrived at "#" over SSH.
- D: the port49 user alice01: `show privilege` says 15.
- break-glass on the console: before the user name was typed the console showed "Username:" (question).
- L102: the device's words (break-glass on the console, the console's words after the refusal): port49: authentication failed, mint a new token with `port49 token` Username:
- D, the save check: `write memory`: the pasting session was refused; a port49 user over SSH saved it (14 of 14 AAA lines are in startup-config)
- cell D took 1m8s.
- after `aaa new-model` alone, break-glass with a wrong password on the console: before the user name was typed the console showed "xe1>" (open_user).
- after `aaa new-model` alone, a name that is no account with a wrong password on the console: before the user name was typed the console showed "xe1>" (open_user).
- with the default login list in force and port49d running, a wrong password on the console: before the user name was typed the console showed "Username:" (question).
- L102: the device's words (with the default login list in force and port49d running, a wrong password on the console, the console's words after the refusal): port49: authentication failed, mint a new token with `port49 token` Username:
- with the default login list in force and port49d stopped, a wrong password on the console: before the user name was typed the console showed "Username:" (question).
- L102: the device's words (with the default login list in force and port49d stopped, a wrong password on the console, the console's words after the refusal): % Authentication failed Username:
- F: the port49 user alice01 arrived at "#" over SSH.
- F: the port49 user alice01: `show privilege` says 15.
- break-glass on the console: before the user name was typed the console showed "Username:" (question).
- L102: the device's words (break-glass on the console, the console's words after the refusal): port49: authentication failed, mint a new token with `port49 token` Username:
- F, the save check: `write memory`: the pasting session was refused; a port49 user over SSH saved it (14 of 14 AAA lines are in startup-config)
- cell F took 58s.
- Answer: Paste first, then add the router to the inventory: measured (A and A1). Locked out partway? Take the router out of the inventory on every port49d it uses, and make sure each one has loaded the change. Then log in with break-glass and paste the whole file again: measured (B1, with one port49d, restarted to load the change). A port49d that has a policy also loads the file by itself or at SIGHUP, unless the change removes more than `inventory.max_removed_percent` of the devices (10 by default); that was not measured here. If the router is the only device, stop port49d instead (not measured in B1; cell C pastes the file with port49d stopped). The new order finished with the router in the inventory from the start, a port49 user could log in, and the finished state held (every line was accepted and the config shows it (27 lines, read back with port49d stopped); a port49 user logged in over SSH and ran a command port49 recorded as permitted and break-glass was refused on the console, as over SSH; `write memory`: the pasting session was refused; a port49 user over SSH saved it (14 of 14 AAA lines are in startup-config); the last command (level 15) typed in the pasting session was refused); where a paste can stop in it is measured separately. Pasting the whole file in the new order, comments included, in one write with the router in the inventory and port49d running, finished (the whole file, with its comments, was pasted in one write in the new order, and the config shows every line (read back with port49d stopped); a port49 user logged in over SSH and ran a command port49 recorded as permitted and break-glass was refused on the console, as over SSH; `write memory`: the pasting session was refused; a port49 user over SSH saved it (14 of 14 AAA lines are in startup-config); the last command (level 15) typed in the pasting session was refused).
- Not covered: TLS, a hardware console, a login by line password, a port49 host that is silent instead of resetting the connection, and a second port49d (the lab has one, so a router that two servers know of is not tried: the operator changes the inventory on every port49d the router uses).

Capture: `tests/lab/evidence/L102-iosxe1718-cisco_iosxe.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| C | PASS | C: pass, every line was accepted and the config shows it (27 lines, read back over SSH) |
| B | OBSERVED | B: observed, 20 lines accepted, then line 21 (`privilege exec level 7 clear counters`) was refused: port49: this session was not authenticated by port49 |
| B1 | PASS | B1: pass, the paste was finished and the config shows every line (27 lines, read back over SSH); before the change break-glass was locked out (SSH: refused login; console: refused) |
| A | PASS | A: pass, every line was accepted and the config shows it (27 lines, read back over SSH) |
| A1 | PASS | A1: pass, a port49 user logged in over SSH and ran a command port49 recorded as permitted and break-glass was refused on the console, as over SSH; `write memory`: the pasting session was refused; a port49 user over SSH saved it (14 of 14 AAA lines are in startup-config) |
| A2 | NOT NEEDED | A2: not needed, the file ships with the console's own lists off, so there is nothing to turn off again |
| D | PASS | D: pass, every line was accepted and the config shows it (27 lines, read back with port49d stopped); a port49 user logged in over SSH and ran a command port49 recorded as permitted and break-glass was refused on the console, as over SSH; `write memory`: the pasting session was refused; a port49 user over SSH saved it (14 of 14 AAA lines are in startup-config); the last command (level 15) typed in the pasting session was refused |
| G | OBSERVED | G: observed, after `aaa new-model` alone, the console was open at level 1 before anything was typed (looked at the first time): in at level 1, the console asked for nothing, so no user name and no password was typed; after `aaa new-model` alone, the console was open at level 1 before anything was typed (looked at the second time): in at level 1, the console asked for nothing, so no user name and no password was typed; with the default login list in force and port49d running, a wrong password on the console: refused (it asked for a user name and a password, and both were typed); with the default login list in force and port49d stopped, a wrong password on the console: refused (it asked for a user name and a password, and both were typed); the default login list closes it (`aaa authentication login default group port49 local`) |
| F | PASS | F: pass, the whole file, with its comments, was pasted in one write in the new order, and the config shows every line (read back with port49d stopped); a port49 user logged in over SSH and ran a command port49 recorded as permitted and break-glass was refused on the console, as over SSH; `write memory`: the pasting session was refused; a port49 user over SSH saved it (14 of 14 AAA lines are in startup-config); the last command (level 15) typed in the pasting session was refused |
| L102 | PASS |  |

### Cell C evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-1, Reason: TLS is not configured, exposing traffic to pote... | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-2, Reason: TLS is not configured, exposing traffic to pote... | 11: accepted (0.1 s) | 12: accepted (0.1 s) | 13: accepted (0.1 s) | 14: accepted (0.1 s) | 15: accepted (0.1 s) | 16: accepted (0.1 s) | 17: accepted (0.1 s) | 18: accepted (0.1 s) | 19: accepted (0.1 s) | 20: accepted (0.1 s) | 21: accepted (0.1 s) | 22: accepted (0.1 s) | 23: accepted (0.1 s) | 24: accepted (0.1 s) | 25: accepted (0.1 s) | 26: accepted (0.1 s) | 27: accepted (0.1 s)
```

### Cell B evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-1, Reason: TLS is not configured, exposing traffic to pote... | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-2, Reason: TLS is not configured, exposing traffic to pote... | 11: accepted (0.1 s) | 12: accepted (0.1 s) | 13: accepted (0.1 s) | 14: accepted (0.1 s) | 15: accepted (0.1 s) | 16: accepted (0.1 s) | 17: accepted (0.1 s) | 18: accepted (0.1 s) | 19: accepted (0.1 s) | 20: accepted (0.1 s) | 21: refused (0.3 s): port49: this session was not authenticated by port49 [port49: authorize_command deny context_missing] | 22: refused (0.3 s): port49: this session was not authenticated by port49 [port49: authorize_command deny context_missing] | 23: refused (0.3 s): port49: this session was not authenticated by port49 [port49: authorize_command deny context_missing] | 24: refused (0.3 s): port49: this session was not authenticated by port49 [port49: authorize_command deny context_missing] | 25: refused (0.3 s): port49: this session was not authenticated by port49 [port49: authorize_command deny context_missing] | 26: refused (0.3 s): port49: this session was not authenticated by port49 [port49: authorize_command deny context_missing] | 27: refused (0.3 s): port49: this session was not authenticated by port49 [port49: authorize_command deny context_missing]
```

### Cell B1 evidence

```
1: accepted (0.3 s) [port49: unvalidated deny unadmitted_source] | 2: accepted (0.3 s) [port49: unvalidated deny unadmitted_source] | 3: accepted (0.4 s) [port49: unvalidated deny unadmitted_source] | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.3 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-1, Reason: TLS is not configured, exposing traffic to pote... [port49: unvalidated deny unadmitted_source] | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-2, Reason: TLS is not configured, exposing traffic to pote... | 11: accepted (0.1 s) | 12: accepted (0.3 s) [port49: unvalidated deny unadmitted_source] | 13: accepted (0.2 s) | 14: accepted (0.1 s) | 15: accepted (0.1 s) | 16: accepted (0.1 s) | 17: accepted (0.1 s) | 18: accepted (0.1 s) | 19: accepted (0.2 s) | 20: accepted (0.3 s) [port49: unvalidated deny unadmitted_source] | 21: accepted (0.2 s) | 22: accepted (0.1 s) | 23: accepted (0.1 s) | 24: accepted (0.1 s) | 25: accepted (0.1 s) | 26: accepted (0.1 s) | 27: accepted (0.1 s)
```

### Cell A evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-1, Reason: TLS is not configured, exposing traffic to pote... | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-2, Reason: TLS is not configured, exposing traffic to pote... | 11: accepted (0.1 s) | 12: accepted (0.1 s) | 13: accepted (0.1 s) | 14: accepted (0.1 s) | 15: accepted (0.1 s) | 16: accepted (0.1 s) | 17: accepted (0.1 s) | 18: accepted (0.1 s) | 19: accepted (0.1 s) | 20: accepted (0.1 s) | 21: accepted (0.1 s) | 22: accepted (0.1 s) | 23: accepted (0.1 s) | 24: accepted (0.1 s) | 25: accepted (0.1 s) | 26: accepted (0.1 s) | 27: accepted (0.1 s)
```

### Cell D evidence

```
1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-1, Reason: TLS is not configured, exposing traffic to pote... | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-2, Reason: TLS is not configured, exposing traffic to pote... | 11: accepted (0.1 s) | 12: accepted (0.1 s) | 13: accepted (0.1 s) | 14: accepted (0.1 s) | 15: accepted (0.1 s) | 16: accepted (0.1 s) | 17: accepted (0.1 s) | 18: accepted (0.1 s) | 19: accepted (0.1 s) | 20: accepted (0.1 s) | 21: accepted (0.1 s) | 22: accepted (0.1 s) | 23: accepted (0.1 s) | 24: accepted (0.1 s) | 25: accepted (0.1 s) | 26: accepted (0.1 s) | 27: accepted (0.1 s)
```

### Cell G evidence

```
1: accepted (0.1 s) | 1: accepted (0.1 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-1, Reason: TLS is not configured, exposing traffic to pote... | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s): SECURITY WARNING - Module: AAA, Command: tacacs server port49-2, Reason: TLS is not configured, exposing traffic to pote... | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s) | 13: accepted (0.1 s) | 14: accepted (0.1 s)
```

### Cell F evidence

```
1: accepted (6.2 s)
```
