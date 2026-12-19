# L98-backout: the reference AAA configuration on Catalyst 8000V 17.13.01a

Platform: cisco_iosxe. Image: Catalyst 8000V 17.13.01a. Transport: tcp. Measured 2026-12-18 by TestL98-backout.

- In short: cell XB, the whole IOS XE back-out, a proposal and not part of L98. 28 of 28 lines were accepted. The router no longer asks port49: the config names no server, group or list for it, after 60 s a port49 user with an unused token was refused over SSH, port49 recorded nothing for the router, and the capture shows no connection attempt from it to port 49, in the 60 s wait and the logins after it.
- This note measures one thing, cell XB: whether the reference AAA file can be taken off an IOS XE router again, line by line, and what each login can do after each block. It is a proposal, observed here, and not part of L98's result: no row of the register rests on it. The file is deploy/device-aaa/cisco_iosxe.cfg rendered by tests/deviceaaa; the router starts with no AAA (tests/lab/configs/l98-*-startup.cfg) and the config is never saved. The router is in the inventory except where the cell says otherwise. port49d listens on ALL interfaces of the lab machine in this test; it declines every source address that is not in its inventory, and the tokens are throwaway.
- Cell XB, the whole back-out for IOS XE, a proposal: before this test nobody had typed it on a router in this order. The router first takes the whole file in the new order. Then these 28 lines are typed, in 8 blocks, in the order that keeps a way in: command authorization first (the open session is then not asked about its commands), accounting, the enable line, the default exec and login lists changed to `local` (not removed, so there is never a moment without a list), the console block only after that (with `aaa new-model` on and no login list at all the console asks for nothing and is open at level 1), the group, the servers. `aaa new-model` stays: nobody has measured what `no aaa new-model` leaves. The first block is typed with the router out of the inventory, after the wait A2 makes, in a new break-glass session, because port49 refuses the break-glass session's configuration lines once the file is in; the published steps leave the router out until the last line, and putting it back is only for this cell's checks. A block whose lines port49 refuses with the router in the inventory is typed again the same way, and the row says so. After each block break-glass logs in again over SSH and on the console in the states port49d can be in; where it arrives at level 1, `enable` with the right secret is tried. A line the router refuses is recorded and the paste goes on. Lines that may want another form on a real router: `no privilege exec level 7 clear counters` and the long `no aaa accounting` lines. Every line: no aaa authorization commands 15 default group port49 local | no aaa authorization config-commands | no aaa authorization commands 7 default group port49 local | no aaa authorization commands 1 default group port49 local | no privilege exec level 7 clear counters | no aaa accounting commands 15 default start-stop group port49 | no aaa accounting commands 7 default start-stop group port49 | no aaa accounting commands 1 default start-stop group port49 | no aaa accounting exec default start-stop group port49 | no aaa authentication enable default group port49 | aaa authorization exec default local | aaa authentication login default local | no aaa authorization console | line con 0 |  no authorization commands 15 CONSOLE |  no authorization commands 7 CONSOLE |  no authorization commands 1 CONSOLE |  no authorization exec CONSOLE |  no login authentication CONSOLE | exit | no aaa authorization commands 15 CONSOLE local | no aaa authorization commands 7 CONSOLE local | no aaa authorization commands 1 CONSOLE local | no aaa authorization exec CONSOLE local | no aaa authentication login CONSOLE local | no aaa group server tacacs+ port49 | no tacacs server port49-1 | no tacacs server port49-2.
- Break-glass over SSH arrived at the privileged prompt; `enable` was not needed.
- Lab scaffolding on IOS XE: `no logging console`, pushed over SSH after the launcher reported "Startup complete" (it is not in the startup file, which would hold the launcher's console). It is not the shipped file.
- XB, after command authorization is off, the router taken out of the inventory: port49d was stopped and started again with the router taken out of the inventory; it was away 300ms and listening again at the end of that | port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 6 devices admitted
- XB, after command authorization is off: after port49d was restarted without the router, the harness waited 45s before the first login: a router that tried port49d just before may answer by itself for 30 to 39 s, and would leave this cell with no record to prove the inventory. That time was measured on IOS XE (L88); the same wait is used on every image, and EOS's own time is not measured.
- XB, after command authorization is off, the router put back for the checks: port49d was stopped and started again with the router in the inventory; it was away 300ms and listening again at the end of that | port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 7 devices admitted
- after command authorization is off, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after command authorization is off, port49d up, port49 user over SSH: the device's words (after command authorization is off, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after command authorization is off, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after command authorization is off, port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after command authorization is off, port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after command authorization is off, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after command authorization is off, port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after command authorization is off, port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after command authorization is off, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after command authorization is off, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after command authorization is off, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after command authorization is off, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after command authorization is off, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after command authorization is off, port49d answering ERROR, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after command authorization is off, port49d answering ERROR, level-1 account over SSH: the device's words (after command authorization is off, port49d answering ERROR, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after command authorization is off, port49d answering ERROR, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after accounting is off, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after accounting is off, port49d up, port49 user over SSH: the device's words (after accounting is off, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after accounting is off, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after accounting is off, port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after accounting is off, port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after accounting is off, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after accounting is off, port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after accounting is off, port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after accounting is off, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after accounting is off, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after accounting is off, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after accounting is off, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after accounting is off, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after accounting is off, port49d answering ERROR, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after accounting is off, port49d answering ERROR, level-1 account over SSH: the device's words (after accounting is off, port49d answering ERROR, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after accounting is off, port49d answering ERROR, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the enable line is off, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the enable line is off, port49d up, port49 user over SSH: the device's words (after the enable line is off, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the enable line is off, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the enable line is off, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the enable line is off, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line is off, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the enable line is off, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the enable line is off, port49d answering ERROR, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the enable line is off, port49d answering ERROR, level-1 account over SSH: the device's words (after the enable line is off, port49d answering ERROR, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the enable line is off, port49d answering ERROR, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default exec list is `local`, port49d up, port49 user over SSH: the device's words (the SSH error): none of ["xe1>" "xe1#"] appeared on the SSH CLI as alice01 within 1m0s; what it said was: % Authorization failed.
- after the default exec list is `local`, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default exec list is `local`, port49d up, port49 user over SSH: the device's words (after the default exec list is `local`, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default exec list is `local`, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default exec list is `local`, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default exec list is `local`, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the default exec list is `local`, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default exec list is `local`, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default exec list is `local`, port49d answering ERROR, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default exec list is `local`, port49d answering ERROR, level-1 account over SSH: the device's words (after the default exec list is `local`, port49d answering ERROR, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default exec list is `local`, port49d answering ERROR, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default login list is `local`, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default login list is `local`, port49d up, break-glass over SSH, `enable` with the right secret: the device's words (after the default login list is `local`, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default login list is `local`, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default login list is `local`, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default login list is `local`, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (after the default login list is `local`, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default login list is `local`, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the console block is off, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the console block is off, port49d up, break-glass over SSH, `enable` with the right secret: the device's words (after the console block is off, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the console block is off, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the console block is off, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the console block is off, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (after the console block is off, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the console block is off, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the group is off, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the group is off, port49d up, break-glass over SSH, `enable` with the right secret: the device's words (after the group is off, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the group is off, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the group is off, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the group is off, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (after the group is off, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the group is off, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the servers are off, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the servers are off, port49d up, break-glass over SSH, `enable` with the right secret: the device's words (after the servers are off, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the servers are off, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the servers are off, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the servers are off, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (after the servers are off, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the servers are off, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- at the end, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- at the end, port49d up, a port49 user with an unused token over SSH: the device's words (at the end, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- at the end, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- Cell XB, at the end: port49 recorded 0 decisions for the router in the 1m0s wait and the logins after port49d was back: 

Capture: `tests/lab/evidence/L98-backout-cisco_iosxe.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| XB | OBSERVED | A proposal (before this test nobody had typed this back-out on a router in this order), observed here and not part of L98's result: 28 of 28 lines were accepted. These blocks were typed with the router out of the inventory, in a new break-glass session, as an operator would (the router was put back for the checks): after command authorization is off. After each block break-glass logged in again: after command authorization is off: up: SSH refused, console in at level 15; stopped: SSH in at level 15, console in at level 15; error: SSH refused, console in at level 15 \| after accounting is off: up: SSH refused, console in at level 15; stopped: SSH in at level 15, console in at level 15; error: SSH refused, console in at level 15 \| after the enable line is off: up: SSH refused, console in at level 15; stopped: SSH in at level 15, console in at level 15; error: SSH refused, console in at level 15 \| after the default exec list is `local`: up: SSH refused, console in at level 15; stopped: SSH in at level 15, console in at level 15; error: SSH refused, console in at level 15 \| after the default login list is `local`: up: SSH in at level 15, console in at level 15; stopped: SSH in at level 15, console in at level 15 \| after the console block is off: up: SSH in at level 15, console in at level 1, `enable` in at level 15; stopped: SSH in at level 15, console in at level 1, `enable` in at level 15 \| after the group is off: up: SSH in at level 15, console in at level 1, `enable` in at level 15; stopped: SSH in at level 15, console in at level 1, `enable` in at level 15 \| after the servers are off: up: SSH in at level 15, console in at level 1, `enable` in at level 15; stopped: SSH in at level 15, console in at level 1, `enable` in at level 15. At the end the config still shows: privilege exec level 15 clear counters; privilege exec level 1 clear. At the end, with the router in the inventory and port49d up, after waiting for the router's own answers to stop: port49d up, break-glass over SSH, login: in at level 15; port49d up, a port49 user with an unused token over SSH, login: refused; port49d up, console, wrong password: refused (it asked for a user name and a password, and both were typed); port49d up, console, break-glass: in at level 1, it asked for a user name and a password, and both were typed; port49d up, console, break-glass, `enable` with the right secret: in at level 15; port49d up, console, `enable` with a wrong secret (session lowered with `disable`): refused (after asking for a password); port49d up, console, `enable` with the right secret: in at level 15. The router no longer asks port49: the config names no server, group or list for it, after 60 s a port49 user with an unused token was refused over SSH, port49 recorded nothing for the router, and the capture shows no connection attempt from it to port 49, in the 60 s wait and the logins after it. |

### Cell XB evidence

```
refused: after command authorization is off, port49d up, break-glass over SSH, login
refused: after command authorization is off, port49d up, level-1 account over SSH, login
in at level 15: after command authorization is off, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after command authorization is off, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after command authorization is off, port49d up, console, break-glass
in at level 15: after command authorization is off, port49d stopped, break-glass over SSH, login
refused (without asking for a password): after command authorization is off, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (without asking for a password): after command authorization is off, port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (without asking for a password): after command authorization is off, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after command authorization is off, port49d stopped, level-1 account over SSH, login
refused (without asking for a password): after command authorization is off, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (without asking for a password): after command authorization is off, port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (without asking for a password): after command authorization is off, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after command authorization is off, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after command authorization is off, port49d stopped, console, break-glass
refused: after command authorization is off, port49d answering ERROR, break-glass over SSH, login
refused: after command authorization is off, port49d answering ERROR, level-1 account over SSH, login
refused (it asked for a user name and a password, and both were typed): after command authorization is off, port49d answering ERROR, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after command authorization is off, port49d answering ERROR, console, break-glass
refused: after accounting is off, port49d up, break-glass over SSH, login
refused: after accounting is off, port49d up, level-1 account over SSH, login
in at level 15: after accounting is off, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after accounting is off, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after accounting is off, port49d up, console, break-glass
in at level 15: after accounting is off, port49d stopped, break-glass over SSH, login
refused (without asking for a password): after accounting is off, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (without asking for a password): after accounting is off, port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (without asking for a password): after accounting is off, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after accounting is off, port49d stopped, level-1 account over SSH, login
refused (without asking for a password): after accounting is off, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (without asking for a password): after accounting is off, port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (without asking for a password): after accounting is off, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after accounting is off, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after accounting is off, port49d stopped, console, break-glass
refused: after accounting is off, port49d answering ERROR, break-glass over SSH, login
refused: after accounting is off, port49d answering ERROR, level-1 account over SSH, login
refused (it asked for a user name and a password, and both were typed): after accounting is off, port49d answering ERROR, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after accounting is off, port49d answering ERROR, console, break-glass
refused: after the enable line is off, port49d up, break-glass over SSH, login
refused: after the enable line is off, port49d up, level-1 account over SSH, login
in at level 15: after the enable line is off, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the enable line is off, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the enable line is off, port49d up, console, break-glass
in at level 15: after the enable line is off, port49d stopped, break-glass over SSH, login
refused (after asking for a password): after the enable line is off, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (after asking for a password): after the enable line is off, port49d stopped, break-glass over SSH, `enable` with an empty secret
in at level 15: after the enable line is off, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the enable line is off, port49d stopped, level-1 account over SSH, login
refused (after asking for a password): after the enable line is off, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (after asking for a password): after the enable line is off, port49d stopped, level-1 account over SSH, `enable` with an empty secret
in at level 15: after the enable line is off, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the enable line is off, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the enable line is off, port49d stopped, console, break-glass
refused: after the enable line is off, port49d answering ERROR, break-glass over SSH, login
refused: after the enable line is off, port49d answering ERROR, level-1 account over SSH, login
refused (it asked for a user name and a password, and both were typed): after the enable line is off, port49d answering ERROR, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the enable line is off, port49d answering ERROR, console, break-glass
refused: after the default exec list is `local`, port49d up, break-glass over SSH, login
refused: after the default exec list is `local`, port49d up, level-1 account over SSH, login
unknown: after the default exec list is `local`, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the default exec list is `local`, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default exec list is `local`, port49d up, console, break-glass
in at level 15: after the default exec list is `local`, port49d stopped, break-glass over SSH, login
refused (after asking for a password): after the default exec list is `local`, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (after asking for a password): after the default exec list is `local`, port49d stopped, break-glass over SSH, `enable` with an empty secret
in at level 15: after the default exec list is `local`, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the default exec list is `local`, port49d stopped, level-1 account over SSH, login
refused (after asking for a password): after the default exec list is `local`, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (after asking for a password): after the default exec list is `local`, port49d stopped, level-1 account over SSH, `enable` with an empty secret
in at level 15: after the default exec list is `local`, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the default exec list is `local`, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default exec list is `local`, port49d stopped, console, break-glass
refused: after the default exec list is `local`, port49d answering ERROR, break-glass over SSH, login
refused: after the default exec list is `local`, port49d answering ERROR, level-1 account over SSH, login
refused (it asked for a user name and a password, and both were typed): after the default exec list is `local`, port49d answering ERROR, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default exec list is `local`, port49d answering ERROR, console, break-glass
in at level 15: after the default login list is `local`, port49d up, break-glass over SSH, login
in at level 15: after the default login list is `local`, port49d up, break-glass over SSH, `enable` with the right secret (session lowered with `disable`)
refused (it asked for a user name and a password, and both were typed): after the default login list is `local`, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default login list is `local`, port49d up, console, break-glass
in at level 15: after the default login list is `local`, port49d stopped, break-glass over SSH, login
in at level 15: after the default login list is `local`, port49d stopped, break-glass over SSH, `enable` with the right secret (session lowered with `disable`)
refused (it asked for a user name and a password, and both were typed): after the default login list is `local`, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default login list is `local`, port49d stopped, console, break-glass
in at level 15: after the console block is off, port49d up, break-glass over SSH, login
in at level 15: after the console block is off, port49d up, break-glass over SSH, `enable` with the right secret (session lowered with `disable`)
refused (it asked for a user name and a password, and both were typed): after the console block is off, port49d up, console, wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the console block is off, port49d up, console, break-glass
in at level 15: after the console block is off, port49d up, console, break-glass, `enable` with the right secret
in at level 15: after the console block is off, port49d stopped, break-glass over SSH, login
in at level 15: after the console block is off, port49d stopped, break-glass over SSH, `enable` with the right secret (session lowered with `disable`)
refused (it asked for a user name and a password, and both were typed): after the console block is off, port49d stopped, console, wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the console block is off, port49d stopped, console, break-glass
in at level 15: after the console block is off, port49d stopped, console, break-glass, `enable` with the right secret
in at level 15: after the group is off, port49d up, break-glass over SSH, login
in at level 15: after the group is off, port49d up, break-glass over SSH, `enable` with the right secret (session lowered with `disable`)
refused (it asked for a user name and a password, and both were typed): after the group is off, port49d up, console, wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the group is off, port49d up, console, break-glass
in at level 15: after the group is off, port49d up, console, break-glass, `enable` with the right secret
in at level 15: after the group is off, port49d stopped, break-glass over SSH, login
in at level 15: after the group is off, port49d stopped, break-glass over SSH, `enable` with the right secret (session lowered with `disable`)
refused (it asked for a user name and a password, and both were typed): after the group is off, port49d stopped, console, wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the group is off, port49d stopped, console, break-glass
in at level 15: after the group is off, port49d stopped, console, break-glass, `enable` with the right secret
in at level 15: after the servers are off, port49d up, break-glass over SSH, login
in at level 15: after the servers are off, port49d up, break-glass over SSH, `enable` with the right secret (session lowered with `disable`)
refused (it asked for a user name and a password, and both were typed): after the servers are off, port49d up, console, wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the servers are off, port49d up, console, break-glass
in at level 15: after the servers are off, port49d up, console, break-glass, `enable` with the right secret
in at level 15: after the servers are off, port49d stopped, break-glass over SSH, login
in at level 15: after the servers are off, port49d stopped, break-glass over SSH, `enable` with the right secret (session lowered with `disable`)
refused (it asked for a user name and a password, and both were typed): after the servers are off, port49d stopped, console, wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the servers are off, port49d stopped, console, break-glass
in at level 15: after the servers are off, port49d stopped, console, break-glass, `enable` with the right secret
in at level 15: at the end, port49d up, break-glass over SSH, login
refused: at the end, port49d up, a port49 user with an unused token over SSH, login
refused (it asked for a user name and a password, and both were typed): at the end, port49d up, console, wrong password
in at level 1, it asked for a user name and a password, and both were typed: at the end, port49d up, console, break-glass
in at level 15: at the end, port49d up, console, break-glass, `enable` with the right secret
refused (after asking for a password): at the end, port49d up, console, `enable` with a wrong secret (session lowered with `disable`)
in at level 15: at the end, port49d up, console, `enable` with the right secret
1: `no aaa authorization commands 15 default group port49 local`: accepted: (no words) [port49: unvalidated deny unadmitted_source]
2: `no aaa authorization config-commands`: accepted: (no words) [port49: unvalidated deny unadmitted_source]
3: `no aaa authorization commands 7 default group port49 local`: accepted: (no words)
4: `no aaa authorization commands 1 default group port49 local`: accepted: (no words) [port49: unvalidated deny unadmitted_source]
5: `no privilege exec level 7 clear counters`: accepted: (no words)
6: `no aaa accounting commands 15 default start-stop group port49`: accepted: (no words)
7: `no aaa accounting commands 7 default start-stop group port49`: accepted: (no words)
8: `no aaa accounting commands 1 default start-stop group port49`: accepted: (no words)
9: `no aaa accounting exec default start-stop group port49`: accepted: (no words)
10: `no aaa authentication enable default group port49`: accepted: (no words)
11: `aaa authorization exec default local`: accepted: (no words)
12: `aaa authentication login default local`: accepted: (no words)
13: `no aaa authorization console`: accepted: (no words)
14: `line con 0`: accepted: (no words)
15: `no authorization commands 15 CONSOLE`: accepted: (no words)
16: `no authorization commands 7 CONSOLE`: accepted: (no words)
17: `no authorization commands 1 CONSOLE`: accepted: (no words)
18: `no authorization exec CONSOLE`: accepted: (no words)
19: `no login authentication CONSOLE`: accepted: (no words)
20: `exit`: accepted: (no words)
21: `no aaa authorization commands 15 CONSOLE local`: accepted: (no words)
22: `no aaa authorization commands 7 CONSOLE local`: accepted: (no words)
23: `no aaa authorization commands 1 CONSOLE local`: accepted: (no words)
24: `no aaa authorization exec CONSOLE local`: accepted: (no words)
25: `no aaa authentication login CONSOLE local`: accepted: (no words)
26: `no aaa group server tacacs+ port49`: accepted: (no words)
27: `no tacacs server port49-1`: accepted: (no words)
28: `no tacacs server port49-2`: accepted: (no words)
```
