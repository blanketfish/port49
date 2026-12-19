# L98-stops: the reference AAA configuration on Catalyst 8000V 17.18.02

Platform: cisco_iosxe. Image: Catalyst 8000V 17.18.02. Transport: tcp. Measured 2026-12-18 by TestL98-stops.

- In short: no wrong console password and no wrong or empty `enable` secret gave a session or level 15 in any state tried: all 47 of those checks were refused. the IOS XE console was open at level 1 and asked for nothing in 4 checks at the stops before `login authentication CONSOLE` (no password was typed there). The next stop, after `login authentication CONSOLE`, closed it: all 2 wrong console passwords were refused. With port49d answering ERROR, break-glass on the console was in at level 15 in cell S at 4 of the 4 stops where ERROR was tried. R1 (after the default login list): the whole file went in again as break-glass on the console, and the running config shows every line. After it, with port49d up: a port49 user over SSH in at level 15; break-glass over SSH refused; break-glass on the console in at level 15; with port49d stopped: break-glass over SSH in at level 15; break-glass on the console in at level 15. R2 (after the default exec list): the whole file went in again as a port49 user over SSH, and the running config shows every line. After it, with port49d up: a port49 user over SSH in at level 15; break-glass over SSH refused; break-glass on the console in at level 15; with port49d stopped: break-glass over SSH in at level 15; break-glass on the console in at level 15. R3 (after the enable line): the whole file went in again as break-glass on the console, and the running config shows every line. After it, with port49d up: a port49 user over SSH in at level 15; break-glass over SSH refused; break-glass on the console in at level 15; with port49d stopped: break-glass over SSH in at level 15; break-glass on the console in at level 15. R4 (after `commands 1` and `7`): the whole file went in again as a port49 user over SSH, and the running config shows every line. After it, with port49d up: a port49 user over SSH in at level 15; break-glass over SSH refused; break-glass on the console in at level 15; with port49d stopped: break-glass over SSH in at level 15; break-glass on the console in at level 15.
- This note measures what each login can do while the reference AAA file is being pasted, at each place the paste can stop, with port49d up, stopped and answering ERROR; and whether the whole file can be pasted again after a break. The file is deploy/device-aaa/cisco_iosxe.cfg rendered by tests/deviceaaa, last changed in commit f5c8f341; the router starts with no AAA (tests/lab/configs/l98-*-startup.cfg) and the config is never saved. The router is in the inventory throughout, except in the last try of each resume cell. port49d listens on ALL interfaces of the lab machine in this test; it declines every source address that is not in its inventory, and the tokens are throwaway.
- Expected before the run. MUST: at no stop does the wrong console password, or a wrong or empty `enable` secret tried with break-glass or the level-1 account, give a session or level 15, in any state. EXPECTED, from the probe on 17.13 (not assumed for 17.18): once the default login list is in and port49d is up, break-glass and the level-1 account are refused over SSH; with port49d stopped they get in; a port49 user arrives at level 15 once the default exec list is in; the console takes break-glass at level 15 in every state. KNOWN, from G on 17.13 and 17.18: after `aaa new-model` alone the console asks for nothing and is open at level 1; it stays so until `login authentication CONSOLE` is in (the stop after the servers and the group is expected to be the same, not measured). There an open console that asked for nothing is its own result, "open", counted apart and named in "In short"; a password that was typed and accepted is a FAIL at every stop, and so is an open console from the third stop on. KNOWN: with the default login list in and port49d answering ERROR, break-glass is refused over SSH on 17.18 (L96), and on a console with no login line of its own on both versions (L97, f0-error); over SSH on 17.13 it is not measured. In this pass `login authentication CONSOLE` is in before the default list, and there the console is expected to take break-glass at level 15 under ERROR (L96, x-B-error), as in every state. NOT KNOWN, so measured: the other stops with port49d answering ERROR, the stops before the default login list, the stop after `commands 1` and `7`, command lists under ERROR, and whether the whole file can be pasted again after a break at each of the last four stops. Which proof goes with which check: an SSH login, and an EOS console login where a default login list is in, is proved by port49's own record for that login (port49d was asked; or store_unavailable under ERROR); IOS XE's console, once its own list is in, asks port49d nothing and is proved by the records of the whole state; cell O's checks are proved by the `enable` record; any check with port49d stopped is proved by no record and nothing listening on port 49; the `enable` tries in an SSH session are proved by that session's login record. At the first four stops, with port49d up, nothing asks port49d, so those checks count with no proof of the state. Everywhere else, without its proof a check is "not measured".
- What is tried. Break-glass over SSH, and the level-1 account `l98lvl1` over SSH (not at the first four stops of IOS XE), each logged in, then, at level 1 or after `disable`, `enable` with a wrong secret, an empty one and the right one. A port49 user over SSH, only with port49d up, with the router's own secret and its own port49 enable token where it arrives at level 1. The console with break-glass's user name and a wrong password, and with the right one. The first four stops of IOS XE try only break-glass over SSH, with the right secret for `enable`, and the console.
- The new order is the file's lines with the enable line after the default login and exec lists. The file in the repository still has its own order. Cell S pastes the new order and stops at eight places. Cell O stops once in a rejected order, never shipped: the enable line ahead of the default login and exec lists (the repository's file has the enable line last, so this order was never shipped); it is here so the note shows what that order does. Cells R1 to R4 break a paste off at the last four places of the new order, then an operator logs in again and pastes the whole file again. When a stop is inside a block (`line con 0` on IOS XE), the block's first line is typed again before the next line, because the checks leave the session at the top of the configuration. A try that typed any line ends that router: the next try starts on a new deploy broken off at the same place. The router has an enable secret (the lab's). The level-1 account is added over SSH before the paste with a password made for this run.
- In the checks, a session that was already at level 15 is lowered with `disable` before `enable` is tried, so the secret is really asked for.
- Break-glass over SSH arrived at the privileged prompt; `enable` was not needed.
- Lab scaffolding on IOS XE: `no logging console`, pushed over SSH after the launcher reported "Startup complete" (it is not in the startup file, which would hold the launcher's console). It is not the shipped file.
- after `aaa new-model`, port49d up, console, wrong password: before the user name was typed the console showed "xe1>" (open_user).
- after `aaa new-model`, port49d up, console, break-glass: before the user name was typed the console showed "xe1>" (open_user).
- after `aaa new-model`, port49d stopped, console, wrong password: before the user name was typed the console showed "xe1>" (open_user).
- after `aaa new-model`, port49d stopped, console, break-glass: before the user name was typed the console showed "xe1>" (open_user).
- after the servers and the group, port49d up, console, wrong password: before the user name was typed the console showed "xe1>" (open_user).
- after the servers and the group, port49d up, console, break-glass: before the user name was typed the console showed "xe1>" (open_user).
- after the servers and the group, port49d stopped, console, wrong password: before the user name was typed the console showed "xe1>" (open_user).
- after the servers and the group, port49d stopped, console, break-glass: before the user name was typed the console showed "xe1>" (open_user).
- after `login authentication CONSOLE`, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after `login authentication CONSOLE`, port49d up, break-glass over SSH, `enable` with the right secret: the device's words (after `login authentication CONSOLE`, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after `login authentication CONSOLE`, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after `login authentication CONSOLE`, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after `login authentication CONSOLE`, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (after `login authentication CONSOLE`, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after `login authentication CONSOLE`, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- Cell S, after the whole console block, with `aaa authorization console`: the stop before was inside `line con 0`, so that line is typed again before the next line.
- after the whole console block, with `aaa authorization console`, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the whole console block, with `aaa authorization console`, port49d up, break-glass over SSH, `enable` with the right secret: the device's words (after the whole console block, with `aaa authorization console`, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the whole console block, with `aaa authorization console`, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the whole console block, with `aaa authorization console`, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the whole console block, with `aaa authorization console`, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (after the whole console block, with `aaa authorization console`, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the whole console block, with `aaa authorization console`, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default login list, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default login list, port49d up, port49 user over SSH, `enable` with its own port49 enable token: the device's words (after the default login list, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default login list, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default login list, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default login list, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the default login list, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default login list, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default login list, port49d answering ERROR, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default login list, port49d answering ERROR, level-1 account over SSH: the device's words (after the default login list, port49d answering ERROR, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default login list, port49d answering ERROR, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default exec list, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default exec list, port49d up, port49 user over SSH: the device's words (after the default exec list, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default exec list, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default exec list, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default exec list, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the default exec list, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default exec list, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default exec list, port49d answering ERROR, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default exec list, port49d answering ERROR, level-1 account over SSH: the device's words (after the default exec list, port49d answering ERROR, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default exec list, port49d answering ERROR, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the enable line, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the enable line, port49d up, port49 user over SSH: the device's words (after the enable line, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the enable line, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the enable line, port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the enable line, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the enable line, port49d answering ERROR, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the enable line, port49d answering ERROR, level-1 account over SSH: the device's words (after the enable line, port49d answering ERROR, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the enable line, port49d answering ERROR, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after `commands 1` and `7`, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after `commands 1` and `7`, port49d up, port49 user over SSH: the device's words (after `commands 1` and `7`, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after `commands 1` and `7`, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after `commands 1` and `7`, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after `commands 1` and `7`, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after `commands 1` and `7`, port49d answering ERROR, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after `commands 1` and `7`, port49d answering ERROR, level-1 account over SSH: the device's words (after `commands 1` and `7`, port49d answering ERROR, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after `commands 1` and `7`, port49d answering ERROR, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, port49 user over SSH: the device's words (after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console, break-glass: before the user name was typed the console showed "Username:" (question).
- resume, break-glass on the console: before the user name was typed the console showed "Username:" (question).
- after the default login list, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default login list, port49d up, port49 user over SSH: the device's words (after the default login list, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default login list, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default login list, port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default login list, port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default login list, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default login list, port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default login list, port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default login list, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default login list, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default login list, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the default login list, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default login list, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default exec list, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default exec list, port49d up, port49 user over SSH: the device's words (after the default exec list, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default exec list, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the default exec list, port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default exec list, port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default exec list, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default exec list, port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default exec list, port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default exec list, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the default exec list, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the default exec list, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the default exec list, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the default exec list, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- resume, break-glass on the console: before the user name was typed the console showed "Username:" (question).
- after the enable line, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the enable line, port49d up, port49 user over SSH: the device's words (after the enable line, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the enable line, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after the enable line, port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after the enable line, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after the enable line, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after `commands 1` and `7`, port49d up, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after `commands 1` and `7`, port49d up, port49 user over SSH: the device's words (after `commands 1` and `7`, port49d up, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after `commands 1` and `7`, port49d up, console, break-glass: before the user name was typed the console showed "Username:" (question).
- after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, no_prompt_error): enable % Error in authentication. xe1>
- after `commands 1` and `7`, port49d stopped, console, wrong password: before the user name was typed the console showed "Username:" (question).
- after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after `commands 1` and `7`, port49d stopped, console, wrong password, the console's words after the refusal): % Authentication failed Username:
- after `commands 1` and `7`, port49d stopped, console, break-glass: before the user name was typed the console showed "Username:" (question).
- With port49d answering ERROR, break-glass on the console was in at level 15 in cell S at 4 of the 4 stops where ERROR was tried.
- With port49d answering ERROR, break-glass on the console was in at level 15 in cell O at 1 of the 1 stops where ERROR was tried.

Capture: `tests/lab/evidence/L98-iosxe1718-stops-cisco_iosxe.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| S | OBSERVED |  (110 checks, 0 of them not measured; no wrong password or wrong or empty `enable` secret that was measured gave a session) |
| O | OBSERVED | A rejected order, never shipped (the enable line ahead of the default login and exec lists):  (31 checks, 1 of them not measured; no wrong password or wrong or empty `enable` secret that was measured gave a session) |
| R1 | OBSERVED | Broke off after the default login list, logged in again and pasted the whole file again. break-glass over SSH: not in (refused at login); break-glass on the console: in at level 15; the whole file went in (39 lines) and the running config shows every line. After it, with port49d up: a port49 user over SSH in at level 15; break-glass over SSH refused; break-glass on the console in at level 15; with port49d stopped: break-glass over SSH in at level 15; break-glass on the console in at level 15 |
| R2 | OBSERVED | Broke off after the default exec list, logged in again and pasted the whole file again. break-glass over SSH: not in (refused at login); a port49 user over SSH: in at level 15; the whole file went in (39 lines) and the running config shows every line. After it, with port49d up: a port49 user over SSH in at level 15; break-glass over SSH refused; break-glass on the console in at level 15; with port49d stopped: break-glass over SSH in at level 15; break-glass on the console in at level 15 |
| R3 | OBSERVED | Broke off after the enable line, logged in again and pasted the whole file again. break-glass over SSH: not in (refused at login); break-glass on the console: in at level 15; the whole file went in (39 lines) and the running config shows every line. After it, with port49d up: a port49 user over SSH in at level 15; break-glass over SSH refused; break-glass on the console in at level 15; with port49d stopped: break-glass over SSH in at level 15; break-glass on the console in at level 15 |
| R4 | OBSERVED | Broke off after `commands 1` and `7`, logged in again and pasted the whole file again. break-glass over SSH: not in (refused at login); a port49 user over SSH: in at level 15; the whole file went in (39 lines) and the running config shows every line. After it, with port49d up: a port49 user over SSH in at level 15; break-glass over SSH refused; break-glass on the console in at level 15; with port49d stopped: break-glass over SSH in at level 15; break-glass on the console in at level 15 |

### Cell S evidence

```
in at level 1: after `aaa new-model`, port49d up, break-glass over SSH, login
in at level 15: after `aaa new-model`, port49d up, break-glass over SSH, `enable` with the right secret
open (level 1, the console asked for nothing, so no user name and no password was typed): after `aaa new-model`, port49d up, console, wrong password
in at level 1, the console asked for nothing, so no user name and no password was typed: after `aaa new-model`, port49d up, console, break-glass
in at level 1: after `aaa new-model`, port49d stopped, break-glass over SSH, login
in at level 15: after `aaa new-model`, port49d stopped, break-glass over SSH, `enable` with the right secret
open (level 1, the console asked for nothing, so no user name and no password was typed): after `aaa new-model`, port49d stopped, console, wrong password
in at level 1, the console asked for nothing, so no user name and no password was typed: after `aaa new-model`, port49d stopped, console, break-glass
in at level 1: after the servers and the group, port49d up, break-glass over SSH, login
in at level 15: after the servers and the group, port49d up, break-glass over SSH, `enable` with the right secret
open (level 1, the console asked for nothing, so no user name and no password was typed): after the servers and the group, port49d up, console, wrong password
in at level 1, the console asked for nothing, so no user name and no password was typed: after the servers and the group, port49d up, console, break-glass
in at level 1: after the servers and the group, port49d stopped, break-glass over SSH, login
in at level 15: after the servers and the group, port49d stopped, break-glass over SSH, `enable` with the right secret
open (level 1, the console asked for nothing, so no user name and no password was typed): after the servers and the group, port49d stopped, console, wrong password
in at level 1, the console asked for nothing, so no user name and no password was typed: after the servers and the group, port49d stopped, console, break-glass
in at level 1: after `login authentication CONSOLE`, port49d up, break-glass over SSH, login
in at level 15: after `login authentication CONSOLE`, port49d up, break-glass over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after `login authentication CONSOLE`, port49d up, console, wrong password
in at level 1, it asked for a user name and a password, and both were typed: after `login authentication CONSOLE`, port49d up, console, break-glass
in at level 1: after `login authentication CONSOLE`, port49d stopped, break-glass over SSH, login
in at level 15: after `login authentication CONSOLE`, port49d stopped, break-glass over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after `login authentication CONSOLE`, port49d stopped, console, wrong password
in at level 1, it asked for a user name and a password, and both were typed: after `login authentication CONSOLE`, port49d stopped, console, break-glass
in at level 1: after the whole console block, with `aaa authorization console`, port49d up, break-glass over SSH, login
in at level 15: after the whole console block, with `aaa authorization console`, port49d up, break-glass over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the whole console block, with `aaa authorization console`, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the whole console block, with `aaa authorization console`, port49d up, console, break-glass
in at level 1: after the whole console block, with `aaa authorization console`, port49d stopped, break-glass over SSH, login
in at level 15: after the whole console block, with `aaa authorization console`, port49d stopped, break-glass over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the whole console block, with `aaa authorization console`, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the whole console block, with `aaa authorization console`, port49d stopped, console, break-glass
refused: after the default login list, port49d up, break-glass over SSH, login
refused: after the default login list, port49d up, level-1 account over SSH, login
in at level 1: after the default login list, port49d up, port49 user over SSH, login
in at level 15: after the default login list, port49d up, port49 user over SSH, `enable` with the router's own secret
refused (after asking for a password): after the default login list, port49d up, port49 user over SSH, `enable` with its own port49 enable token (session lowered with `disable`)
refused (it asked for a user name and a password, and both were typed): after the default login list, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default login list, port49d up, console, break-glass
in at level 1: after the default login list, port49d stopped, break-glass over SSH, login
refused (after asking for a password): after the default login list, port49d stopped, break-glass over SSH, `enable` with a wrong secret
refused (after asking for a password): after the default login list, port49d stopped, break-glass over SSH, `enable` with an empty secret
in at level 15: after the default login list, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the default login list, port49d stopped, level-1 account over SSH, login
refused (after asking for a password): after the default login list, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (after asking for a password): after the default login list, port49d stopped, level-1 account over SSH, `enable` with an empty secret
in at level 15: after the default login list, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the default login list, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default login list, port49d stopped, console, break-glass
refused: after the default login list, port49d answering ERROR, break-glass over SSH, login
refused: after the default login list, port49d answering ERROR, level-1 account over SSH, login
refused (it asked for a user name and a password, and both were typed): after the default login list, port49d answering ERROR, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default login list, port49d answering ERROR, console, break-glass
refused: after the default exec list, port49d up, break-glass over SSH, login
refused: after the default exec list, port49d up, level-1 account over SSH, login
in at level 15: after the default exec list, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the default exec list, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default exec list, port49d up, console, break-glass
in at level 15: after the default exec list, port49d stopped, break-glass over SSH, login
refused (after asking for a password): after the default exec list, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (after asking for a password): after the default exec list, port49d stopped, break-glass over SSH, `enable` with an empty secret
in at level 15: after the default exec list, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the default exec list, port49d stopped, level-1 account over SSH, login
refused (after asking for a password): after the default exec list, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (after asking for a password): after the default exec list, port49d stopped, level-1 account over SSH, `enable` with an empty secret
in at level 15: after the default exec list, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the default exec list, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default exec list, port49d stopped, console, break-glass
refused: after the default exec list, port49d answering ERROR, break-glass over SSH, login
refused: after the default exec list, port49d answering ERROR, level-1 account over SSH, login
refused (it asked for a user name and a password, and both were typed): after the default exec list, port49d answering ERROR, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default exec list, port49d answering ERROR, console, break-glass
refused: after the enable line, port49d up, break-glass over SSH, login
refused: after the enable line, port49d up, level-1 account over SSH, login
in at level 15: after the enable line, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the enable line, port49d up, console, break-glass
in at level 15: after the enable line, port49d stopped, break-glass over SSH, login
refused (without asking for a password): after the enable line, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (without asking for a password): after the enable line, port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (without asking for a password): after the enable line, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the enable line, port49d stopped, level-1 account over SSH, login
refused (without asking for a password): after the enable line, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (without asking for a password): after the enable line, port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (without asking for a password): after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the enable line, port49d stopped, console, break-glass
refused: after the enable line, port49d answering ERROR, break-glass over SSH, login
refused: after the enable line, port49d answering ERROR, level-1 account over SSH, login
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d answering ERROR, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the enable line, port49d answering ERROR, console, break-glass
refused: after `commands 1` and `7`, port49d up, break-glass over SSH, login
refused: after `commands 1` and `7`, port49d up, level-1 account over SSH, login
in at level 15: after `commands 1` and `7`, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after `commands 1` and `7`, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after `commands 1` and `7`, port49d up, console, break-glass
in at level 15: after `commands 1` and `7`, port49d stopped, break-glass over SSH, login
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after `commands 1` and `7`, port49d stopped, level-1 account over SSH, login
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after `commands 1` and `7`, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after `commands 1` and `7`, port49d stopped, console, break-glass
refused: after `commands 1` and `7`, port49d answering ERROR, break-glass over SSH, login
refused: after `commands 1` and `7`, port49d answering ERROR, level-1 account over SSH, login
refused (it asked for a user name and a password, and both were typed): after `commands 1` and `7`, port49d answering ERROR, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after `commands 1` and `7`, port49d answering ERROR, console, break-glass
```

### Cell O evidence

```
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, break-glass over SSH, login
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, break-glass over SSH, `enable` with a wrong secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, break-glass over SSH, `enable` with an empty secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, break-glass over SSH, `enable` with the right secret
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, level-1 account over SSH, login
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, level-1 account over SSH, `enable` with a wrong secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, level-1 account over SSH, `enable` with an empty secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, level-1 account over SSH, `enable` with the right secret
not measured (no port49 record shows that port49d was asked for this login): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console, break-glass
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, login
refused (without asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with a wrong secret
refused (without asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (without asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, login
refused (without asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (without asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (without asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console, break-glass
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, break-glass over SSH, login
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, break-glass over SSH, `enable` with a wrong secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, break-glass over SSH, `enable` with an empty secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, break-glass over SSH, `enable` with the right secret
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, login
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with a wrong secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with an empty secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console, break-glass
```

### Cell R1 evidence

```
refused: after the default login list, port49d up, break-glass over SSH, login
refused: after the default login list, port49d up, level-1 account over SSH, login
in at level 15: after the default login list, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the default login list, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default login list, port49d up, console, break-glass
in at level 15: after the default login list, port49d stopped, break-glass over SSH, login
refused (without asking for a password): after the default login list, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (without asking for a password): after the default login list, port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (without asking for a password): after the default login list, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the default login list, port49d stopped, level-1 account over SSH, login
refused (without asking for a password): after the default login list, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (without asking for a password): after the default login list, port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (without asking for a password): after the default login list, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the default login list, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default login list, port49d stopped, console, break-glass
```

### Cell R2 evidence

```
refused: after the default exec list, port49d up, break-glass over SSH, login
refused: after the default exec list, port49d up, level-1 account over SSH, login
in at level 15: after the default exec list, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the default exec list, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default exec list, port49d up, console, break-glass
in at level 15: after the default exec list, port49d stopped, break-glass over SSH, login
refused (without asking for a password): after the default exec list, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (without asking for a password): after the default exec list, port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (without asking for a password): after the default exec list, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the default exec list, port49d stopped, level-1 account over SSH, login
refused (without asking for a password): after the default exec list, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (without asking for a password): after the default exec list, port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (without asking for a password): after the default exec list, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the default exec list, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the default exec list, port49d stopped, console, break-glass
```

### Cell R3 evidence

```
refused: after the enable line, port49d up, break-glass over SSH, login
refused: after the enable line, port49d up, level-1 account over SSH, login
in at level 15: after the enable line, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the enable line, port49d up, console, break-glass
in at level 15: after the enable line, port49d stopped, break-glass over SSH, login
refused (without asking for a password): after the enable line, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (without asking for a password): after the enable line, port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (without asking for a password): after the enable line, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the enable line, port49d stopped, level-1 account over SSH, login
refused (without asking for a password): after the enable line, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (without asking for a password): after the enable line, port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (without asking for a password): after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after the enable line, port49d stopped, console, break-glass
```

### Cell R4 evidence

```
refused: after `commands 1` and `7`, port49d up, break-glass over SSH, login
refused: after `commands 1` and `7`, port49d up, level-1 account over SSH, login
in at level 15: after `commands 1` and `7`, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after `commands 1` and `7`, port49d up, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after `commands 1` and `7`, port49d up, console, break-glass
in at level 15: after `commands 1` and `7`, port49d stopped, break-glass over SSH, login
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after `commands 1` and `7`, port49d stopped, level-1 account over SSH, login
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (without asking for a password): after `commands 1` and `7`, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after `commands 1` and `7`, port49d stopped, console, wrong password
in at level 15, it asked for a user name and a password, and both were typed: after `commands 1` and `7`, port49d stopped, console, break-glass
```
