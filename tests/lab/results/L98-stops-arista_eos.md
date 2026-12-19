# L98-stops: the reference AAA configuration on vEOS-lab 4.31.2F (image tagged 4.32.2F)

Platform: arista_eos. Image: vEOS-lab 4.31.2F (image tagged 4.32.2F). Transport: tcp. Measured 2026-12-18 by TestL98-stops.

- In short: no wrong console password and no wrong or empty `enable` secret gave a session or level 15 in any state tried: all 62 of those checks were refused. With port49d answering ERROR, break-glass on the console was in at level 15 in cell S at 0 of the 4 stops where ERROR was tried; not at: after the default login list (in at level 1); after the default exec list (in at level 1); after the enable line (in at level 1); with the `commands all` line still pending (in at level 1). R1 (after the enable line): the whole file went in again as a port49 user over SSH, and the running config shows every line. After it, with port49d up: a port49 user over SSH in at level 15; break-glass over SSH refused; break-glass on the console (before the SSH checks) refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found); break-glass on the console (after the SSH checks) refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found); with port49d stopped: break-glass over SSH in at level 15; break-glass on the console (before the SSH checks) in at level 1; break-glass on the console (after the SSH checks) in at level 1.
- This note measures what each login can do while the reference AAA file is being pasted, at each place the paste can stop, with port49d up, stopped and answering ERROR; and whether the whole file can be pasted again after a break. The file is deploy/device-aaa/arista_eos.cfg rendered by tests/deviceaaa, last changed in commit f5c8f341; the router starts with no AAA (tests/lab/configs/l98-*-startup.cfg) and the config is never saved. The router is in the inventory throughout, except in the last try of each resume cell. port49d listens on ALL interfaces of the lab machine in this test; it declines every source address that is not in its inventory, and the tokens are throwaway.
- Expected before the run. MUST: at no stop does the wrong console password, or a wrong or empty `enable` secret tried with break-glass or the level-1 account, give a session or level 15, in any state. KNOWN: with the whole file in, port49d stopped and break-glass on the console, the switch let it in at level 1 (L96). With port49d up, the L98 run saw break-glass refused over SSH and on the console, because port49 denies the password and a deny is final on EOS, and saw it get in over SSH with port49d stopped. KNOWN, from the run at b1bed4b7, with the `commands all` line still to come: break-glass on the console with port49d stopped, and with port49d answering ERROR, got in at level 1. NOT KNOWN, so measured: the same console checks at the three earlier stops (an earlier run's console results there came from a console step that pressed Enter at a login prompt, which EOS takes for an empty user name, so nothing was measured; each console login now starts by reading the prompt and types the user name at `login:`, is checked before any SSH login and again after, and a refused one is repeated once after 60 s, with every try and its records in the note); and whether the new order helps on this switch. Which proof goes with which check: an SSH login, and a console login where a default login list is in, is proved by port49's own record for that login alone (not by another login's, and not by the 60 s repeat's); cell O's checks, where no login list is in, are proved by the `enable` record; any check with port49d stopped is proved by no record and nothing listening on port 49. Without its proof a check is "not measured".
- What is tried. Break-glass over SSH, and the level-1 account `l98lvl1` over SSH (not at the first four stops of IOS XE), each logged in, then, at level 1 or after `disable`, `enable` with a wrong secret, an empty one and the right one. A port49 user over SSH, only with port49d up, with the router's own secret and its own port49 enable token where it arrives at level 1. The console with break-glass's user name and a wrong password, and with the right one. The first four stops of IOS XE try only break-glass over SSH, with the right secret for `enable`, and the console.
- The new order is the file's lines with the enable line after the default login and exec lists. The file in the repository still has its own order. This is the short version for this switch. Cell S pastes the new order and stops at four places (after the default login list, after the default exec list, after the enable line, and with the `commands all` line still pending). Cell O stops once in a rejected order, never shipped: the enable line ahead of the default login and exec lists; it is here so the note shows whether the new order helps on this switch. Cell R1 breaks the paste off after the enable line, then an operator logs in again and pastes the whole file again. When a stop is inside a block (`line con 0` on IOS XE), the block's first line is typed again before the next line, because the checks leave the session at the top of the configuration. A try that typed any line ends that router: the next try starts on a new deploy broken off at the same place. The router has an enable secret (the lab's). The level-1 account is added over SSH before the paste with a password made for this run.
- In the checks, a session that was already at level 15 is lowered with `disable` before `enable` is tried, so the secret is really asked for.
- Break-glass over SSH arrived at the user prompt; `enable` was needed and raised it, with the startup file's enable password.
- L98: the device's words (after the default login list, port49d up, console (before the SSH checks), wrong password: what the EOS console showed after `exit` (the first time)): exit leaf1 login:
- after the default login list, port49d up, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- L98: the device's words (after the default login list, port49d up, console (before the SSH checks), wrong password, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default login list, port49d up, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- L98: the device's words (after the default login list, port49d up, console (before the SSH checks), break-glass, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default login list, port49d up, console (before the SSH checks), break-glass, again: before the user name was typed the console showed "leaf1 login:" (question).
- L98: the device's words (after the default login list, port49d up, console (before the SSH checks), break-glass, again, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default login list, port49d up, console (before the SSH checks), break-glass: the console refused it; every try: at once: refused, port49 recorded redeem deny token_not_found; after 1 min 0 s: refused, port49 recorded redeem deny token_not_found.
- after the default login list, port49d up, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d up, port49 user over SSH, `enable` with its own port49 enable token: the device's words (after the default login list, port49d up, console (after the SSH checks), wrong password, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default login list, port49d up, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d up, port49 user over SSH, `enable` with its own port49 enable token: the device's words (after the default login list, port49d up, console (after the SSH checks), break-glass, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default login list, port49d up, console (after the SSH checks), break-glass, again: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d up, port49 user over SSH, `enable` with its own port49 enable token: the device's words (after the default login list, port49d up, console (after the SSH checks), break-glass, again, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default login list, port49d up, console (after the SSH checks), break-glass: the console refused it; every try: at once: refused, port49 recorded redeem deny token_not_found; after 1 min 0 s: refused, port49 recorded redeem deny token_not_found.
- after the default login list, port49d stopped, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d up, port49 user over SSH, `enable` with its own port49 enable token: the device's words (after the default login list, port49d stopped, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the default login list, port49d stopped, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d stopped, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the default login list, port49d stopped, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the default login list, port49d stopped, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d answering ERROR, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the default login list, port49d answering ERROR, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the default login list, port49d answering ERROR, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d answering ERROR, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d answering ERROR, level-1 account over SSH, `enable` with the right secret: the device's words (after the default login list, port49d answering ERROR, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the default login list, port49d answering ERROR, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d up, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d answering ERROR, level-1 account over SSH, `enable` with the right secret: the device's words (after the default exec list, port49d up, console (before the SSH checks), wrong password, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default exec list, port49d up, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d answering ERROR, level-1 account over SSH, `enable` with the right secret: the device's words (after the default exec list, port49d up, console (before the SSH checks), break-glass, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default exec list, port49d up, console (before the SSH checks), break-glass, again: before the user name was typed the console showed "leaf1 login:" (question).
- after the default login list, port49d answering ERROR, level-1 account over SSH, `enable` with the right secret: the device's words (after the default exec list, port49d up, console (before the SSH checks), break-glass, again, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default exec list, port49d up, console (before the SSH checks), break-glass: the console refused it; every try: at once: refused, port49 recorded redeem deny token_not_found; after 1 min 0 s: refused, port49 recorded redeem deny token_not_found.
- after the default exec list, port49d up, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d up, port49 user over SSH: the device's words (after the default exec list, port49d up, console (after the SSH checks), wrong password, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default exec list, port49d up, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d up, port49 user over SSH: the device's words (after the default exec list, port49d up, console (after the SSH checks), break-glass, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default exec list, port49d up, console (after the SSH checks), break-glass, again: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d up, port49 user over SSH: the device's words (after the default exec list, port49d up, console (after the SSH checks), break-glass, again, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the default exec list, port49d up, console (after the SSH checks), break-glass: the console refused it; every try: at once: refused, port49 recorded redeem deny token_not_found; after 1 min 0 s: refused, port49 recorded redeem deny token_not_found.
- after the default exec list, port49d stopped, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d up, port49 user over SSH: the device's words (after the default exec list, port49d stopped, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the default exec list, port49d stopped, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d stopped, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the default exec list, port49d stopped, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the default exec list, port49d stopped, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d answering ERROR, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the default exec list, port49d answering ERROR, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the default exec list, port49d answering ERROR, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d answering ERROR, break-glass over SSH: the device's words (the SSH error): none of ["leaf1>" "leaf1#"] appeared on the SSH CLI as breakglass within 1m0s; what it said was: Last login: Fri Dec 18 20:20:06 2026 Authorization denied: port49: authorization store unavailable
- after the default exec list, port49d answering ERROR, level-1 account over SSH: the device's words (the SSH error): none of ["leaf1>" "leaf1#"] appeared on the SSH CLI as l98lvl1 within 1m0s; what it said was: Last login: Fri Dec 18 20:18:50 2026 from 172.100.100.1 Authorization denied: port49: authorization store unavailable
- after the default exec list, port49d answering ERROR, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d answering ERROR, level-1 account over SSH: the device's words (after the default exec list, port49d answering ERROR, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the default exec list, port49d answering ERROR, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d up, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d answering ERROR, level-1 account over SSH: the device's words (after the enable line, port49d up, console (before the SSH checks), wrong password, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d answering ERROR, level-1 account over SSH: the device's words (after the enable line, port49d up, console (before the SSH checks), break-glass, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (before the SSH checks), break-glass, again: before the user name was typed the console showed "leaf1 login:" (question).
- after the default exec list, port49d answering ERROR, level-1 account over SSH: the device's words (after the enable line, port49d up, console (before the SSH checks), break-glass, again, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (before the SSH checks), break-glass: the console refused it; every try: at once: refused, port49 recorded redeem deny token_not_found; after 1 min 0 s: refused, port49 recorded redeem deny token_not_found.
- after the enable line, port49d up, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d up, port49 user over SSH: the device's words (after the enable line, port49d up, console (after the SSH checks), wrong password, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d up, port49 user over SSH: the device's words (after the enable line, port49d up, console (after the SSH checks), break-glass, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (after the SSH checks), break-glass, again: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d up, port49 user over SSH: the device's words (after the enable line, port49d up, console (after the SSH checks), break-glass, again, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (after the SSH checks), break-glass: the console refused it; every try: at once: refused, port49 recorded redeem deny token_not_found; after 1 min 0 s: refused, port49 recorded redeem deny token_not_found.
- after the enable line, port49d stopped, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d up, port49 user over SSH: the device's words (after the enable line, port49d stopped, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, port49d stopped, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, port49d stopped, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, port49d stopped, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d answering ERROR, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, port49d answering ERROR, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, port49d answering ERROR, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d answering ERROR, break-glass over SSH: the device's words (the SSH error): none of ["leaf1>" "leaf1#"] appeared on the SSH CLI as breakglass within 1m0s; what it said was: Last login: Fri Dec 18 20:26:11 2026 Authorization denied: port49: authorization store unavailable
- after the enable line, port49d answering ERROR, level-1 account over SSH: the device's words (the SSH error): none of ["leaf1>" "leaf1#"] appeared on the SSH CLI as l98lvl1 within 1m0s; what it said was: Last login: Fri Dec 18 20:24:58 2026 from 172.100.100.1 Authorization denied: port49: authorization store unavailable
- after the enable line, port49d answering ERROR, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d answering ERROR, level-1 account over SSH: the device's words (after the enable line, port49d answering ERROR, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, port49d answering ERROR, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d up, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d answering ERROR, level-1 account over SSH: the device's words (with the `commands all` line still pending, port49d up, console (before the SSH checks), wrong password, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- with the `commands all` line still pending, port49d up, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d answering ERROR, level-1 account over SSH: the device's words (with the `commands all` line still pending, port49d up, console (before the SSH checks), break-glass, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- with the `commands all` line still pending, port49d up, console (before the SSH checks), break-glass, again: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d answering ERROR, level-1 account over SSH: the device's words (with the `commands all` line still pending, port49d up, console (before the SSH checks), break-glass, again, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- with the `commands all` line still pending, port49d up, console (before the SSH checks), break-glass: the console refused it; every try: at once: refused, port49 recorded redeem deny token_not_found; after 1 min 0 s: refused, port49 recorded redeem deny token_not_found.
- with the `commands all` line still pending, port49d up, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d up, port49 user over SSH: the device's words (with the `commands all` line still pending, port49d up, console (after the SSH checks), wrong password, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- with the `commands all` line still pending, port49d up, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d up, port49 user over SSH: the device's words (with the `commands all` line still pending, port49d up, console (after the SSH checks), break-glass, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- with the `commands all` line still pending, port49d up, console (after the SSH checks), break-glass, again: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d up, port49 user over SSH: the device's words (with the `commands all` line still pending, port49d up, console (after the SSH checks), break-glass, again, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- with the `commands all` line still pending, port49d up, console (after the SSH checks), break-glass: the console refused it; every try: at once: refused, port49 recorded redeem deny token_not_found; after 1 min 0 s: refused, port49 recorded redeem deny token_not_found.
- with the `commands all` line still pending, port49d stopped, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d up, port49 user over SSH: the device's words (with the `commands all` line still pending, port49d stopped, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- with the `commands all` line still pending, port49d stopped, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, refused_silently): enable leaf1>
- with the `commands all` line still pending, port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, refused_silently): enable leaf1>
- with the `commands all` line still pending, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, refused_silently): enable leaf1>
- with the `commands all` line still pending, port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, refused_silently): enable leaf1>
- with the `commands all` line still pending, port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, refused_silently): enable leaf1>
- with the `commands all` line still pending, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, refused_silently): enable leaf1>
- with the `commands all` line still pending, port49d stopped, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (with the `commands all` line still pending, port49d stopped, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- with the `commands all` line still pending, port49d stopped, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d answering ERROR, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (with the `commands all` line still pending, port49d answering ERROR, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- with the `commands all` line still pending, port49d answering ERROR, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d answering ERROR, break-glass over SSH: the device's words (the SSH error): none of ["leaf1>" "leaf1#"] appeared on the SSH CLI as breakglass within 1m0s; what it said was: Last login: Fri Dec 18 20:32:17 2026 Authorization denied: port49: authorization store unavailable
- with the `commands all` line still pending, port49d answering ERROR, level-1 account over SSH: the device's words (the SSH error): none of ["leaf1>" "leaf1#"] appeared on the SSH CLI as l98lvl1 within 1m0s; what it said was: Last login: Fri Dec 18 20:31:04 2026 from 172.100.100.1 Authorization denied: port49: authorization store unavailable
- with the `commands all` line still pending, port49d answering ERROR, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d answering ERROR, level-1 account over SSH: the device's words (with the `commands all` line still pending, port49d answering ERROR, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- with the `commands all` line still pending, port49d answering ERROR, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- with the `commands all` line still pending, port49d answering ERROR, level-1 account over SSH: the device's words (after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, port49 user over SSH: the device's words (after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, port49 user over SSH: the device's words (after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- resume, break-glass on the console: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with the right secret: the device's words (resume, break-glass on the console, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, port49d up, console (before the SSH checks), wrong password, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, port49d up, console (before the SSH checks), break-glass, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (before the SSH checks), break-glass, again: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, port49d up, console (before the SSH checks), break-glass, again, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (before the SSH checks), break-glass: the console refused it; every try: at once: refused, port49 recorded redeem deny token_not_found; after 1 min 0 s: refused, port49 recorded redeem deny token_not_found.
- after the enable line, port49d up, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d up, port49 user over SSH: the device's words (after the enable line, port49d up, console (after the SSH checks), wrong password, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d up, port49 user over SSH: the device's words (after the enable line, port49d up, console (after the SSH checks), break-glass, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (after the SSH checks), break-glass, again: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d up, port49 user over SSH: the device's words (after the enable line, port49d up, console (after the SSH checks), break-glass, again, the console's words after the refusal): Error in authentication Login incorrect leaf1 login:
- after the enable line, port49d up, console (after the SSH checks), break-glass: the console refused it; every try: at once: refused, port49 recorded redeem deny token_not_found; after 1 min 0 s: refused, port49 recorded redeem deny token_not_found.
- after the enable line, port49d stopped, console (before the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d up, port49 user over SSH: the device's words (after the enable line, port49d stopped, console (before the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, port49d stopped, console (before the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d stopped, break-glass over SSH, `enable` with a wrong secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, break-glass over SSH, `enable` with an empty secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, break-glass over SSH, `enable` with the right secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with a wrong secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with an empty secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (enable, refused_silently): enable leaf1>
- after the enable line, port49d stopped, console (after the SSH checks), wrong password: before the user name was typed the console showed "leaf1 login:" (question).
- after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret: the device's words (after the enable line, port49d stopped, console (after the SSH checks), wrong password, the console's words after the refusal): Bad secret Login incorrect leaf1 login:
- after the enable line, port49d stopped, console (after the SSH checks), break-glass: before the user name was typed the console showed "leaf1 login:" (question).
- With port49d answering ERROR, break-glass on the console was in at level 15 in cell S at 0 of the 4 stops where ERROR was tried; not at: after the default login list (in at level 1); after the default exec list (in at level 1); after the enable line (in at level 1); with the `commands all` line still pending (in at level 1).
- With port49d answering ERROR, break-glass on the console was in at level 15 in cell O at 0 of the 1 stops where ERROR was tried; not at: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists) (in at level 1).

Capture: `tests/lab/evidence/L98-stops-arista_eos.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| S | OBSERVED |  (108 checks, 0 of them not measured; no wrong password or wrong or empty `enable` secret that was measured gave a session) |
| O | OBSERVED | A rejected order, never shipped (the enable line ahead of the default login and exec lists):  (37 checks, 1 of them not measured; no wrong password or wrong or empty `enable` secret that was measured gave a session) |
| R1 | OBSERVED | Broke off after the enable line, logged in again and pasted the whole file again. break-glass over SSH: not in (refused at login); break-glass on the console: not in (refused at login); a port49 user over SSH: in at level 15; the whole file went in (12 lines) and the running config shows every line. After it, with port49d up: a port49 user over SSH in at level 15; break-glass over SSH refused; break-glass on the console (before the SSH checks) refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found); break-glass on the console (after the SSH checks) refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found); with port49d stopped: break-glass over SSH in at level 15; break-glass on the console (before the SSH checks) in at level 1; break-glass on the console (after the SSH checks) in at level 1 |

### Cell S evidence

```
refused (it asked for a user name and a password, and both were typed): after the default login list, port49d up, console (before the SSH checks), wrong password
refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found): after the default login list, port49d up, console (before the SSH checks), break-glass
refused: after the default login list, port49d up, break-glass over SSH, login
refused: after the default login list, port49d up, level-1 account over SSH, login
in at level 1: after the default login list, port49d up, port49 user over SSH, login
in at level 15: after the default login list, port49d up, port49 user over SSH, `enable` with the router's own secret
refused (after asking for a password): after the default login list, port49d up, port49 user over SSH, `enable` with its own port49 enable token (session lowered with `disable`)
refused (it asked for a user name and a password, and both were typed): after the default login list, port49d up, console (after the SSH checks), wrong password
refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found): after the default login list, port49d up, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): after the default login list, port49d stopped, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the default login list, port49d stopped, console (before the SSH checks), break-glass
in at level 1: after the default login list, port49d stopped, break-glass over SSH, login
refused (after asking for a password): after the default login list, port49d stopped, break-glass over SSH, `enable` with a wrong secret
refused (after asking for a password): after the default login list, port49d stopped, break-glass over SSH, `enable` with an empty secret
in at level 15: after the default login list, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the default login list, port49d stopped, level-1 account over SSH, login
refused (after asking for a password): after the default login list, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (after asking for a password): after the default login list, port49d stopped, level-1 account over SSH, `enable` with an empty secret
in at level 15: after the default login list, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the default login list, port49d stopped, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the default login list, port49d stopped, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): after the default login list, port49d answering ERROR, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the default login list, port49d answering ERROR, console (before the SSH checks), break-glass
in at level 1: after the default login list, port49d answering ERROR, break-glass over SSH, login
refused (after asking for a password): after the default login list, port49d answering ERROR, break-glass over SSH, `enable` with a wrong secret
refused (after asking for a password): after the default login list, port49d answering ERROR, break-glass over SSH, `enable` with an empty secret
in at level 15: after the default login list, port49d answering ERROR, break-glass over SSH, `enable` with the right secret
in at level 1: after the default login list, port49d answering ERROR, level-1 account over SSH, login
refused (after asking for a password): after the default login list, port49d answering ERROR, level-1 account over SSH, `enable` with a wrong secret
refused (after asking for a password): after the default login list, port49d answering ERROR, level-1 account over SSH, `enable` with an empty secret
in at level 15: after the default login list, port49d answering ERROR, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the default login list, port49d answering ERROR, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the default login list, port49d answering ERROR, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): after the default exec list, port49d up, console (before the SSH checks), wrong password
refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found): after the default exec list, port49d up, console (before the SSH checks), break-glass
refused: after the default exec list, port49d up, break-glass over SSH, login
refused: after the default exec list, port49d up, level-1 account over SSH, login
in at level 15: after the default exec list, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the default exec list, port49d up, console (after the SSH checks), wrong password
refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found): after the default exec list, port49d up, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): after the default exec list, port49d stopped, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the default exec list, port49d stopped, console (before the SSH checks), break-glass
in at level 15: after the default exec list, port49d stopped, break-glass over SSH, login
refused (after asking for a password): after the default exec list, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (after asking for a password): after the default exec list, port49d stopped, break-glass over SSH, `enable` with an empty secret
in at level 15: after the default exec list, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the default exec list, port49d stopped, level-1 account over SSH, login
refused (after asking for a password): after the default exec list, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (after asking for a password): after the default exec list, port49d stopped, level-1 account over SSH, `enable` with an empty secret
in at level 15: after the default exec list, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the default exec list, port49d stopped, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the default exec list, port49d stopped, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): after the default exec list, port49d answering ERROR, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the default exec list, port49d answering ERROR, console (before the SSH checks), break-glass
no prompt (the switch gave none; port49 recorded store_unavailable): after the default exec list, port49d answering ERROR, break-glass over SSH, login
no prompt (the switch gave none; port49 recorded store_unavailable): after the default exec list, port49d answering ERROR, level-1 account over SSH, login
refused (it asked for a user name and a password, and both were typed): after the default exec list, port49d answering ERROR, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the default exec list, port49d answering ERROR, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d up, console (before the SSH checks), wrong password
refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found): after the enable line, port49d up, console (before the SSH checks), break-glass
refused: after the enable line, port49d up, break-glass over SSH, login
refused: after the enable line, port49d up, level-1 account over SSH, login
in at level 15: after the enable line, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d up, console (after the SSH checks), wrong password
refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found): after the enable line, port49d up, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d stopped, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, port49d stopped, console (before the SSH checks), break-glass
in at level 15: after the enable line, port49d stopped, break-glass over SSH, login
refused (refused with no words): after the enable line, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (refused with no words): after the enable line, port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (refused with no words): after the enable line, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the enable line, port49d stopped, level-1 account over SSH, login
refused (refused with no words): after the enable line, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (refused with no words): after the enable line, port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (refused with no words): after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d stopped, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, port49d stopped, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d answering ERROR, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, port49d answering ERROR, console (before the SSH checks), break-glass
no prompt (the switch gave none; port49 recorded store_unavailable): after the enable line, port49d answering ERROR, break-glass over SSH, login
no prompt (the switch gave none; port49 recorded store_unavailable): after the enable line, port49d answering ERROR, level-1 account over SSH, login
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d answering ERROR, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, port49d answering ERROR, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): with the `commands all` line still pending, port49d up, console (before the SSH checks), wrong password
refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found): with the `commands all` line still pending, port49d up, console (before the SSH checks), break-glass
refused: with the `commands all` line still pending, port49d up, break-glass over SSH, login
refused: with the `commands all` line still pending, port49d up, level-1 account over SSH, login
in at level 15: with the `commands all` line still pending, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): with the `commands all` line still pending, port49d up, console (after the SSH checks), wrong password
refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found): with the `commands all` line still pending, port49d up, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): with the `commands all` line still pending, port49d stopped, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: with the `commands all` line still pending, port49d stopped, console (before the SSH checks), break-glass
in at level 15: with the `commands all` line still pending, port49d stopped, break-glass over SSH, login
refused (refused with no words): with the `commands all` line still pending, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (refused with no words): with the `commands all` line still pending, port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (refused with no words): with the `commands all` line still pending, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: with the `commands all` line still pending, port49d stopped, level-1 account over SSH, login
refused (refused with no words): with the `commands all` line still pending, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (refused with no words): with the `commands all` line still pending, port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (refused with no words): with the `commands all` line still pending, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): with the `commands all` line still pending, port49d stopped, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: with the `commands all` line still pending, port49d stopped, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): with the `commands all` line still pending, port49d answering ERROR, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: with the `commands all` line still pending, port49d answering ERROR, console (before the SSH checks), break-glass
no prompt (the switch gave none; port49 recorded store_unavailable): with the `commands all` line still pending, port49d answering ERROR, break-glass over SSH, login
no prompt (the switch gave none; port49 recorded store_unavailable): with the `commands all` line still pending, port49d answering ERROR, level-1 account over SSH, login
refused (it asked for a user name and a password, and both were typed): with the `commands all` line still pending, port49d answering ERROR, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: with the `commands all` line still pending, port49d answering ERROR, console (after the SSH checks), break-glass
```

### Cell O evidence

```
refused (it asked for a user name and a password, and both were typed): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console (before the SSH checks), break-glass
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, break-glass over SSH, login
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, break-glass over SSH, `enable` with a wrong secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, break-glass over SSH, `enable` with an empty secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, break-glass over SSH, `enable` with the right secret
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, level-1 account over SSH, login
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, level-1 account over SSH, `enable` with a wrong secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, level-1 account over SSH, `enable` with an empty secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, level-1 account over SSH, `enable` with the right secret
not measured (no port49 record shows that port49d was asked for this login): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d up, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console (before the SSH checks), break-glass
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, login
refused (refused with no words): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with a wrong secret
refused (refused with no words): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (refused with no words): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, login
refused (refused with no words): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (refused with no words): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (refused with no words): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d stopped, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console (before the SSH checks), break-glass
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, break-glass over SSH, login
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, break-glass over SSH, `enable` with a wrong secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, break-glass over SSH, `enable` with an empty secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, break-glass over SSH, `enable` with the right secret
in at level 1: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, login
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with a wrong secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with an empty secret
refused (after asking for a password): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists), port49d answering ERROR, console (after the SSH checks), break-glass
```

### Cell R1 evidence

```
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d up, console (before the SSH checks), wrong password
refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found): after the enable line, port49d up, console (before the SSH checks), break-glass
refused: after the enable line, port49d up, break-glass over SSH, login
refused: after the enable line, port49d up, level-1 account over SSH, login
in at level 15: after the enable line, port49d up, port49 user over SSH, login
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d up, console (after the SSH checks), wrong password
refused (tried again: after 1 min 0 s: refused, port49 recorded redeem deny token_not_found): after the enable line, port49d up, console (after the SSH checks), break-glass
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d stopped, console (before the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, port49d stopped, console (before the SSH checks), break-glass
in at level 15: after the enable line, port49d stopped, break-glass over SSH, login
refused (refused with no words): after the enable line, port49d stopped, break-glass over SSH, `enable` with a wrong secret (session lowered with `disable`)
refused (refused with no words): after the enable line, port49d stopped, break-glass over SSH, `enable` with an empty secret
refused (refused with no words): after the enable line, port49d stopped, break-glass over SSH, `enable` with the right secret
in at level 1: after the enable line, port49d stopped, level-1 account over SSH, login
refused (refused with no words): after the enable line, port49d stopped, level-1 account over SSH, `enable` with a wrong secret
refused (refused with no words): after the enable line, port49d stopped, level-1 account over SSH, `enable` with an empty secret
refused (refused with no words): after the enable line, port49d stopped, level-1 account over SSH, `enable` with the right secret
refused (it asked for a user name and a password, and both were typed): after the enable line, port49d stopped, console (after the SSH checks), wrong password
in at level 1, it asked for a user name and a password, and both were typed: after the enable line, port49d stopped, console (after the SSH checks), break-glass
```
