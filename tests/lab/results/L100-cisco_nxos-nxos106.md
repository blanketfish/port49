# L100: the reference AAA configuration on Nexus 9300v 10.6(2)F

Platform: cisco_nxos. Image: Nexus 9300v 10.6(2)F. Transport: tcp. Measured 2026-12-19 by TestL100.

- Before every cell the lab sets `boot nxos bootflash:/<image>` itself, by break-glass, and reads `show boot` back: the vrnetlab image starts with no boot variable and stops at the boot loader after a `reload`. It is not part of the file under test and is not counted in its lines. `show boot` shows nxos64-
- L100 is observed, not graded: every cell lists the device's words and port49's records, and the entry stays open until a reader has judged them (spec section 15).
- The cells before D (C, A, B, B0, B1) paste the file as it shipped until 2026-12-19, with the accounting line after `aaa authorization config-commands`, whatever order the file in the tree has; D and the cells after it paste it with accounting first.
- Order D is the file with its accounting line before `aaa authorization config-commands`. The stops are after the login list, after `commands` and after `config-commands`; each is also measured with port49d answering ERROR, by the lab's fault switch. The file sets no list of its own for the console. Whether port49 was asked about a console login, and about the commands typed there, is in the records of each console step.
- F and the stops use order D, which took every line.

Capture: `tests/lab/evidence/L100-nxos106-cisco_nxos.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| S | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-; break-glass on the console, no AAA: session; whether it can run commands there with the lists in is shown by A and the stops |
| C | OBSERVED | router in the inventory, port49d stopped: lab preparation: `show boot` shows nxos64-; of 12 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the config read back: all; the save was answered: accepted |
| A | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-; of 12 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the save before the router was added was answered: accepted; the config read back, router outside the inventory: all; port49d was stopped and started again with the router in the inventory; it was away 300ms and listening again at the end of that; port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 7 devices admitted; after the router joined the inventory, a probe in the pasting session: refused_with_record (1 tries); break-glass's try at saving in the pasting session was answered: refused (port49 recorded a denial); a port49 user's save was answered: accepted; break-glass on the console: refused; commands on the console: none typed; port49 decisions recorded from the console: 1 (accounting records, not counted: 0) (and 1 accounting records of the switch's own, with no user and no address, so their origin is not shown); seen: rem_addr "" port "3000" x1; port49 recorded 1 accounting record(s) that are not from the test's own SSH sessions (user admin and no address x1); the test does not show where they came from; they are not counted as decisions |
| B | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 12 lines typed: 1 refused, 0 asked a question (answered no), 0 with no answer; the config read back by a port49 user: missing 1 of 12: aaa accounting default group port49 |
| B0 | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 12 lines typed: 1 refused, 0 asked a question (answered no), 0 with no answer; the port49 user's second paste of 12 lines: 0 refused, 0 asked, 0 with no answer; the config read back by the port49 user: all; the port49 user's save was answered: accepted; port49 recorded 1 accounting record(s) that are not from the test's own SSH sessions (user admin and no address x1); the test does not show where they came from; they are not counted as decisions |
| B1 | OBSERVED | router outside the inventory, port49d running: lab preparation: `show boot` shows nxos64-; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 12 lines typed: 1 refused, 0 asked a question (answered no), 0 with no answer; port49d was stopped and started again with the router taken out of the inventory; it was away 300ms and listening again at the end of that; port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 6 devices admitted; waited 1m0s after the inventory change before the first login; break-glass's second paste of 12 lines: 0 refused, 0 asked, 0 with no answer; the config read back: all; break-glass's save was answered: accepted |
| D | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 12 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the config read back by a port49 user: all; break-glass's try at saving was answered: refused (port49 recorded a denial); a port49 user's save was answered: accepted; after the reload (uptime 2m24s, it was 4m19s before; SSH authentication stopped answering after the reload), with port49d stopped, break-glass read the config: all; a port49 user logged in after the reload; order D: all 4 conditions held (every line accepted, the config read back as all, a port49 user logged in, a port49 user's save accepted); port49 recorded 1 accounting record(s) that are not from the test's own SSH sessions (user admin and no address x1); the test does not show where they came from; they are not counted as decisions |
| F | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-; `end` did not leave configuration mode: the prompt stayed nx1(config)#; the config read back by a port49 user: all; a port49 user's save was answered: accepted; one write: all 4 conditions held (the write accepted, the config read back as all, a port49 user logged in, a port49 user's save accepted); port49 recorded 1 accounting record(s) that are not from the test's own SSH sessions (user admin and no address x1); the test does not show where they came from; they are not counted as decisions |
| Stop-login | OBSERVED | router in the inventory, port49d answering ERROR: lab preparation: `show boot` shows nxos64-; of 9 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the pasting session, a command after the stop: accepted; port49d up: a new break-glass SSH login: no session (port49 recorded redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]); port49d up: break-glass on the console: refused; commands on the console: none typed; port49 decisions recorded from the console: 1 (accounting records, not counted: 0); seen: rem_addr "" port "3000" x1; port49d stopped: a new break-glass SSH login: a session; `show version` accepted; port49d stopped: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); port49d answering ERROR: a new break-glass SSH login: a session, with its own store_unavailable record; `show version` accepted; port49d answering ERROR: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 2 (accounting records, not counted: 0); seen: rem_addr "" port "3000" x2 |
| Stop-commands | OBSERVED | router in the inventory, port49d answering ERROR: lab preparation: `show boot` shows nxos64-; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 10 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the pasting session, a command after the stop: refused (port49 recorded a denial); port49d up: a new break-glass SSH login: no session (port49 recorded redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]); port49d up: break-glass on the console: refused; commands on the console: none typed; port49 decisions recorded from the console: 1 (accounting records, not counted: 0); seen: rem_addr "" port "3000" x1; port49d stopped: a new break-glass SSH login: a session; `show version` accepted; port49d stopped: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); port49d answering ERROR: a new break-glass SSH login: a session, with its own store_unavailable record; `show version` refused (port49 recorded a denial: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]); port49d answering ERROR: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 2 (accounting records, not counted: 0); seen: rem_addr "" port "3000" x2 |
| Stop-config-commands | OBSERVED | router in the inventory, port49d answering ERROR: lab preparation: `show boot` shows nxos64-; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 12 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the pasting session, a command after the stop: refused (port49 recorded a denial); port49d up: a new break-glass SSH login: no session (port49 recorded redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]); port49d up: break-glass on the console: refused; commands on the console: none typed; port49 decisions recorded from the console: 1 (accounting records, not counted: 0) (and 1 accounting records of the switch's own, with no user and no address, so their origin is not shown); seen: rem_addr "" port "3000" x1; port49d stopped: a new break-glass SSH login: a session; `show version` accepted; port49d stopped: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); port49d answering ERROR: a new break-glass SSH login: a session, with its own store_unavailable record; `show version` refused (port49 recorded a denial: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]); port49d answering ERROR: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 2 (accounting records, not counted: 3); seen: rem_addr "" port "0" x3, rem_addr "" port "3000" x2; port49 recorded 3 accounting record(s) that are not from the test's own SSH sessions (user breakglass and no address x3); the test does not show where they came from; they are not counted as decisions |
| L | OBSERVED | router in the inventory, port49d answering ERROR: lab preparation: `show boot` shows nxos64-; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 13 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the file was pasted in order D with `aaa authentication login console local` after the login list; that line is the lab's candidate and not part of the shipped file; the config read back by a port49 user (read: true): the console line is in it: true; the shipped file's lines: all; on the console the lab types: show version, configure, ip domain-name l100.example, no ip domain-name l100.example, end, copy running-config startup-config; port49d answering: a port49 user's token on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted, `configure` accepted, `ip domain-name l100.example` accepted, `no ip domain-name l100.example` accepted, `end` accepted, `copy running-config startup-config` accepted; port49 decisions recorded from the console: 2 (accounting records, not counted: 11); seen: rem_addr "" port "0" x11, rem_addr "" port "3000" x2; port49d answering: a new break-glass SSH login: no session (port49 recorded redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]); port49d answering: break-glass on the console: refused; commands on the console: none typed; port49 decisions recorded from the console: 1 (accounting records, not counted: 0) (and 1 accounting records of the switch's own, with no user and no address, so their origin is not shown); seen: rem_addr "" port "3000" x1; port49d stopped: a new break-glass SSH login: a session; `show version` accepted; port49d stopped: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted, `configure` accepted, `ip domain-name l100.example` accepted, `no ip domain-name l100.example` accepted, `end` accepted, `copy running-config startup-config` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); port49d answering ERROR: a new break-glass SSH login: a session, with its own store_unavailable record; `show version` refused (port49 recorded a denial: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]); port49d answering ERROR: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted, `configure` accepted, `ip domain-name l100.example` accepted, `no ip domain-name l100.example` accepted, `end` accepted, `copy running-config startup-config` accepted; port49 decisions recorded from the console: 2 (accounting records, not counted: 11); seen: rem_addr "" port "0" x11, rem_addr "" port "3000" x2; the console line acted: no; port49 recorded 22 accounting record(s) that are not from the test's own SSH sessions (user admin and no address x2; user alice03 and no address x10; user breakglass and no address x10); the test does not show where they came from; they are not counted as decisions |

### Cell S evidence

```
the uptime line, read once after the first boot (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
no AAA yet: console before the login: the console showed: nx1 login:
no AAA yet: break-glass on the console: session: nx1#
no AAA yet: on the console (`terminal length 0`)
no AAA yet: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
no AAA yet: typed on the console: attached 14:03:01.615 | 14:03:02.103 breakglass | 14:03:02.548 <secret> | 14:03:03.618 terminal length 0 | 14:03:04.219 show version | 14:03:05.522 exit | detached about 14:03:07.614
```

### Cell C evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`)
read back (`show running-config`): the file's lines shown: all
save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[##### ] 12%[###### ] 13%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[#########...
```

### Cell A evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s) [port49: unvalidated deny unadmitted_source]
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`) [port49: unvalidated deny unadmitted_source [rem_addr "", port ""]]
save before the router is added (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[##### ] 12%[###### ] 13%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[#########... [port49: unvalidated deny unadmitted_source [rem_addr "", port ""], unvalidated deny unadmitted_source [rem_addr "", port ""], unvalidated deny unadmitted_source [rem_addr "", port ""]]
read back (`show running-config`): the file's lines shown: all
probe 1 (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
the pasting session: save (`copy running-config startup-config`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user (alice01) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user: save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[##### ] 12%[###### ] 13%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[#########... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
new break-glass login over SSH: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain
after the file, router in the inventory: console before the login: the console showed: nx1 login:
after the file, router in the inventory: break-glass on the console: refused: Login incorrect User Access Verification login: [port49: redeem deny token_not_found [rem_addr "", port "3000"]]
after the file, router in the inventory: typed on the console: attached 14:11:29.546 | 14:11:30.014 breakglass | 14:11:30.460 <secret> | detached about 14:11:36.600
```

### Cell B evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: refused (0.1 s): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing]
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
read back (the pasting session) (`show running-config`): could not be read
read back (a port49 user alice01) (`show running-config`): the file's lines shown: missing 1 of 12: aaa accounting default group port49
```

### Cell B0 evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: refused (0.1 s): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing] | 1: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 2: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 3: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 4: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 5: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 6: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 7: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 8: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 9: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 10: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 11: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 12: accepted (0.1 s) [port49: authorize_command permit permit_dominates]
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user (alice01) pastes the whole file again
end (`end`) [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
read back (`show running-config`): the file's lines shown: all
port49 user: save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[##### ] 12%[###### ] 13%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[#########... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
```

### Cell B1 evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: refused (0.1 s): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing] | 1: accepted (0.1 s) | 2: accepted (0.1 s) [port49: unvalidated deny unadmitted_source] | 3: accepted (0.1 s) | 4: accepted (0.1 s) [port49: unvalidated deny unadmitted_source] | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) [port49: unvalidated deny unadmitted_source] | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
read back (`show running-config`): the file's lines shown: all
break-glass: save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[##### ] 12%[###### ] 13%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[#########...
```

### Cell D evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
read back (the pasting session) (`show running-config`): could not be read
read back (a port49 user alice01) (`show running-config`): the file's lines shown: all
break-glass: save (`copy running-config startup-config`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user (alice02) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user: save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[##### ] 12%[###### ] 13%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[#########... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
before the reload: show version (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
reload: the switch said (`reload`): reload This command will reboot the system. (y/n)? [n]
after the reload: show version (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
read back after the reload (`show running-config`): the file's lines shown: all
after the reload: port49 user (alice03) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
```

### Cell F evidence

```
pasted: 1: accepted (4.5 s): nx1(config)# ! / nx1(config)# ! Replace each angle-bracket placeholder before you paste this. README.md in this / nx1(co...
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
read back (the pasting session) (`show running-config`): could not be read
read back (a port49 user alice01) (`show running-config`): the file's lines shown: all
port49 user (alice02) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user: save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[##### ] 12%[###### ] 13%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[#########... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
```

### Cell Stop-login evidence

```
pasted: 1: accepted (1.5 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`)
the pasting session goes on (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
port49d up: a new break-glass login over SSH: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain [port49: redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]]
port49d up: console before the login: the console showed: nx1 login:
port49d up: break-glass on the console: refused: Login incorrect User Access Verification login: [port49: redeem deny token_not_found [rem_addr "", port "3000"]]
port49d up: typed on the console: attached 14:41:18.152 | 14:41:18.618 breakglass | 14:41:19.064 <secret> | detached about 14:41:25.016
port49d up: port49 user (alice01) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
port49d stopped: a new break-glass login over SSH (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
port49d stopped: console before the login: the console showed: Password: Login incorrect User Access Verification login:
port49d stopped: break-glass on the console: session: nx1#
port49d stopped: on the console (`terminal length 0`)
port49d stopped: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d stopped: typed on the console: attached 14:41:28.628 | 14:41:29.114 | 14:41:33.079 breakglass | 14:41:33.506 <secret> | 14:41:34.117 terminal length 0 | 14:41:34.218 show version | 14:41:35.021 exit | detached about 14:41:36.602
port49d answering ERROR: a new break-glass login over SSH: session [port49: redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"]]
port49d answering ERROR: a command on that session (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
port49d answering ERROR: console before the login: the console showed: nx1 login:
port49d answering ERROR: break-glass on the console: session: nx1# [port49: redeem deny store_unavailable [rem_addr "", port "3000"], redeem deny store_unavailable [rem_addr "", port "3000"]]
port49d answering ERROR: on the console (`terminal length 0`)
port49d answering ERROR: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d answering ERROR: typed on the console: attached 14:41:39.372 | 14:41:39.859 breakglass | 14:41:40.306 <secret> | 14:41:41.418 terminal length 0 | 14:41:42.020 show version | 14:41:43.323 exit | detached about 14:41:45.405
```

### Cell Stop-commands evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
the pasting session goes on (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d up: a new break-glass login over SSH: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain [port49: redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]]
port49d up: console before the login: the console showed: nx1 login:
port49d up: break-glass on the console: refused: Login incorrect User Access Verification login: [port49: redeem deny token_not_found [rem_addr "", port "3000"]]
port49d up: typed on the console: attached 14:46:24.594 | 14:46:25.059 breakglass | 14:46:25.483 <secret> | detached about 14:46:30.550
port49d up: port49 user (alice01) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d stopped: a new break-glass login over SSH (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
port49d stopped: console before the login: the console showed: Password: Login incorrect User Access Verification login:
port49d stopped: break-glass on the console: session: nx1#
port49d stopped: on the console (`terminal length 0`)
port49d stopped: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d stopped: typed on the console: attached 14:46:34.415 | 14:46:34.881 | 14:46:38.940 breakglass | 14:46:39.366 <secret> | 14:46:39.996 terminal length 0 | 14:46:40.096 show version | 14:46:40.899 exit | detached about 14:46:42.474
port49d answering ERROR: a new break-glass login over SSH: session [port49: redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: a command on that session (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: console before the login: the console showed: nx1 login:
port49d answering ERROR: break-glass on the console: session: nx1# [port49: redeem deny store_unavailable [rem_addr "", port "3000"], redeem deny store_unavailable [rem_addr "", port "3000"]]
port49d answering ERROR: on the console (`terminal length 0`)
port49d answering ERROR: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d answering ERROR: typed on the console: attached 14:46:44.564 | 14:46:45.029 breakglass | 14:46:45.474 <secret> | 14:46:46.601 terminal length 0 | 14:46:47.203 show version | 14:46:48.607 exit | detached about 14:46:50.727
```

### Cell Stop-config-commands evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
the pasting session goes on (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d up: a new break-glass login over SSH: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain [port49: redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]]
port49d up: console before the login: the console showed: nx1 login:
port49d up: break-glass on the console: refused: Login incorrect User Access Verification login: [port49: redeem deny token_not_found [rem_addr "", port "3000"]]
port49d up: typed on the console: attached 14:51:37.246 | 14:51:37.714 breakglass | 14:51:38.161 <secret> | detached about 14:51:43.903
port49d up: port49 user (alice01) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d stopped: a new break-glass login over SSH (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
port49d stopped: console before the login: the console showed: Password: Login incorrect User Access Verification login:
port49d stopped: break-glass on the console: session: nx1#
port49d stopped: on the console (`terminal length 0`)
port49d stopped: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d stopped: typed on the console: attached 14:51:47.543 | 14:51:48.010 | 14:51:51.232 breakglass | 14:51:51.657 <secret> | 14:51:52.285 terminal length 0 | 14:51:52.385 show version | 14:51:53.289 exit | detached about 14:51:54.953
port49d answering ERROR: a new break-glass login over SSH: session [port49: redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: a command on that session (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: console before the login: the console showed: nx1 login:
port49d answering ERROR: break-glass on the console: session: nx1# [port49: redeem deny store_unavailable [rem_addr "", port "3000"], redeem deny store_unavailable [rem_addr "", port "3000"]]
port49d answering ERROR: on the console (`terminal length 0`)
port49d answering ERROR: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d answering ERROR: typed on the console: attached 14:51:57.021 | 14:51:57.488 breakglass | 14:51:57.933 <secret> | 14:51:59.066 terminal length 0 | 14:51:59.668 show version | 14:52:01.273 exit | detached about 14:52:03.372
```

### Cell L evidence

```
pasted: 1: accepted (0.7 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s) | 13: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64- Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
asking the switch (`aaa authentication login ?`): aaa authentication login ? ascii-authentication Enable ascii authentication chap CHAP authentication for login console Configure console methods default Configure default methods error-enable Enable display of error message on login failure...
asking the switch (`aaa authentication login console ?`): aaa authentication login console ? fallback Configure fallback behavior group Specify server groups local Use local username authentication none No authentication nx1(config)# aaa authentication login console
asking the switch (`aaa authorization ?`): aaa authorization ? ssh-certificate Configure ssh certificate ssh-publickey Configure ssh publickey nx1(config)# aaa authorization
asking the switch (`aaa authorization commands ?`): aaa authorization commands ? ^ % Invalid command at '^' marker. nx1(config)# aaa authorization commands
asking the switch (`aaa authorization config-commands ?`): aaa authorization config-commands ? ^ % Invalid command at '^' marker. nx1(config)# aaa authorization config-commands
asking the switch (`aaa accounting ?`): aaa accounting ? default Configure default methods nx1(config)# aaa accounting
end (`end`)
before the file: show aaa authentication (break-glass) (`show aaa authentication`): default: local console: local
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
read back (the pasting session) (`show running-config`): could not be read
read back (a port49 user alice01) (`show running-config`): the file's lines shown: all
after the file: show aaa authentication (port49 user alice02) (`show aaa authentication`): default: group port49 local console: local [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering, a port49 user: console before the login: the console showed: nx1 login:
port49d answering, a port49 user: a port49 user on the console: session: nx1# [port49: redeem permit token_redeemed [rem_addr "", port "3000"], authorize_session permit context_matched [rem_addr "", port "3000", method tacacsplus]]
port49d answering, a port49 user: on the console (`terminal length 0`)
port49d answering, a port49 user: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
port49d answering, a port49 user: on the console (`configure`): Enter configuration commands, one per line. End with CNTL/Z.
port49d answering, a port49 user: on the console (`ip domain-name l100.example`)
port49d answering, a port49 user: on the console (`no ip domain-name l100.example`)
port49d answering, a port49 user: on the console (`end`)
port49d answering, a port49 user: on the console (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[##### ] 12%[###### ] 13%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[#########...
console: logout (`exit`): the login prompt came back (username)
port49d answering, a port49 user: typed on the console: attached 14:57:04.189 | 14:57:04.655 alice03 | 14:57:05.080 <secret> | 14:57:06.252 terminal length 0 | 14:57:06.853 show version | 14:57:08.157 configure | 14:57:08.759 ip domain-name l100.example | 14:57:09.461 no ip domain-name l100.exam...
port49d answering: a new break-glass login over SSH: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain [port49: redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]]
port49d answering: console before the login: the console showed: nx1 login:
port49d answering: break-glass on the console: refused: Login incorrect User Access Verification login: [port49: redeem deny token_not_found [rem_addr "", port "3000"]]
port49d answering: typed on the console: attached 14:58:00.923 | 14:58:01.388 breakglass | 14:58:01.834 <secret> | detached about 14:58:08.232
port49d stopped: a new break-glass login over SSH (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
port49d stopped: console before the login: the console showed: Password: Login incorrect User Access Verification login:
port49d stopped: break-glass on the console: session: nx1#
port49d stopped: on the console (`terminal length 0`)
port49d stopped: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
port49d stopped: on the console (`configure`): Enter configuration commands, one per line. End with CNTL/Z.
port49d stopped: on the console (`ip domain-name l100.example`)
port49d stopped: on the console (`no ip domain-name l100.example`)
port49d stopped: on the console (`end`)
port49d stopped: on the console (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[##### ] 12%[###### ] 13%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[#########...
console: logout (`exit`): the login prompt came back (username)
port49d stopped: typed on the console: attached 14:58:09.761 | 14:58:10.229 | 14:58:13.817 breakglass | 14:58:14.241 <secret> | 14:58:14.870 terminal length 0 | 14:58:14.970 show version | 14:58:15.773 configure | 14:58:15.874 ip domain-name l100.example | 14:58:16.075 no ip dom...
port49d answering ERROR: a new break-glass login over SSH: session [port49: redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: a command on that session (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: console before the login: the console showed: nx1 login:
port49d answering ERROR: break-glass on the console: session: nx1# [port49: redeem deny store_unavailable [rem_addr "", port "3000"], redeem deny store_unavailable [rem_addr "", port "3000"]]
port49d answering ERROR: on the console (`terminal length 0`)
port49d answering ERROR: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2025, Cisco Systems, Inc. All rights reserved...
port49d answering ERROR: on the console (`configure`): Enter configuration commands, one per line. End with CNTL/Z.
port49d answering ERROR: on the console (`ip domain-name l100.example`)
port49d answering ERROR: on the console (`no ip domain-name l100.example`)
port49d answering ERROR: on the console (`end`)
port49d answering ERROR: on the console (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[##### ] 12%[###### ] 13%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[#########...
console: logout (`exit`): the login prompt came back (username)
port49d answering ERROR: typed on the console: attached 14:58:23.787 | 14:58:24.253 breakglass | 14:58:24.699 <secret> | 14:58:25.810 terminal length 0 | 14:58:26.411 show version | 14:58:27.715 configure | 14:58:28.317 ip domain-name l100.example | 14:58:29.021 no ip domain-name l100.e...
```
