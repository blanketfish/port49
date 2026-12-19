# L100: the reference AAA configuration on Nexus 9300v 10.4(2)F

Platform: cisco_nxos. Image: Nexus 9300v 10.4(2)F. Transport: tcp. Measured 2026-12-19 by TestL100.

- Before every cell the lab sets `boot nxos bootflash:/<image>` itself, by break-glass, and reads `show boot` back: the vrnetlab image starts with no boot variable and stops at the boot loader after a `reload`. It is not part of the file under test and is not counted in its lines. `show boot` shows nxos64-cs.10.4.2.F.bin
- L100 is observed, not graded: every cell lists the device's words and port49's records, and the entry stays open until a reader has judged them (spec section 15).
- The cells before D (C, A, B, B0, B1) paste the file as it shipped until 2026-12-19, with the accounting line after `aaa authorization config-commands`, whatever order the file in the tree has; D and the cells after it paste it with accounting first.
- Order D is the file with its accounting line before `aaa authorization config-commands`. The stops are after the login list, after `commands` and after `config-commands`; each is also measured with port49d answering ERROR, by the lab's fault switch. The file sets no list of its own for the console. Whether port49 was asked about a console login, and about the commands typed there, is in the records of each console step.
- F and the stops use order D, which took every line.

Capture: `tests/lab/evidence/L100-nxos-cisco_nxos.pcap` (redacted copy of the run's capture)

| Cell | Verdict | Observation |
|---|---|---|
| S | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; break-glass on the console, no AAA: session; whether it can run commands there with the lists in is shown by A and the stops |
| C | OBSERVED | router in the inventory, port49d stopped: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; of 12 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the config read back: all; the save was answered: accepted |
| A | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; of 12 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the save before the router was added was answered: accepted; the config read back, router outside the inventory: all; port49d was stopped and started again with the router in the inventory; it was away 300ms and listening again at the end of that; port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 7 devices admitted; after the router joined the inventory, a probe in the pasting session: refused_with_record (1 tries); break-glass's try at saving in the pasting session was answered: refused (port49 recorded a denial); a port49 user's save was answered: accepted; break-glass on the console: refused; commands on the console: none typed; port49 decisions recorded from the console: 1 (accounting records, not counted: 0) (and 1 accounting records of the switch's own, with no user and no address, so their origin is not shown); seen: rem_addr "" port "3000" x1; port49 recorded 1 accounting record(s) that are not from the test's own SSH sessions (user admin and no address x1); the test does not show where they came from; they are not counted as decisions |
| B | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 12 lines typed: 1 refused, 0 asked a question (answered no), 0 with no answer; the config read back by a port49 user: missing 1 of 12: aaa accounting default group port49 |
| B0 | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 12 lines typed: 1 refused, 0 asked a question (answered no), 0 with no answer; the port49 user's second paste of 12 lines: 0 refused, 0 asked, 0 with no answer; the config read back by the port49 user: all; the port49 user's save was answered: accepted; port49 recorded 1 accounting record(s) that are not from the test's own SSH sessions (user admin and no address x1); the test does not show where they came from; they are not counted as decisions |
| B1 | OBSERVED | router outside the inventory, port49d running: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 12 lines typed: 1 refused, 0 asked a question (answered no), 0 with no answer; port49d was stopped and started again with the router taken out of the inventory; it was away 300ms and listening again at the end of that; port49d: listening on [::]:49, metrics on 127.0.0.1:9049, 6 devices admitted; waited 1m0s after the inventory change before the first login; break-glass's second paste of 12 lines: 0 refused, 0 asked, 0 with no answer; the config read back: all; break-glass's save was answered: accepted |
| D | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 12 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the config read back by a port49 user: all; break-glass's try at saving was answered: refused (port49 recorded a denial); a port49 user's save was answered: accepted; the reload check is made once, on 10.6; this image's claim is "saved"; order D: all 4 conditions held (every line accepted, the config read back as all, a port49 user logged in, a port49 user's save accepted); port49 recorded 1 accounting record(s) that are not from the test's own SSH sessions (user admin and no address x1); the test does not show where they came from; they are not counted as decisions |
| F | OBSERVED | router in the inventory, port49d running: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; `end` did not leave configuration mode: the prompt stayed nx1(config)#; the config read back by a port49 user: all; a port49 user's save was answered: accepted; one write: all 4 conditions held (the write accepted, the config read back as all, a port49 user logged in, a port49 user's save accepted); port49 recorded 1 accounting record(s) that are not from the test's own SSH sessions (user admin and no address x1); the test does not show where they came from; they are not counted as decisions |
| Stop-login | OBSERVED | router in the inventory, port49d answering ERROR: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; of 9 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the pasting session, a command after the stop: accepted; port49d up: a new break-glass SSH login: no session (port49 recorded redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]); port49d up: break-glass on the console: refused; commands on the console: none typed; port49 decisions recorded from the console: 1 (accounting records, not counted: 0); seen: rem_addr "" port "3000" x1; port49d stopped: a new break-glass SSH login: a session; `show version` accepted; port49d stopped: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); port49d answering ERROR: a new break-glass SSH login: a session, with its own store_unavailable record; `show version` accepted; port49d answering ERROR: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 2 (accounting records, not counted: 0); seen: rem_addr "" port "3000" x2 |
| Stop-commands | OBSERVED | router in the inventory, port49d answering ERROR: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 10 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the pasting session, a command after the stop: refused (port49 recorded a denial); port49d up: a new break-glass SSH login: no session (port49 recorded redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]); port49d up: break-glass on the console: refused; commands on the console: none typed; port49 decisions recorded from the console: 1 (accounting records, not counted: 0); seen: rem_addr "" port "3000" x1; port49d stopped: a new break-glass SSH login: a session; `show version` accepted; port49d stopped: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); port49d answering ERROR: a new break-glass SSH login: a session, with its own store_unavailable record; `show version` refused (port49 recorded a denial: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]); port49d answering ERROR: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 2 (accounting records, not counted: 0); seen: rem_addr "" port "3000" x2 |
| Stop-config-commands | OBSERVED | router in the inventory, port49d answering ERROR: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 12 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the pasting session, a command after the stop: refused (port49 recorded a denial); port49d up: a new break-glass SSH login: no session (port49 recorded redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]); port49d up: break-glass on the console: refused; commands on the console: none typed; port49 decisions recorded from the console: 1 (accounting records, not counted: 0) (and 1 accounting records of the switch's own, with no user and no address, so their origin is not shown); seen: rem_addr "" port "3000" x1; port49d stopped: a new break-glass SSH login: a session; `show version` accepted; port49d stopped: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); port49d answering ERROR: a new break-glass SSH login: a session, with its own store_unavailable record; `show version` refused (port49 recorded a denial: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]); port49d answering ERROR: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted; port49 decisions recorded from the console: 2 (accounting records, not counted: 3); seen: rem_addr "" port "0" x3, rem_addr "" port "3000" x2; port49 recorded 3 accounting record(s) that are not from the test's own SSH sessions (user breakglass and no address x3); the test does not show where they came from; they are not counted as decisions |
| L | OBSERVED | router in the inventory, port49d answering ERROR: lab preparation: `show boot` shows nxos64-cs.10.4.2.F.bin; `end` did not leave configuration mode: the prompt stayed nx1(config)#; of 13 lines typed: 0 refused, 0 asked a question (answered no), 0 with no answer; the file was pasted in order D with `aaa authentication login console local` after the login list; that line is the lab's candidate and not part of the shipped file; the config read back by a port49 user (read: true): the console line is in it: true; the shipped file's lines: all; on the console the lab types: show version, configure, ip domain-name l100.example, no ip domain-name l100.example, end, copy running-config startup-config; port49d answering: a port49 user's token on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted, `configure` accepted, `ip domain-name l100.example` accepted, `no ip domain-name l100.example` accepted, `end` accepted, `copy running-config startup-config` accepted; port49 decisions recorded from the console: 2 (accounting records, not counted: 11); seen: rem_addr "" port "0" x11, rem_addr "" port "3000" x2; port49d answering: a new break-glass SSH login: no session (port49 recorded redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]); port49d answering: break-glass on the console: refused; commands on the console: none typed; port49 decisions recorded from the console: 1 (accounting records, not counted: 0) (and 1 accounting records of the switch's own, with no user and no address, so their origin is not shown); seen: rem_addr "" port "3000" x1; port49d stopped: a new break-glass SSH login: a session; `show version` accepted; port49d stopped: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted, `configure` accepted, `ip domain-name l100.example` accepted, `no ip domain-name l100.example` accepted, `end` accepted, `copy running-config startup-config` accepted; port49 decisions recorded from the console: 0 (accounting records, not counted: 0); port49d answering ERROR: a new break-glass SSH login: a session, with its own store_unavailable record; `show version` refused (port49 recorded a denial: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]); port49d answering ERROR: break-glass on the console: session; commands on the console: `terminal length 0` accepted, `show version` accepted, `configure` accepted, `ip domain-name l100.example` accepted, `no ip domain-name l100.example` accepted, `end` accepted, `copy running-config startup-config` accepted; port49 decisions recorded from the console: 2 (accounting records, not counted: 11); seen: rem_addr "" port "0" x11, rem_addr "" port "3000" x2; the console line acted: no; port49 recorded 22 accounting record(s) that are not from the test's own SSH sessions (user admin and no address x2; user alice03 and no address x10; user breakglass and no address x10); the test does not show where they came from; they are not counted as decisions |

### Cell S evidence

```
the uptime line, read once after the first boot (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
no AAA yet: console before the login: the console showed: User Access Verification nx1 login:
no AAA yet: break-glass on the console: session: nx1#
no AAA yet: on the console (`terminal length 0`)
no AAA yet: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
no AAA yet: typed on the console: attached 15:02:12.829 | 15:02:13.296 breakglass | 15:02:13.721 <secret> | 15:02:14.792 terminal length 0 | 15:02:15.393 show version | 15:02:16.698 exit | detached about 15:02:18.763
```

### Cell C evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`)
read back (`show running-config`): the file's lines shown: all
save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[###### ] 13%[###### ] 14%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[########...
```

### Cell A evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s) [port49: unvalidated deny unadmitted_source]
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`) [port49: unvalidated deny unadmitted_source [rem_addr "", port ""]]
save before the router is added (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[###### ] 13%[###### ] 14%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[########... [port49: unvalidated deny unadmitted_source [rem_addr "", port ""], unvalidated deny unadmitted_source [rem_addr "", port ""], unvalidated deny unadmitted_source [rem_addr "", port ""]]
read back (`show running-config`): the file's lines shown: all
probe 1 (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
the pasting session: save (`copy running-config startup-config`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user (alice01) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user: save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[###### ] 13%[###### ] 14%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[########... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
new break-glass login over SSH: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain
after the file, router in the inventory: console before the login: the console showed: User Access Verification nx1 login:
after the file, router in the inventory: break-glass on the console: refused: Login incorrect User Access Verification login: [port49: redeem deny token_not_found [rem_addr "", port "3000"]]
after the file, router in the inventory: typed on the console: attached 15:09:54.564 | 15:09:55.031 breakglass | 15:09:55.478 <secret> | detached about 15:10:01.613
```

### Cell B evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: refused (0.1 s): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing]
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
read back (the pasting session) (`show running-config`): could not be read
read back (a port49 user alice01) (`show running-config`): the file's lines shown: missing 1 of 12: aaa accounting default group port49
```

### Cell B0 evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: refused (0.1 s): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing] | 1: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 2: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 3: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 4: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 5: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 6: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 7: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 8: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 9: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 10: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 11: accepted (0.1 s) [port49: authorize_command permit permit_dominates] | 12: accepted (0.1 s) [port49: authorize_command permit permit_dominates]
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user (alice01) pastes the whole file again
end (`end`) [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
read back (`show running-config`): the file's lines shown: all
port49 user: save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[###### ] 13%[###### ] 14%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[########... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
```

### Cell B1 evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: refused (0.1 s): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing] | 1: accepted (0.1 s) | 2: accepted (0.1 s) [port49: unvalidated deny unadmitted_source] | 3: accepted (0.1 s) | 4: accepted (0.1 s) [port49: unvalidated deny unadmitted_source] | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) [port49: unvalidated deny unadmitted_source] | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
read back (`show running-config`): the file's lines shown: all
break-glass: save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[###### ] 13%[###### ] 14%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[########...
```

### Cell D evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
read back (the pasting session) (`show running-config`): could not be read
read back (a port49 user alice01) (`show running-config`): the file's lines shown: all
break-glass: save (`copy running-config startup-config`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user (alice02) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user: save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[###### ] 13%[###### ] 14%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[########... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
```

### Cell F evidence

```
pasted: 1: accepted (4.4 s): nx1(config)# ! / nx1(config)# ! Replace each angle-bracket placeholder before you paste this. README.md in this / nx1(co...
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
read back (the pasting session) (`show running-config`): could not be read
read back (a port49 user alice01) (`show running-config`): the file's lines shown: all
port49 user (alice02) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49 user: save (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[###### ] 13%[###### ] 14%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[########... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
```

### Cell Stop-login evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`)
the pasting session goes on (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
port49d up: a new break-glass login over SSH: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain [port49: redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]]
port49d up: console before the login: the console showed: User Access Verification nx1 login:
port49d up: break-glass on the console: refused: Login incorrect User Access Verification login: [port49: redeem deny token_not_found [rem_addr "", port "3000"]]
port49d up: typed on the console: attached 15:33:38.756 | 15:33:39.222 breakglass | 15:33:39.673 <secret> | detached about 15:33:45.745
port49d up: port49 user (alice01) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
port49d stopped: a new break-glass login over SSH (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
port49d stopped: console before the login: the console showed: Password: Login incorrect User Access Verification login:
port49d stopped: break-glass on the console: session: nx1#
port49d stopped: on the console (`terminal length 0`)
port49d stopped: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d stopped: typed on the console: attached 15:33:49.249 | 15:33:49.715 | 15:33:53.489 breakglass | 15:33:53.914 <secret> | 15:33:54.524 terminal length 0 | 15:33:54.624 show version | 15:33:55.428 exit | detached about 15:33:56.991
port49d answering ERROR: a new break-glass login over SSH: session [port49: redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"]]
port49d answering ERROR: a command on that session (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
port49d answering ERROR: console before the login: the console showed: User Access Verification nx1 login:
port49d answering ERROR: break-glass on the console: session: nx1# [port49: redeem deny store_unavailable [rem_addr "", port "3000"], redeem deny store_unavailable [rem_addr "", port "3000"]]
port49d answering ERROR: on the console (`terminal length 0`)
port49d answering ERROR: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d answering ERROR: typed on the console: attached 15:33:59.725 | 15:34:00.191 breakglass | 15:34:00.637 <secret> | 15:34:01.748 terminal length 0 | 15:34:02.349 show version | 15:34:03.653 exit | detached about 15:34:05.737
```

### Cell Stop-commands evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
the pasting session goes on (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d up: a new break-glass login over SSH: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain [port49: redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]]
port49d up: console before the login: the console showed: User Access Verification nx1 login:
port49d up: break-glass on the console: refused: Login incorrect User Access Verification login: [port49: redeem deny token_not_found [rem_addr "", port "3000"]]
port49d up: typed on the console: attached 15:37:53.518 | 15:37:54.006 breakglass | 15:37:54.451 <secret> | detached about 15:38:00.305
port49d up: port49 user (alice01) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d stopped: a new break-glass login over SSH (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
port49d stopped: console before the login: the console showed: Password: Login incorrect User Access Verification login:
port49d stopped: break-glass on the console: session: nx1#
port49d stopped: on the console (`terminal length 0`)
port49d stopped: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d stopped: typed on the console: attached 15:38:03.828 | 15:38:04.314 | 15:38:08.180 breakglass | 15:38:08.605 <secret> | 15:38:09.195 terminal length 0 | 15:38:09.295 show version | 15:38:10.099 exit | detached about 15:38:11.689
port49d answering ERROR: a new break-glass login over SSH: session [port49: redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: a command on that session (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: console before the login: the console showed: User Access Verification nx1 login:
port49d answering ERROR: break-glass on the console: session: nx1# [port49: redeem deny store_unavailable [rem_addr "", port "3000"], redeem deny store_unavailable [rem_addr "", port "3000"]]
port49d answering ERROR: on the console (`terminal length 0`)
port49d answering ERROR: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d answering ERROR: typed on the console: attached 15:38:13.723 | 15:38:14.190 breakglass | 15:38:14.636 <secret> | 15:38:15.745 terminal length 0 | 15:38:16.346 show version | 15:38:17.650 exit | detached about 15:38:19.717
```

### Cell Stop-config-commands evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
end (`end`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
the pasting session goes on (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny context_missing [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d up: a new break-glass login over SSH: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain [port49: redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]]
port49d up: console before the login: the console showed: User Access Verification nx1 login:
port49d up: break-glass on the console: refused: Login incorrect User Access Verification login: [port49: redeem deny token_not_found [rem_addr "", port "3000"]]
port49d up: typed on the console: attached 15:42:33.355 | 15:42:33.842 breakglass | 15:42:34.287 <secret> | detached about 15:42:40.582
port49d up: port49 user (alice01) (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved... [port49: authorize_command permit permit_dominates [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d stopped: a new break-glass login over SSH (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
port49d stopped: console before the login: the console showed: Password: Login incorrect User Access Verification login:
port49d stopped: break-glass on the console: session: nx1#
port49d stopped: on the console (`terminal length 0`)
port49d stopped: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d stopped: typed on the console: attached 15:42:44.274 | 15:42:44.759 | 15:42:48.794 breakglass | 15:42:49.219 <secret> | 15:42:49.829 terminal length 0 | 15:42:49.929 show version | 15:42:50.632 exit | detached about 15:42:52.197
port49d answering ERROR: a new break-glass login over SSH: session [port49: redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: a command on that session (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: console before the login: the console showed: User Access Verification nx1 login:
port49d answering ERROR: break-glass on the console: session: nx1# [port49: redeem deny store_unavailable [rem_addr "", port "3000"], redeem deny store_unavailable [rem_addr "", port "3000"]]
port49d answering ERROR: on the console (`terminal length 0`)
port49d answering ERROR: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
console: logout (`exit`): the login prompt came back (username)
port49d answering ERROR: typed on the console: attached 15:42:54.248 | 15:42:54.735 breakglass | 15:42:55.181 <secret> | 15:42:56.289 terminal length 0 | 15:42:56.890 show version | 15:42:58.194 exit | detached about 15:43:00.258
```

### Cell L evidence

```
pasted: 1: accepted (1.2 s) | 2: accepted (0.1 s) | 3: accepted (0.1 s) | 4: accepted (0.1 s) | 5: accepted (0.1 s) | 6: accepted (0.1 s) | 7: accepted (0.1 s) | 8: accepted (0.1 s) | 9: accepted (0.1 s) | 10: accepted (0.1 s) | 11: accepted (0.1 s) | 12: accepted (0.1 s) | 13: accepted (0.1 s)
lab preparation: the image file (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
lab preparation: the boot variable (`boot nxos bootflash:/nxos64-cs.10.4.2.F.bin`): Performing image verification and compatibility check, please wait....
end (`end`)
lab preparation: show boot (`show boot`): Current Boot Variables: sup-1 NXOS variable = bootflash:/nxos64-cs.10.4.2.F.bin Boot POAP Disabled Boot Variables on next reload: sup-1 NXOS variable not set Boot POAP Disabled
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
port49d answering, a port49 user: console before the login: the console showed: User Access Verification nx1 login:
port49d answering, a port49 user: a port49 user on the console: session: nx1# [port49: redeem permit token_redeemed [rem_addr "", port "3000"], authorize_session permit context_matched [rem_addr "", port "3000", method tacacsplus]]
port49d answering, a port49 user: on the console (`terminal length 0`)
port49d answering, a port49 user: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
port49d answering, a port49 user: on the console (`configure`): Enter configuration commands, one per line. End with CNTL/Z.
port49d answering, a port49 user: on the console (`ip domain-name l100.example`)
port49d answering, a port49 user: on the console (`no ip domain-name l100.example`)
port49d answering, a port49 user: on the console (`end`)
port49d answering, a port49 user: on the console (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[###### ] 13%[###### ] 14%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[########...
console: logout (`exit`): the login prompt came back (username)
port49d answering, a port49 user: typed on the console: attached 15:47:35.908 | 15:47:36.374 alice03 | 15:47:36.820 <secret> | 15:47:37.992 terminal length 0 | 15:47:38.594 show version | 15:47:39.898 configure | 15:47:40.499 ip domain-name l100.example | 15:47:41.201 no ip domain-name l100.exam...
port49d answering: a new break-glass login over SSH: no session: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain [port49: redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"], redeem deny token_not_found [rem_addr "172.100.100.1", port "0"]]
port49d answering: console before the login: the console showed: User Access Verification nx1 login:
port49d answering: break-glass on the console: refused: Login incorrect User Access Verification login: [port49: redeem deny token_not_found [rem_addr "", port "3000"]]
port49d answering: typed on the console: attached 15:48:34.208 | 15:48:34.672 breakglass | 15:48:35.119 <secret> | detached about 15:48:41.488
port49d stopped: a new break-glass login over SSH (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
port49d stopped: console before the login: the console showed: Password: Login incorrect User Access Verification login:
port49d stopped: break-glass on the console: session: nx1#
port49d stopped: on the console (`terminal length 0`)
port49d stopped: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
port49d stopped: on the console (`configure`): Enter configuration commands, one per line. End with CNTL/Z.
port49d stopped: on the console (`ip domain-name l100.example`)
port49d stopped: on the console (`no ip domain-name l100.example`)
port49d stopped: on the console (`end`)
port49d stopped: on the console (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[###### ] 13%[###### ] 14%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[########...
console: logout (`exit`): the login prompt came back (username)
port49d stopped: typed on the console: attached 15:48:42.976 | 15:48:43.441 | 15:48:46.799 breakglass | 15:48:47.225 <secret> | 15:48:47.834 terminal length 0 | 15:48:47.935 show version | 15:48:48.738 configure | 15:48:48.839 ip domain-name l100.example | 15:48:49.040 no ip dom...
port49d answering ERROR: a new break-glass login over SSH: session [port49: redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], redeem deny store_unavailable [rem_addr "172.100.100.1", port "0"], authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: a command on that session (`show version`): Error: AAA authorization failed AAA_AUTHOR_STATUS_METHOD=16(0x10) [port49: authorize_command deny store_unavailable [rem_addr "172.100.100.1", port "", method tacacsplus]]
port49d answering ERROR: console before the login: the console showed: User Access Verification nx1 login:
port49d answering ERROR: break-glass on the console: session: nx1# [port49: redeem deny store_unavailable [rem_addr "", port "3000"], redeem deny store_unavailable [rem_addr "", port "3000"]]
port49d answering ERROR: on the console (`terminal length 0`)
port49d answering ERROR: on the console (`show version`): Cisco Nexus Operating System (NX-OS) Software TAC support: http://www.cisco.com/tac Documents: http://www.cisco.com/en/US/products/ps9372/tsd_products_support_series_home.html Copyright (c) 2002-2023, Cisco Systems, Inc. All rights reserved...
port49d answering ERROR: on the console (`configure`): Enter configuration commands, one per line. End with CNTL/Z.
port49d answering ERROR: on the console (`ip domain-name l100.example`)
port49d answering ERROR: on the console (`no ip domain-name l100.example`)
port49d answering ERROR: on the console (`end`)
port49d answering ERROR: on the console (`copy running-config startup-config`): [# ] 0%[# ] 1%[# ] 2%[## ] 3%[## ] 4%[### ] 5%[### ] 6%[### ] 7%[#### ] 8%[#### ] 9%[##### ] 10%[##### ] 11%[##### ] 12%[###### ] 13%[###### ] 14%[###### ] 14%[####### ] 15%[####### ] 16%[####### ] 17%[######## ] 18%[######## ] 19%[########...
console: logout (`exit`): the login prompt came back (username)
port49d answering ERROR: typed on the console: attached 15:48:55.925 | 15:48:56.391 breakglass | 15:48:56.835 <secret> | 15:48:57.945 terminal length 0 | 15:48:58.547 show version | 15:48:59.850 configure | 15:49:00.452 ip domain-name l100.example | 15:49:01.154 no ip domain-name l100.e...
```
