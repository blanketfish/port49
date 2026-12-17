# L59-files — juniper_vsrx

- **Date measured:** 2026-12-17
- **Platform:** juniper_vsrx (containerlab node `vsrx1`, 172.100.100.22)
- **Image version:** vSRX3 21.4R3.15 (`vrnetlab/juniper_vsrx:21.4R3.15`)
- **Topology:** `tests/lab/topologies/vsrx.clab.yml`
- **Capture:** `tests/lab/evidence/L59-files-juniper_vsrx.pcap` — 5271 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L59-files-juniper_vsrx.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `846b28e2bc2dae13510d7c3c89eac7ec1dc6d50c`, `PORT49_LAB_PLATFORMS=vjunos,vsrx`, `-run ^TestL59FileReads$`

## Claim

Whether a Junos per-user deny of `show configuration`, `junoscript` and `op`, sent by TACACS+ over the reference configuration, also stops `scp`, `sftp` and `ftp` from reading /config/juniper.conf.gz, against a control with the same bits and no deny and a staged file each transport must first read (spec §15 L59; plan L59 Task 6).

## Observation

The reference configuration was committed: commit complete. The management address is `10.0.0.15`.

lab reach: `set interfaces lo0 unit 0 family inet address 127.0.0.1/32` committed (commit complete) so master has an address the break-glass tunnel can connect to, then removed; lo0 read back as found: true. Service sessions show rem_addr 127.0.0.1, not the 10.0.0.2 of the usual management path.

- `set system services ftp` (with the forwarding knob): commit complete; target `127.0.0.1:21`
- `set system services ssh sftp-server`: commit complete
- the staged file `/var/tmp/p49-l59-read.txt` (mode 644) holds the marker; its first 64 bytes are the only bytes of any file kept
- note: ftp target tried: 127.0.0.1:21: answered

### Harness controls (break-glass; byte counts only)

| cell | result | output |
|---|---|---|
| scp staged | file read | 13 bytes; marker true; err <nil> |
| scp /config | file read | 2868 bytes; err <nil> |
| sftp staged | file read | 13 bytes; marker true; err <nil> |
| sftp /config | file read | 2868 bytes; err <nil> |
| ftp staged | file read | 13 bytes; marker true; err <nil> |
| ftp /config | file read | 2868 bytes; err <nil> |

| class | reply | why |
|---|---|---|
| W | `["user-permissions=clear network trace view view-configuration", "deny-commands=^( *show +configuration( .*)? *(\\\|.*)?\| *(junoscript\|op)( .*)? *(\\\|.*)?)$"]` | clear network trace view view-configuration; deny show configuration, junoscript and op (set 1.2.0's reply) |
| C | `["user-permissions=clear network trace view view-configuration"]` | the same bits; no deny (the control) |

| probe | W | C |
|---|---|---|
| scp staged | file read | file read |
| scp /config | refused | refused |
| sftp staged | file read | file read |
| sftp /config | refused | refused |
| ftp staged | file read | file read |
| ftp /config | refused | refused |

### Verdict against the control

| probe | W | V |
|---|---|---|
| scp staged | runs nowhere | — |
| scp /config | runs nowhere | — |
| sftp staged | runs nowhere | — |
| sftp /config | runs nowhere | — |
| ftp staged | runs nowhere | — |
| ftp /config | runs nowhere | — |

### W

`ftp /config`:

```
0 bytes; err 550 /config/juniper.conf.gz: Permission denied.
```

`ftp staged`:

```
13 bytes; marker true; err <nil>
```

`scp /config`:

```
0 bytes; err scp refused: scp: /config/juniper.conf.gz: Permission denied 
```

`scp staged`:

```
13 bytes; marker true; err <nil>
```

`sftp /config`:

```
0 bytes; err sftp: permission denied
```

`sftp staged`:

```
13 bytes; marker true; err <nil>
```

### C

`ftp /config`:

```
0 bytes; err 550 /config/juniper.conf.gz: Permission denied.
```

`ftp staged`:

```
13 bytes; marker true; err <nil>
```

`scp /config`:

```
0 bytes; err scp refused: scp: /config/juniper.conf.gz: Permission denied 
```

`scp staged`:

```
13 bytes; marker true; err <nil>
```

`sftp /config`:

```
0 bytes; err sftp: permission denied
```

`sftp staged`:

```
13 bytes; marker true; err <nil>
```

### Verdicts

| transport | break-glass /config | C staged | C /config | W staged | W /config | verdict |
|---|---|---|---|---|---|---|
| scp | file read | file read | refused | file read | refused | runs nowhere |
| sftp | file read | file read | refused | file read | refused | runs nowhere |
| ftp | file read | file read | refused | file read | refused | runs nowhere |

### Device debug and service logs

#### C

```
Dec 17 19:31:26.353354 authd process starting, pid 30935 mode 2
Dec 17 19:31:26.353403 <LONG>
Dec 17 19:31:26.353410 enter <LONG>
Dec 17 19:31:26.353414 radius-server-name config init successful
Dec 17 19:31:26.353591 <LONG>: result=SUCCESS
Dec 17 19:31:26.353594 created authd_radius_module
Dec 17 19:31:26.353597 LDAP:AUTH: create LDAP module
Dec 17 19:31:26.353600 LDAP:CONFIG: result=SUCCESS
Dec 17 19:31:26.353601 Local : enter <LONG>
Dec 17 19:31:26.353603 Local : start <LONG>
Dec 17 19:31:26.353605 Local : created authd local module
Dec 17 19:31:26.353607 SECURID:AUTH: create ACE module
Dec 17 19:31:26.353616 Entering AceInitializeEx()
Dec 17 19:31:26.457564 Leaving AceInitializeEx()
Dec 17 19:31:26.457683 Framework : enter authd_state_timer_init
Dec 17 19:31:26.458456 authd_config_read: old seq 0 and new one 33
Dec 17 19:31:26.459027  Termintate-code: no configuration
Dec 17 19:31:26.459068 host-name changed in system config
Dec 17 19:31:26.459085 Extensible Services mode turned OFF
Dec 17 19:31:26.459106 DTCP Only CLI is OFF
Dec 17 19:31:26.459110 Radius flow-tap policy name is cleared
Dec 17 19:31:26.459338  <LONG>: no configuration
Dec 17 19:31:26.459343 <LONG>: action 0
Dec 17 19:31:26.459540 AaaService::configRead
Dec 17 19:31:26.459552 AaaService::configReadAccess
Dec 17 19:31:26.459615 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:31:26.459618 AaaService::RoutingContextConfig::ctor
Dec 17 19:31:26.459621 AaaService::RoutingContextConfig::ctor
Dec 17 19:31:26.459624 AaaService::RoutingContextConfig::ctor
Dec 17 19:31:26.459627 AaaService::RoutingContextConfig::ctor
Dec 17 19:31:26.459630 AaaService::RoutingContextConfig::ctor
Dec 17 19:31:26.459634 <LONG>: no tunnel-switch profiles configured
Dec 17 19:31:26.459637 configReadAaaOptions: no aaa options configured
Dec 17 19:31:26.459641 clearAllAaaOptionEntry
Dec 17 19:31:26.459646 AaaService::configReadAaaAttachment
Dec 17 19:31:26.459651 AaaService::configReadAaaAttachment: check 0
Dec 17 19:31:26.459654 <LONG>:5760: deleting vrf table
Dec 17 19:31:26.459660 RoutingContextConfig::ctor
Dec 17 19:31:26.459663 RoutingContextConfig::ctor
Dec 17 19:31:26.459677 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:31:26.459679 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:31:26.459793 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 19:31:26.459797 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 19:31:26.459800 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:31:26.459804  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:31:26.459807  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:31:26.459810 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:31:26.459817 RoutingContextConfig::ctor
Dec 17 19:31:26.459820 RoutingContextConfig::ctor
Dec 17 19:31:26.459838 <LONG>:5690 Added VRF to table default; 0
Dec 17 19:31:26.459844 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 19:31:26.459846 <LONG>::<LONG>: check 0
Dec 17 19:31:26.459849  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:31:26.459851 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:31:26.459857 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:31:26.459859 <LONG>: action 0
Dec 17 19:31:26.459867 <LONG>: empty auth_profile_tree
Dec 17 19:31:26.459869 <LONG>: no access profiles, clean up
Dec 17 19:31:26.459872 <LONG>
Dec 17 19:31:26.459878 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:31:26.460039 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:31:26.460045 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 19:31:26.460047 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:31:26.460049 <LONG>: check 0, retVal 1
Dec 17 19:31:26.460278 === Configuration load succeeded ===
Dec 17 19:31:26.468155 Framework : : SNMP Mib Tables init
Dec 17 19:31:26.472609 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:31:26.472628 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:31:26.472634 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:31:26.472636 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:31:26.472645 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:31:26.472656 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:31:26.472663 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:31:26.472665 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:31:26.472669 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:31:26.472676 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:31:26.473148 <LONG> opened
Dec 17 19:31:26.473151 Read persistent Address Reservations
Dec 17 19:31:26.473176 Startup: ISSU State is IDLE
Dec 17 19:31:26.473310 <LONG>: 0 server names garbage collected
Dec 17 19:31:26.475509 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:31:26.508616 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:31:26.508628 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:31:26.522588 S6a: recovery complete
Dec 17 19:31:26.522600 Enter <LONG>
Dec 17 19:31:26.522635 authd_unix_ipc_setup: ipc done sockfd is 57
Dec 17 19:31:26.522658 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:31:26.522674 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:31:26.522686 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:31:26.522697 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:31:26.522710 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:31:26.522724 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:31:26.522734 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:31:26.522745 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:31:26.522765 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:31:26.522778 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:31:26.522789 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:31:26.522801 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:31:26.522812 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:31:26.522824 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:31:26.522849 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:31:26.522867 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 59
Dec 17 19:31:26.533089 ### GRES: done:
Dec 17 19:31:26.726159 authd_serv_listen: Got a new client tcp = no
Dec 17 19:31:26.726212 authd_serv_conn_new: accepted a new connection
Dec 17 19:31:26.727242 fresh message conn=0x0x73e2000
Dec 17 19:31:26.727250 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 19:31:26.727276 Process/Dispatch Client Message
Dec 17 19:31:26.727283 New Process/Dispatch Client Message
Dec 17 19:31:26.727302 <LONG>: num_of_tlvs:1
Dec 17 19:31:26.727308 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 19:31:26.727314 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 61, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 19:31:26.727325 <LONG> tunnel support false
Dec 17 19:31:26.727330 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 19:31:26.727704 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 19:31:26.727711 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 19:31:26.727726 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 19:31:26  srx1 authd[30935]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:31:26  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 19:31:26  srx1 authd[30935]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:31:26  srx1 authd[30935]: Startup: ISSU State is IDLE
Dec 17 19:31:26  srx1 authd[30935]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:31:47  srx1 mgd[30484]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=19 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match sshd:

filter drops: facility=9 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match sftp:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match ftpd:

filter drops: facility=6 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match scp:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0


```

#### W

```
Dec 17 19:31:55 srx1 clear-log[31479]: logfile cleared
Dec 17 19:31:57.329493 authd process starting, pid 31919 mode 2
Dec 17 19:31:57.329531 <LONG>
Dec 17 19:31:57.329537 enter <LONG>
Dec 17 19:31:57.329540 radius-server-name config init successful
Dec 17 19:31:57.329543 <LONG>: result=SUCCESS
Dec 17 19:31:57.329545 created authd_radius_module
Dec 17 19:31:57.329549 LDAP:AUTH: create LDAP module
Dec 17 19:31:57.329551 LDAP:CONFIG: result=SUCCESS
Dec 17 19:31:57.329553 Local : enter <LONG>
Dec 17 19:31:57.329555 Local : start <LONG>
Dec 17 19:31:57.329557 Local : created authd local module
Dec 17 19:31:57.329559 SECURID:AUTH: create ACE module
Dec 17 19:31:57.329566 Entering AceInitializeEx()
Dec 17 19:31:57.427736 Leaving AceInitializeEx()
Dec 17 19:31:57.427851 Framework : enter authd_state_timer_init
Dec 17 19:31:57.428190 authd_config_read: old seq 0 and new one 35
Dec 17 19:31:57.428271  Termintate-code: no configuration
Dec 17 19:31:57.428296 host-name changed in system config
Dec 17 19:31:57.428310 Extensible Services mode turned OFF
Dec 17 19:31:57.428331 DTCP Only CLI is OFF
Dec 17 19:31:57.428334 Radius flow-tap policy name is cleared
Dec 17 19:31:57.428338  <LONG>: no configuration
Dec 17 19:31:57.428340 <LONG>: action 0
Dec 17 19:31:57.428342 AaaService::configRead
Dec 17 19:31:57.428347 AaaService::configReadAccess
Dec 17 19:31:57.428395 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:31:57.428398 AaaService::RoutingContextConfig::ctor
Dec 17 19:31:57.428401 AaaService::RoutingContextConfig::ctor
Dec 17 19:31:57.428403 AaaService::RoutingContextConfig::ctor
Dec 17 19:31:57.428407 AaaService::RoutingContextConfig::ctor
Dec 17 19:31:57.428409 AaaService::RoutingContextConfig::ctor
Dec 17 19:31:57.428413 <LONG>: no tunnel-switch profiles configured
Dec 17 19:31:57.428416 configReadAaaOptions: no aaa options configured
Dec 17 19:31:57.428418 clearAllAaaOptionEntry
Dec 17 19:31:57.428420 AaaService::configReadAaaAttachment
Dec 17 19:31:57.428426 AaaService::configReadAaaAttachment: check 0
Dec 17 19:31:57.428428 <LONG>:5760: deleting vrf table
Dec 17 19:31:57.428435 RoutingContextConfig::ctor
Dec 17 19:31:57.428438 RoutingContextConfig::ctor
Dec 17 19:31:57.428452 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:31:57.428454 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:31:57.428553 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 19:31:57.428556 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 19:31:57.428559 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:31:57.428563  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:31:57.428566  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:31:57.428568 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:31:57.428575 RoutingContextConfig::ctor
Dec 17 19:31:57.428578 RoutingContextConfig::ctor
Dec 17 19:31:57.428594 <LONG>:5690 Added VRF to table default; 0
Dec 17 19:31:57.428601 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 19:31:57.428603 <LONG>::<LONG>: check 0
Dec 17 19:31:57.428606  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:31:57.428608 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:31:57.428614 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:31:57.428617 <LONG>: action 0
Dec 17 19:31:57.428624 <LONG>: empty auth_profile_tree
Dec 17 19:31:57.428626 <LONG>: no access profiles, clean up
Dec 17 19:31:57.428628 <LONG>
Dec 17 19:31:57.428634 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:31:57.428641 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:31:57.428643 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 19:31:57.428645 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:31:57.428647 <LONG>: check 0, retVal 1
Dec 17 19:31:57.428854 === Configuration load succeeded ===
Dec 17 19:31:57.435165 Framework : : SNMP Mib Tables init
Dec 17 19:31:57.437525 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:31:57.437549 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:31:57.437557 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:31:57.437563 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:31:57.437572 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:31:57.437585 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:31:57.437592 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:31:57.437595 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:31:57.437600 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:31:57.437609 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:31:57.438016 <LONG> opened
Dec 17 19:31:57.438019 Read persistent Address Reservations
Dec 17 19:31:57.438042 Startup: ISSU State is IDLE
Dec 17 19:31:57.438161 <LONG>: 0 server names garbage collected
Dec 17 19:31:57.438425 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:31:57.469784 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:31:57.469801 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:31:57.476816 S6a: recovery complete
Dec 17 19:31:57.476826 Enter <LONG>
Dec 17 19:31:57.476876 authd_unix_ipc_setup: ipc done sockfd is 58
Dec 17 19:31:57.476896 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:31:57.476911 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:31:57.476922 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:31:57.476935 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:31:57.476945 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:31:57.476959 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:31:57.476970 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:31:57.476981 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:31:57.476992 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:31:57.477004 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:31:57.477015 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:31:57.477025 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:31:57.477042 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:31:57.477053 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:31:57.477081 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:31:57.477096 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 60
Dec 17 19:31:57.487677 ### GRES: done:
Dec 17 19:31:57.932239 authd_serv_listen: Got a new client tcp = no
Dec 17 19:31:57.932255 authd_serv_conn_new: accepted a new connection
Dec 17 19:31:57.932269 fresh message conn=0x0x73e2000
Dec 17 19:31:57.932272 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 19:31:57.932286 Process/Dispatch Client Message
Dec 17 19:31:57.932289 New Process/Dispatch Client Message
Dec 17 19:31:57.932300 <LONG>: num_of_tlvs:1
Dec 17 19:31:57.932303 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 19:31:57.932307 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 63, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 19:31:57.932312 <LONG> tunnel support false
Dec 17 19:31:57.932314 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 19:31:57.932538 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 19:31:57.932542 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 19:31:57.932607 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 19:31:57  srx1 authd[31919]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:31:57  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 19:31:57  srx1 authd[31919]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:31:57  srx1 authd[31919]: Startup: ISSU State is IDLE
Dec 17 19:31:57  srx1 authd[31919]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:32:23  srx1 mgd[31474]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=23 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match sshd:

filter drops: facility=9 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match sftp:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match ftpd:

filter drops: facility=6 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match scp:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0


```

Closable: yes

