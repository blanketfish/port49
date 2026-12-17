# L59-files — juniper_vjunos-router

- **Date measured:** 2026-12-17
- **Platform:** juniper_vjunos-router (containerlab node `srx1`, 172.100.100.21)
- **Image version:** vJunos-router 23.4R2-S2.1 (`vrnetlab/juniper_vjunos-router:23.4R2-S2.1`)
- **Topology:** `tests/lab/topologies/vjunos.clab.yml`
- **Capture:** `tests/lab/evidence/L59-files-juniper_vjunos-router.pcap` — 4334 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L59-files-juniper_vjunos-router.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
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
| scp /config | file read | 3078 bytes; err <nil> |
| sftp staged | file read | 13 bytes; marker true; err <nil> |
| sftp /config | file read | 3078 bytes; err <nil> |
| ftp staged | file read | 13 bytes; marker true; err <nil> |
| ftp /config | file read | 3078 bytes; err <nil> |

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
Dec 17 19:28:22.938942 authd process starting, pid 16997 mode 2
Dec 17 19:28:22.938984 <LONG>
Dec 17 19:28:22.938990 enter <LONG>
Dec 17 19:28:22.938993 radius-server-name config init successful
Dec 17 19:28:22.938995 <LONG>: result=SUCCESS
Dec 17 19:28:22.938997 created authd_radius_module
Dec 17 19:28:23.097160 gx-plus: diameter-app initial config: success
Dec 17 19:28:23.097183 gx-plus: engine created
Dec 17 19:28:23.097188 LDAP:AUTH: create LDAP module
Dec 17 19:28:23.097192 LDAP:CONFIG: result=SUCCESS
Dec 17 19:28:23.097194 Local : enter <LONG>
Dec 17 19:28:23.097196 Local : start <LONG>
Dec 17 19:28:23.097199 Local : created authd local module
Dec 17 19:28:23.097213 clearStats nas5g clear nas5g stats
Dec 17 19:28:23.097218 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 19:28:23.097220 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 19:28:23.097224 createPeriodTimer nas5g timer period 1 sec
Dec 17 19:28:23.097239 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 19:28:23.097241 SECURID:AUTH: create ACE module
Dec 17 19:28:23.097256 Entering AceInitializeEx()
Dec 17 19:28:23.177790 Leaving AceInitializeEx()
Dec 17 19:28:23.177872 Framework : enter authd_state_timer_init
Dec 17 19:28:23.178280 authd_config_read: old seq 0 and new one 32
Dec 17 19:28:23.178671  Termintate-code: no configuration
Dec 17 19:28:23.178694 host-name changed in system config
Dec 17 19:28:23.178707 Extensible Services mode turned OFF
Dec 17 19:28:23.178719 DTCP Only CLI is OFF
Dec 17 19:28:23.178723 Radius flow-tap policy name is cleared
Dec 17 19:28:23.178726  <LONG>: no configuration
Dec 17 19:28:23.178728 <LONG>: action 0
Dec 17 19:28:23.178731 AaaService::configRead
Dec 17 19:28:23.178732 readChassisApmConfig: aggregated mode, check = 0
Dec 17 19:28:23.178751 AaaService::configReadAccess
Dec 17 19:28:23.178798 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:28:23.178806 AaaService::RoutingContextConfig::ctor
Dec 17 19:28:23.178809 AaaService::RoutingContextConfig::ctor
Dec 17 19:28:23.178812 AaaService::RoutingContextConfig::ctor
Dec 17 19:28:23.178815 AaaService::RoutingContextConfig::ctor
Dec 17 19:28:23.178818 AaaService::RoutingContextConfig::ctor
Dec 17 19:28:23.178821 <LONG>: no tunnel-switch profiles configured
Dec 17 19:28:23.178824 configReadAaaOptions: no aaa options configured
Dec 17 19:28:23.178827 clearAllAaaOptionEntry
Dec 17 19:28:23.178829 AaaService::configReadAaaAttachment
Dec 17 19:28:23.178834 AaaService::configReadAaaAttachment: check 0
Dec 17 19:28:23.178837 <LONG>:6675: deleting vrf table
Dec 17 19:28:23.178843 RoutingContextConfig::ctor
Dec 17 19:28:23.178846 RoutingContextConfig::ctor
Dec 17 19:28:23.178860 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:28:23.178863 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:28:23.178970 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 19:28:23.178974 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 19:28:23.178977 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:28:23.178980  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:28:23.178983  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:28:23.178986 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:28:23.179107 Next routing instance index is 2
Dec 17 19:28:23.179114 Assigning index=2 to routingInstance mgmt_junos
Dec 17 19:28:23.179123 RoutingContextConfig::ctor
Dec 17 19:28:23.179178 RoutingContextConfig::ctor
Dec 17 19:28:23.179210 <LONG>:6605 Added VRF to table default; 0
Dec 17 19:28:23.179214 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 19:28:23.179216 <LONG>::<LONG>: check 0
Dec 17 19:28:23.179219  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:28:23.179222 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:28:23.179225 Reusing already assigned index 1 for routing instance default
Dec 17 19:28:23.179231 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:28:23.179233 <LONG>: action 0
Dec 17 19:28:23.179242 <LONG>: empty auth_profile_tree
Dec 17 19:28:23.179244 <LONG>: no access profiles, clean up
Dec 17 19:28:23.179248 <LONG>
Dec 17 19:28:23.179255 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:28:23.179261 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:28:23.179263 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 19:28:23.179265 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:28:23.179267 <LONG>: check 0, retVal 1
Dec 17 19:28:23.179331 configDone not initializing APM
Dec 17 19:28:23.179573 === Configuration load succeeded ===
Dec 17 19:28:23.186541 Framework : : SNMP Mib Tables init
Dec 17 19:28:23.188646 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:28:23.188662 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:28:23.188670 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:28:23.188672 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:28:23.188678 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:28:23.188687 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:28:23.188694 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:28:23.188696 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:28:23.188702 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:28:23.188708 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 19:28:23.188714 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:28:23.191745 <LONG> opened
Dec 17 19:28:23.191751 Read persistent Address Reservations
Dec 17 19:28:23.191775 Startup: ISSU State is IDLE
Dec 17 19:28:23.191901 <LONG>: 0 server names garbage collected
Dec 17 19:28:23.192507 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:28:23.224101 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:28:23.224126 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:28:23.235723 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 19:28:23.235780 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:23.235786 <LONG>:6198: JSRC connect()
Dec 17 19:28:23.235790 gx-plus: recovery: cold-boot
Dec 17 19:28:23.235794 gx-plus: sync-event: cold-boot: activated
Dec 17 19:28:23.235799 <LONG>: restore-complete
Dec 17 19:28:23.235827 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 19:28:23.235837 NASREQ connect()
Dec 17 19:28:23.235839 S6a: recovery complete
Dec 17 19:28:23.235843 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 19:28:23.235847 Enter <LONG>
Dec 17 19:28:23.235871 authd_unix_ipc_setup: ipc done sockfd is 65
Dec 17 19:28:23.235893 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:28:23.235910 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:28:23.235924 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:28:23.235937 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:28:23.235950 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:28:23.235963 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:28:23.235975 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:28:23.235989 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:28:23.236002 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:28:23.236012 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:28:23.236024 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 19:28:23.236035 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:28:23.236050 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:28:23.236062 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:28:23.236074 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:28:23.236100 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:28:23.236116 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 67
Dec 17 19:28:23.246499 ### GRES: done:
Dec 17 19:28:24.939822 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:26.940847 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:28.942056 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:30.943118 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:32.943628 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:34.944070 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:36.944578 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:21  srx1 auditd[14319]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:28:22  srx1 authd[16997]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:28:23  srx1 authd[16997]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:28:23  srx1 authd[16997]: Startup: ISSU State is IDLE
Dec 17 19:28:23  srx1 authd[16997]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:28:23  srx1 authd[16997]: LIBDFCD client registered.
Dec 17 19:28:26  srx1 auditd[14319]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:28:31  srx1 auditd[14319]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:28:36  srx1 auditd[14319]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:28:38  srx1 mgd[16512]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=18 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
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
Dec 17 19:28:43 srx1 clear-log[17552]: logfile cleared
Dec 17 19:28:50.874852 authd process starting, pid 18034 mode 2
Dec 17 19:28:50.874891 <LONG>
Dec 17 19:28:50.874896 enter <LONG>
Dec 17 19:28:50.874899 radius-server-name config init successful
Dec 17 19:28:50.874901 <LONG>: result=SUCCESS
Dec 17 19:28:50.874903 created authd_radius_module
Dec 17 19:28:50.889284 gx-plus: diameter-app initial config: success
Dec 17 19:28:50.889306 gx-plus: engine created
Dec 17 19:28:50.889310 LDAP:AUTH: create LDAP module
Dec 17 19:28:50.889313 LDAP:CONFIG: result=SUCCESS
Dec 17 19:28:50.889316 Local : enter <LONG>
Dec 17 19:28:50.889318 Local : start <LONG>
Dec 17 19:28:50.889320 Local : created authd local module
Dec 17 19:28:50.889334 clearStats nas5g clear nas5g stats
Dec 17 19:28:50.889339 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 19:28:50.889342 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 19:28:50.889355 createPeriodTimer nas5g timer period 1 sec
Dec 17 19:28:50.889359 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 19:28:50.889361 SECURID:AUTH: create ACE module
Dec 17 19:28:50.889377 Entering AceInitializeEx()
Dec 17 19:28:50.969457 Leaving AceInitializeEx()
Dec 17 19:28:50.969538 Framework : enter authd_state_timer_init
Dec 17 19:28:50.969927 authd_config_read: old seq 0 and new one 34
Dec 17 19:28:50.969993  Termintate-code: no configuration
Dec 17 19:28:50.970019 host-name changed in system config
Dec 17 19:28:50.970033 Extensible Services mode turned OFF
Dec 17 19:28:50.970083 DTCP Only CLI is OFF
Dec 17 19:28:50.970088 Radius flow-tap policy name is cleared
Dec 17 19:28:50.970092  <LONG>: no configuration
Dec 17 19:28:50.970094 <LONG>: action 0
Dec 17 19:28:50.970096 AaaService::configRead
Dec 17 19:28:50.970098 readChassisApmConfig: aggregated mode, check = 0
Dec 17 19:28:50.970116 AaaService::configReadAccess
Dec 17 19:28:50.970184 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:28:50.970188 AaaService::RoutingContextConfig::ctor
Dec 17 19:28:50.970191 AaaService::RoutingContextConfig::ctor
Dec 17 19:28:50.970194 AaaService::RoutingContextConfig::ctor
Dec 17 19:28:50.970197 AaaService::RoutingContextConfig::ctor
Dec 17 19:28:50.970200 AaaService::RoutingContextConfig::ctor
Dec 17 19:28:50.970204 <LONG>: no tunnel-switch profiles configured
Dec 17 19:28:50.970207 configReadAaaOptions: no aaa options configured
Dec 17 19:28:50.970209 clearAllAaaOptionEntry
Dec 17 19:28:50.970212 AaaService::configReadAaaAttachment
Dec 17 19:28:50.970217 AaaService::configReadAaaAttachment: check 0
Dec 17 19:28:50.970220 <LONG>:6675: deleting vrf table
Dec 17 19:28:50.970227 RoutingContextConfig::ctor
Dec 17 19:28:50.970230 RoutingContextConfig::ctor
Dec 17 19:28:50.970244 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:28:50.970247 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:28:50.970356 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 19:28:50.970360 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 19:28:50.970363 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:28:50.970366  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:28:50.970369  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:28:50.970372 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:28:50.970530 Next routing instance index is 3
Dec 17 19:28:50.970534 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 19:28:50.970547 RoutingContextConfig::ctor
Dec 17 19:28:50.970551 RoutingContextConfig::ctor
Dec 17 19:28:50.970578 <LONG>:6605 Added VRF to table default; 0
Dec 17 19:28:50.970581 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 19:28:50.970584 <LONG>::<LONG>: check 0
Dec 17 19:28:50.970587  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:28:50.970590 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:28:50.970592 Reusing already assigned index 1 for routing instance default
Dec 17 19:28:50.970598 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:28:50.970600 <LONG>: action 0
Dec 17 19:28:50.970608 <LONG>: empty auth_profile_tree
Dec 17 19:28:50.970610 <LONG>: no access profiles, clean up
Dec 17 19:28:50.970614 <LONG>
Dec 17 19:28:50.970621 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:28:50.970626 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:28:50.970629 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 19:28:50.970631 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:28:50.970633 <LONG>: check 0, retVal 1
Dec 17 19:28:50.970697 configDone not initializing APM
Dec 17 19:28:50.970865 === Configuration load succeeded ===
Dec 17 19:28:50.976569 Framework : : SNMP Mib Tables init
Dec 17 19:28:50.978662 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:28:50.978677 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:28:50.978685 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:28:50.978687 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:28:50.978693 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:28:50.978702 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:28:50.978709 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:28:50.978711 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:28:50.978717 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:28:50.978723 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 19:28:50.978729 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:28:50.979071 <LONG> opened
Dec 17 19:28:50.979075 Read persistent Address Reservations
Dec 17 19:28:50.979099 Startup: ISSU State is IDLE
Dec 17 19:28:50.979247 <LONG>: 0 server names garbage collected
Dec 17 19:28:50.979552 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:28:51.010745 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:28:51.010771 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:28:51.019373 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 19:28:51.019491 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:51.019500 <LONG>:6198: JSRC connect()
Dec 17 19:28:51.019503 gx-plus: recovery: process restart
Dec 17 19:28:51.019509 gx-plus: sync-event: warm-boot: activated
Dec 17 19:28:51.019520 <LONG>: restore-complete
Dec 17 19:28:51.019550 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 19:28:51.019570 NASREQ connect()
Dec 17 19:28:51.019573 S6a: recovery complete
Dec 17 19:28:51.019577 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 19:28:51.019582 Enter <LONG>
Dec 17 19:28:51.019612 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 19:28:51.019641 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:28:51.019661 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:28:51.019678 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:28:51.019694 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:28:51.019708 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:28:51.019723 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:28:51.019742 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:28:51.019756 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:28:51.019772 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:28:51.019786 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:28:51.019800 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 19:28:51.019814 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:28:51.019833 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:28:51.019848 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:28:51.019863 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:28:51.019897 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:28:51.019915 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 19:28:51.030199 ### GRES: done:
Dec 17 19:28:52.875797 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:54.876656 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:56.877475 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:58.879106 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:29:00.880284 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:29:02.880752 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:29:04.881316 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:28:46  srx1 auditd[14319]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:28:50  srx1 authd[18034]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:28:50  srx1 authd[18034]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:28:50  srx1 authd[18034]: Startup: ISSU State is IDLE
Dec 17 19:28:50  srx1 authd[18034]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:28:51  srx1 authd[18034]: LIBDFCD client registered.
Dec 17 19:28:51  srx1 auditd[14319]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:28:56  srx1 auditd[14319]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:29:01  srx1 auditd[14319]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:29:06  srx1 mgd[17551]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
Dec 17 19:29:06  srx1 auditd[14319]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
--- match mgd:

filter drops: facility=18 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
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

