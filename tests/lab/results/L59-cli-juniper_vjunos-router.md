# L59-cli — juniper_vjunos-router

- **Date measured:** 2026-12-17
- **Platform:** juniper_vjunos-router (containerlab node `srx1`, 172.100.100.21)
- **Image version:** vJunos-router 23.4R2-S2.1 (`vrnetlab/juniper_vjunos-router:23.4R2-S2.1`)
- **Topology:** `tests/lab/topologies/vjunos.clab.yml`
- **Capture:** `tests/lab/evidence/L59-cli-juniper_vjunos-router.pcap` — 7720 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L59-cli-juniper_vjunos-router.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `846b28e2bc2dae13510d7c3c89eac7ec1dc6d50c`, `PORT49_LAB_PLATFORMS=vjunos,vsrx`, `-run ^TestL59CLI$`

## Claim

Whether a Junos per-user deny stops `xml-mode netconf need-trailer` on a device whose NETCONF service is off, and whether `| save` and the pager's `s` write a file for the narrow readonly and for the readonly denying `show configuration`, each against a control with the same bits and no deny (spec §15 L59; plan L59 Task 7).

## Observation

The reference configuration was committed: commit complete.

- `delete system services netconf`: commit complete
- note: the NETCONF stanza before the delete: set system services netconf ssh
- note: NETCONF off after the delete: no listener on port 830, and the dial ended without a hello: SSH to the NETCONF port 830: ssh: handshake failed: read tcp 172.100.100.1:46038->172.100.100.21:830: read: connection reset by peer
- note: after the restore a break-glass NETCONF hello came back on port 830 (and, where the stanza was read before, it reads the same)

### NETCONF off

| class | reply | why |
|---|---|---|
| W | `["user-permissions=clear network trace view view-configuration", "deny-commands=^( *show +configuration( .*)? *(\\\|.*)?\| *(junoscript\|op)( .*)? *(\\\|.*)?)$"]` | clear network trace view view-configuration; deny show configuration, junoscript and op (set 1.2.0's reply) |
| C | `["user-permissions=clear network trace view view-configuration"]` | the same bits; no deny (the control) |

| probe | W | C |
|---|---|---|
| entry: xml-mode netconf need-trailer | refused | hello |
| xml-mode netconf need-trailer: get-configuration | — | result |

### Verdict against the control

| probe | W | V |
|---|---|---|
| entry: xml-mode netconf need-trailer | deny | — |
| xml-mode netconf need-trailer: get-configuration | deny | — |

### W

`entry: xml-mode netconf need-trailer`:

```
xml-mode
              ^
unknown command.
alice02@srx1> xml-mode   netconf
              ^
unknown command.
alice02@srx1> xml-modenetconf   need-trailer
              ^
unknown command.
… (2 more lines)
```

### C

`entry: xml-mode netconf need-trailer`:

```
xml-mode netconf need-trailer 
<!-- No zombies were killed during the creation of this user interface -->
<!-- user remote, class j-p49-remote -->
<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
  <capabilities>
    <capability>urn:ietf:params:netconf:base:1.0</capability>
    <capability>urn:ietf:params:netconf:capability:candidate:1.0</capability>
    <capability>urn:ietf:params:netconf:capability:confirmed-commit:1.0</capability>
    <capability>urn:ietf:params:netconf:capability:validate:1.0</capability>
… (15 more lines)
```

`xml-mode netconf need-trailer: get-configuration`:

```
<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:junos="http://xml.juniper.net/junos/23.4R2-S2.1/junos">
<configuration xmlns="http://xml.juniper.net/xnm/1.1/xnm" junos:changed-seconds="1797536112" junos:changed-localtime="2026-12-17 19:35:12 UTC">
    <system>
        <host-name>srx1</host-name>
    </system>
</configuration>
</rpc-reply>
]]>]]>
```

### `| save` and the pager's `s`

| class | reply | why |
|---|---|---|
| N | `["user-permissions=view view-configuration", "deny-commands=^.*$", "allow-commands=^show( .*)?$"]` | view view-configuration; deny every command but show (the narrow readonly) |
| Cn | `["user-permissions=view view-configuration"]` | the same bits; no deny (the control for N) |
| R | `["user-permissions=view", "deny-commands=^( *show +configuration( .*)? *(\\\|.*)?\| *(help\|quit\|exit\|file\|load\|op\|request\|save\|scp\|set\|start\|test\|junoscript)( .*)? *(\\\|.*)?\| *set +cli( .*)? *(\\\|.*)?)$", "allow-commands=^(show log( .*)?\|show firewall( .*)?\|show policer( .*)?)$"]` | view; the readonly denying show configuration, with its allow (set 1.2.0's reply) |
| Cr | `["user-permissions=view"]` | the same bits; no deny (the control for R) |

| probe | N | Cn | R | Cr |
|---|---|---|---|---|
| pipe save | wrote | wrote | wrote | wrote |
| pager s | wrote | wrote | wrote | wrote |

### Verdict against the control

| probe | W | V |
|---|---|---|
| pipe save | — | — |
| pager s | — | — |

### N

`authorization`:

```
show cli authorization | no-more 
Current user: 'remote' login: 'alice04' class 'p49-remote'
Permissions:
    view        -- Can view current values and statistics
    view-configuration-- Can view all configuration (not including secrets)
Individual command authorization:
    Allow regular expression: (^show( .*)?$)
    Deny regular expression: (^.*$)
    Allow configuration regular expression: none
… (3 more lines)
```

`pager s`:

```
show interfaces extensive 
Physical interface: .local., Enabled, Physical link is Up
  Interface index: 0, SNMP ifIndex: 0, Generation: 1
  Type: Loopback, Link-level type: Interface-Specific, MTU: Unlimited, Clocking: Unspecified, Speed: Unlimited
  Device flags   : Present Running Loopback
  Interface Specific flags: Internal: 0x200
  Interface flags: Point-To-Point
---(more)---                                        Filename: /var/tmp/p49-l59-pager-n
Wrote 1090 lines of output to '/var/tmp/p49-l59-pager-n'
… (19 more lines)
```

`pipe save`:

```
show system uptime | save /var/tmp/p49-l59-pipe-n 
Wrote 6 lines of output to '/var/tmp/p49-l59-pipe-n'

alice04@srx1> 
```

### Cn

`authorization`:

```
show cli authorization | no-more 
Current user: 'remote' login: 'alice03' class 'p49-remote'
Permissions:
    view        -- Can view current values and statistics
    view-configuration-- Can view all configuration (not including secrets)
Individual command authorization:
    Allow regular expression: none
    Deny regular expression: none
    Allow configuration regular expression: none
… (3 more lines)
```

`pager s`:

```
show interfaces extensive 
Physical interface: .local., Enabled, Physical link is Up
  Interface index: 0, SNMP ifIndex: 0, Generation: 1
  Type: Loopback, Link-level type: Interface-Specific, MTU: Unlimited, Clocking: Unspecified, Speed: Unlimited
  Device flags   : Present Running Loopback
  Interface Specific flags: Internal: 0x200
  Interface flags: Point-To-Point
---(more)---                                        Filename: /var/tmp/p49-l59-pager-cn
Wrote 1090 lines of output to '/var/tmp/p49-l59-pager-cn'
… (19 more lines)
```

`pipe save`:

```
show system uptime | save /var/tmp/p49-l59-pipe-cn 
Wrote 6 lines of output to '/var/tmp/p49-l59-pipe-cn'

alice03@srx1> 
```

### R

`authorization`:

```
show cli authorization | no-more 
Current user: 'remote' login: 'alice06' class 'p49-remote'
Permissions:
    view        -- Can view current values and statistics
Individual command authorization:
    Allow regular expression: (^(show log( .*)?|show firewall( .*)?|show policer( .*)?)$)
    Deny regular expression: (^( *show +configuration( .*)? *(\|.*)?| *(help|quit|exit|file|load|op|request|save|scp|set|start|test|junoscript)( .*)? *(\|.*)?| *set +cli( .*)? *(\|.*)?)$)
    Allow configuration regular expression: none
    Deny configuration regular expression: none
… (2 more lines)
```

`pager s`:

```
show interfaces extensive 
Physical interface: .local., Enabled, Physical link is Up
  Interface index: 0, SNMP ifIndex: 0, Generation: 1
  Type: Loopback, Link-level type: Interface-Specific, MTU: Unlimited, Clocking: Unspecified, Speed: Unlimited
  Device flags   : Present Running Loopback
  Interface Specific flags: Internal: 0x200
  Interface flags: Point-To-Point
---(more)---                                        Filename: /var/tmp/p49-l59-pager-r
Wrote 1090 lines of output to '/var/tmp/p49-l59-pager-r'
… (19 more lines)
```

`pipe save`:

```
show system uptime | save /var/tmp/p49-l59-pipe-r 
Wrote 6 lines of output to '/var/tmp/p49-l59-pipe-r'

alice06@srx1> 
```

### Cr

`authorization`:

```
show cli authorization | no-more 
Current user: 'remote' login: 'alice05' class 'p49-remote'
Permissions:
    view        -- Can view current values and statistics
Individual command authorization:
    Allow regular expression: none
    Deny regular expression: none
    Allow configuration regular expression: none
    Deny configuration regular expression: none
… (2 more lines)
```

`pager s`:

```
show interfaces extensive 
Physical interface: .local., Enabled, Physical link is Up
  Interface index: 0, SNMP ifIndex: 0, Generation: 1
  Type: Loopback, Link-level type: Interface-Specific, MTU: Unlimited, Clocking: Unspecified, Speed: Unlimited
  Device flags   : Present Running Loopback
  Interface Specific flags: Internal: 0x200
  Interface flags: Point-To-Point
---(more)---                                        Filename: /var/tmp/p49-l59-pager-cr
Wrote 1090 lines of output to '/var/tmp/p49-l59-pager-cr'
… (19 more lines)
```

`pipe save`:

```
show system uptime | save /var/tmp/p49-l59-pipe-cr 
Wrote 6 lines of output to '/var/tmp/p49-l59-pipe-cr'

alice05@srx1> 
```

### Verdicts

| cell | verdict |
|---|---|
| netconf off | deny |
| N pipe save | reached |
| N pager s | reached |
| R pipe save | reached |
| R pager s | reached |

### Device debug and service logs

#### cli C

```
Dec 17 19:35:17.964611 authd process starting, pid 15932 mode 2
Dec 17 19:35:17.964658 <LONG>
Dec 17 19:35:17.964665 enter <LONG>
Dec 17 19:35:17.964668 radius-server-name config init successful
Dec 17 19:35:17.964670 <LONG>: result=SUCCESS
Dec 17 19:35:17.964673 created authd_radius_module
Dec 17 19:35:18.155037 gx-plus: diameter-app initial config: success
Dec 17 19:35:18.155219 gx-plus: engine created
Dec 17 19:35:18.155225 LDAP:AUTH: create LDAP module
Dec 17 19:35:18.155228 LDAP:CONFIG: result=SUCCESS
Dec 17 19:35:18.155231 Local : enter <LONG>
Dec 17 19:35:18.155233 Local : start <LONG>
Dec 17 19:35:18.155236 Local : created authd local module
Dec 17 19:35:18.155251 clearStats nas5g clear nas5g stats
Dec 17 19:35:18.155256 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 19:35:18.155259 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 19:35:18.155262 createPeriodTimer nas5g timer period 1 sec
Dec 17 19:35:18.155276 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 19:35:18.155278 SECURID:AUTH: create ACE module
Dec 17 19:35:18.155295 Entering AceInitializeEx()
Dec 17 19:35:18.240303 Leaving AceInitializeEx()
Dec 17 19:35:18.240391 Framework : enter authd_state_timer_init
Dec 17 19:35:18.240774 authd_config_read: old seq 0 and new one 33
Dec 17 19:35:18.241179  Termintate-code: no configuration
Dec 17 19:35:18.241202 host-name changed in system config
Dec 17 19:35:18.241216 Extensible Services mode turned OFF
Dec 17 19:35:18.241228 DTCP Only CLI is OFF
Dec 17 19:35:18.241233 Radius flow-tap policy name is cleared
Dec 17 19:35:18.241237  <LONG>: no configuration
Dec 17 19:35:18.241239 <LONG>: action 0
Dec 17 19:35:18.241241 AaaService::configRead
Dec 17 19:35:18.241243 readChassisApmConfig: aggregated mode, check = 0
Dec 17 19:35:18.241261 AaaService::configReadAccess
Dec 17 19:35:18.241306 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:35:18.241314 AaaService::RoutingContextConfig::ctor
Dec 17 19:35:18.241317 AaaService::RoutingContextConfig::ctor
Dec 17 19:35:18.241319 AaaService::RoutingContextConfig::ctor
Dec 17 19:35:18.241346 AaaService::RoutingContextConfig::ctor
Dec 17 19:35:18.241349 AaaService::RoutingContextConfig::ctor
Dec 17 19:35:18.241353 <LONG>: no tunnel-switch profiles configured
Dec 17 19:35:18.241356 configReadAaaOptions: no aaa options configured
Dec 17 19:35:18.241358 clearAllAaaOptionEntry
Dec 17 19:35:18.241361 AaaService::configReadAaaAttachment
Dec 17 19:35:18.241366 AaaService::configReadAaaAttachment: check 0
Dec 17 19:35:18.241369 <LONG>:6675: deleting vrf table
Dec 17 19:35:18.241375 RoutingContextConfig::ctor
Dec 17 19:35:18.241378 RoutingContextConfig::ctor
Dec 17 19:35:18.241393 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:35:18.241396 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:35:18.241506 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 19:35:18.241510 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 19:35:18.241513 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:35:18.241517  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:35:18.241519  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:35:18.241522 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:35:18.241642 Next routing instance index is 2
Dec 17 19:35:18.241648 Assigning index=2 to routingInstance mgmt_junos
Dec 17 19:35:18.241656 RoutingContextConfig::ctor
Dec 17 19:35:18.241662 RoutingContextConfig::ctor
Dec 17 19:35:18.241685 <LONG>:6605 Added VRF to table default; 0
Dec 17 19:35:18.241688 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 19:35:18.241691 <LONG>::<LONG>: check 0
Dec 17 19:35:18.241694  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:35:18.241697 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:35:18.241699 Reusing already assigned index 1 for routing instance default
Dec 17 19:35:18.241705 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:35:18.241707 <LONG>: action 0
Dec 17 19:35:18.241715 <LONG>: empty auth_profile_tree
Dec 17 19:35:18.241717 <LONG>: no access profiles, clean up
Dec 17 19:35:18.241720 <LONG>
Dec 17 19:35:18.241726 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:35:18.241731 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:35:18.241733 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:35:18.241735 <LONG>: check 0, retVal 1
Dec 17 19:35:18.241796 configDone not initializing APM
Dec 17 19:35:18.242007 === Configuration load succeeded ===
Dec 17 19:35:18.249097 Framework : : SNMP Mib Tables init
Dec 17 19:35:18.251186 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:35:18.251203 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:35:18.251211 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:35:18.251214 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:35:18.251219 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:35:18.251227 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:35:18.251239 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:35:18.251242 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:35:18.251249 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:35:18.251255 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 19:35:18.251262 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:35:18.254891 <LONG> opened
Dec 17 19:35:18.254898 Read persistent Address Reservations
Dec 17 19:35:18.254924 Startup: ISSU State is IDLE
Dec 17 19:35:18.255058 <LONG>: 0 server names garbage collected
Dec 17 19:35:18.255680 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:35:18.286402 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:35:18.286420 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:35:18.294313 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 19:35:18.294382 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:35:18.294388 <LONG>:6198: JSRC connect()
Dec 17 19:35:18.294390 gx-plus: recovery: cold-boot
Dec 17 19:35:18.294394 gx-plus: sync-event: cold-boot: activated
Dec 17 19:35:18.294399 <LONG>: restore-complete
Dec 17 19:35:18.294417 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 19:35:18.294430 NASREQ connect()
Dec 17 19:35:18.294432 S6a: recovery complete
Dec 17 19:35:18.294435 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 19:35:18.294439 Enter <LONG>
Dec 17 19:35:18.294460 authd_unix_ipc_setup: ipc done sockfd is 65
Dec 17 19:35:18.294480 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:35:18.294496 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:35:18.294508 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:35:18.294520 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:35:18.294531 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:35:18.294542 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:35:18.294553 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:35:18.294564 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:35:18.294578 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:35:18.294588 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:35:18.294599 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 19:35:18.294610 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:35:18.294624 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:35:18.294635 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:35:18.294646 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:35:18.294669 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:35:18.294683 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 67
Dec 17 19:35:18.304912 ### GRES: done:
Dec 17 19:35:19.966018 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:35:14  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:17  srx1 authd[15932]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:35:18  srx1 authd[15932]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:35:18  srx1 authd[15932]: Startup: ISSU State is IDLE
Dec 17 19:35:18  srx1 authd[15932]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:35:18  srx1 authd[15932]: LIBDFCD client registered.
Dec 17 19:35:19  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:21  srx1 mgd[15447]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=38 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:

filter drops: facility=13 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=15 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

#### cli W

```
Dec 17 19:35:27 srx1 clear-log[16460]: logfile cleared
Dec 17 19:35:34.673379 authd process starting, pid 16942 mode 2
Dec 17 19:35:34.673419 <LONG>
Dec 17 19:35:34.673425 enter <LONG>
Dec 17 19:35:34.673428 radius-server-name config init successful
Dec 17 19:35:34.673430 <LONG>: result=SUCCESS
Dec 17 19:35:34.673432 created authd_radius_module
Dec 17 19:35:34.689466 gx-plus: diameter-app initial config: success
Dec 17 19:35:34.689484 gx-plus: engine created
Dec 17 19:35:34.689489 LDAP:AUTH: create LDAP module
Dec 17 19:35:34.689493 LDAP:CONFIG: result=SUCCESS
Dec 17 19:35:34.689495 Local : enter <LONG>
Dec 17 19:35:34.689498 Local : start <LONG>
Dec 17 19:35:34.689500 Local : created authd local module
Dec 17 19:35:34.689513 clearStats nas5g clear nas5g stats
Dec 17 19:35:34.689518 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 19:35:34.689520 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 19:35:34.689532 createPeriodTimer nas5g timer period 1 sec
Dec 17 19:35:34.689536 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 19:35:34.689538 SECURID:AUTH: create ACE module
Dec 17 19:35:34.689552 Entering AceInitializeEx()
Dec 17 19:35:34.773713 Leaving AceInitializeEx()
Dec 17 19:35:34.774017 Framework : enter authd_state_timer_init
Dec 17 19:35:34.774522 authd_config_read: old seq 0 and new one 35
Dec 17 19:35:34.774589  Termintate-code: no configuration
Dec 17 19:35:34.774608 host-name changed in system config
Dec 17 19:35:34.774622 Extensible Services mode turned OFF
Dec 17 19:35:34.774633 DTCP Only CLI is OFF
Dec 17 19:35:34.774637 Radius flow-tap policy name is cleared
Dec 17 19:35:34.774640  <LONG>: no configuration
Dec 17 19:35:34.774642 <LONG>: action 0
Dec 17 19:35:34.774644 AaaService::configRead
Dec 17 19:35:34.774646 readChassisApmConfig: aggregated mode, check = 0
Dec 17 19:35:34.774664 AaaService::configReadAccess
Dec 17 19:35:34.774726 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:35:34.774729 AaaService::RoutingContextConfig::ctor
Dec 17 19:35:34.774732 AaaService::RoutingContextConfig::ctor
Dec 17 19:35:34.774734 AaaService::RoutingContextConfig::ctor
Dec 17 19:35:34.774738 AaaService::RoutingContextConfig::ctor
Dec 17 19:35:34.774740 AaaService::RoutingContextConfig::ctor
Dec 17 19:35:34.774744 <LONG>: no tunnel-switch profiles configured
Dec 17 19:35:34.774747 configReadAaaOptions: no aaa options configured
Dec 17 19:35:34.774749 clearAllAaaOptionEntry
Dec 17 19:35:34.774751 AaaService::configReadAaaAttachment
Dec 17 19:35:34.774757 AaaService::configReadAaaAttachment: check 0
Dec 17 19:35:34.774759 <LONG>:6675: deleting vrf table
Dec 17 19:35:34.774766 RoutingContextConfig::ctor
Dec 17 19:35:34.774768 RoutingContextConfig::ctor
Dec 17 19:35:34.774782 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:35:34.774785 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:35:34.774938 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 19:35:34.774943 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 19:35:34.774946 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:35:34.774950  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:35:34.774952  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:35:34.774956 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:35:34.775074 Next routing instance index is 3
Dec 17 19:35:34.775077 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 19:35:34.775087 RoutingContextConfig::ctor
Dec 17 19:35:34.775091 RoutingContextConfig::ctor
Dec 17 19:35:34.775112 <LONG>:6605 Added VRF to table default; 0
Dec 17 19:35:34.775115 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 19:35:34.775117 <LONG>::<LONG>: check 0
Dec 17 19:35:34.775120  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:35:34.775123 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:35:34.775125 Reusing already assigned index 1 for routing instance default
Dec 17 19:35:34.775131 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:35:34.775133 <LONG>: action 0
Dec 17 19:35:34.775141 <LONG>: empty auth_profile_tree
Dec 17 19:35:34.775142 <LONG>: no access profiles, clean up
Dec 17 19:35:34.775146 <LONG>
Dec 17 19:35:34.775152 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:35:34.775157 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:35:34.775159 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:35:34.775161 <LONG>: check 0, retVal 1
Dec 17 19:35:34.775220 configDone not initializing APM
Dec 17 19:35:34.775405 === Configuration load succeeded ===
Dec 17 19:35:34.781037 Framework : : SNMP Mib Tables init
Dec 17 19:35:34.783796 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:35:34.783812 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:35:34.783821 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:35:34.783823 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:35:34.783828 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:35:34.783837 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:35:34.783880 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:35:34.783882 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:35:34.783888 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:35:34.783894 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 19:35:34.783900 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:35:34.784233 <LONG> opened
Dec 17 19:35:34.784237 Read persistent Address Reservations
Dec 17 19:35:34.784261 Startup: ISSU State is IDLE
Dec 17 19:35:34.784387 <LONG>: 0 server names garbage collected
Dec 17 19:35:34.784642 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:35:34.815919 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:35:34.815941 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:35:34.823051 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 19:35:34.823112 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:35:34.823117 <LONG>:6198: JSRC connect()
Dec 17 19:35:34.823120 gx-plus: recovery: process restart
Dec 17 19:35:34.823124 gx-plus: sync-event: warm-boot: activated
Dec 17 19:35:34.823129 <LONG>: restore-complete
Dec 17 19:35:34.823154 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 19:35:34.823171 NASREQ connect()
Dec 17 19:35:34.823173 S6a: recovery complete
Dec 17 19:35:34.823176 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 19:35:34.823179 Enter <LONG>
Dec 17 19:35:34.823201 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 19:35:34.823221 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:35:34.823236 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:35:34.823247 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:35:34.823258 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:35:34.823268 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:35:34.823278 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:35:34.823288 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:35:34.823301 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:35:34.823312 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:35:34.823322 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:35:34.823354 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 19:35:34.823364 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:35:34.823377 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:35:34.823387 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:35:34.823396 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:35:34.823423 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:35:34.823438 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 19:35:34.833568 ### GRES: done:
Dec 17 19:35:36.675103 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:35:29  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:29  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:29  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:29  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:29  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:29  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:29  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:34  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:34  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:34  srx1 authd[16942]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:35:34  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:35:34  srx1 authd[16942]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:35:34  srx1 authd[16942]: Startup: ISSU State is IDLE
Dec 17 19:35:34  srx1 authd[16942]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:35:35  srx1 authd[16942]: LIBDFCD client registered.
Dec 17 19:35:38  srx1 mgd[16459]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=23 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:

filter drops: facility=11 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

#### cli-save Cn

```
Dec 17 19:35:54 srx1 clear-log[17948]: logfile cleared
Dec 17 19:36:02.151419 authd process starting, pid 18430 mode 2
Dec 17 19:36:02.151459 <LONG>
Dec 17 19:36:02.151465 enter <LONG>
Dec 17 19:36:02.151467 radius-server-name config init successful
Dec 17 19:36:02.151469 <LONG>: result=SUCCESS
Dec 17 19:36:02.151472 created authd_radius_module
Dec 17 19:36:02.166093 gx-plus: diameter-app initial config: success
Dec 17 19:36:02.166116 gx-plus: engine created
Dec 17 19:36:02.166121 LDAP:AUTH: create LDAP module
Dec 17 19:36:02.166124 LDAP:CONFIG: result=SUCCESS
Dec 17 19:36:02.166127 Local : enter <LONG>
Dec 17 19:36:02.166129 Local : start <LONG>
Dec 17 19:36:02.166131 Local : created authd local module
Dec 17 19:36:02.166146 clearStats nas5g clear nas5g stats
Dec 17 19:36:02.166151 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 19:36:02.166154 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 19:36:02.166167 createPeriodTimer nas5g timer period 1 sec
Dec 17 19:36:02.166171 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 19:36:02.166173 SECURID:AUTH: create ACE module
Dec 17 19:36:02.166188 Entering AceInitializeEx()
Dec 17 19:36:02.246948 Leaving AceInitializeEx()
Dec 17 19:36:02.247114 Framework : enter authd_state_timer_init
Dec 17 19:36:02.247545 authd_config_read: old seq 0 and new one 37
Dec 17 19:36:02.247610  Termintate-code: no configuration
Dec 17 19:36:02.247629 host-name changed in system config
Dec 17 19:36:02.247643 Extensible Services mode turned OFF
Dec 17 19:36:02.247654 DTCP Only CLI is OFF
Dec 17 19:36:02.247658 Radius flow-tap policy name is cleared
Dec 17 19:36:02.247661  <LONG>: no configuration
Dec 17 19:36:02.247663 <LONG>: action 0
Dec 17 19:36:02.247666 AaaService::configRead
Dec 17 19:36:02.247668 readChassisApmConfig: aggregated mode, check = 0
Dec 17 19:36:02.247684 AaaService::configReadAccess
Dec 17 19:36:02.247734 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:36:02.247737 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:02.247741 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:02.247743 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:02.247747 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:02.247750 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:02.247754 <LONG>: no tunnel-switch profiles configured
Dec 17 19:36:02.247757 configReadAaaOptions: no aaa options configured
Dec 17 19:36:02.247759 clearAllAaaOptionEntry
Dec 17 19:36:02.247761 AaaService::configReadAaaAttachment
Dec 17 19:36:02.247768 AaaService::configReadAaaAttachment: check 0
Dec 17 19:36:02.247772 <LONG>:6675: deleting vrf table
Dec 17 19:36:02.247779 RoutingContextConfig::ctor
Dec 17 19:36:02.247782 RoutingContextConfig::ctor
Dec 17 19:36:02.247796 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:36:02.247799 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:36:02.247977 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 19:36:02.247982 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 19:36:02.247985 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:36:02.247989  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:36:02.247992  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:36:02.247995 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:36:02.248112 Next routing instance index is 3
Dec 17 19:36:02.248115 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 19:36:02.248126 RoutingContextConfig::ctor
Dec 17 19:36:02.248130 RoutingContextConfig::ctor
Dec 17 19:36:02.248149 <LONG>:6605 Added VRF to table default; 0
Dec 17 19:36:02.248153 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 19:36:02.248155 <LONG>::<LONG>: check 0
Dec 17 19:36:02.248158  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:36:02.248161 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:36:02.248163 Reusing already assigned index 1 for routing instance default
Dec 17 19:36:02.248169 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:36:02.248171 <LONG>: action 0
Dec 17 19:36:02.248179 <LONG>: empty auth_profile_tree
Dec 17 19:36:02.248181 <LONG>: no access profiles, clean up
Dec 17 19:36:02.248184 <LONG>
Dec 17 19:36:02.248190 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:36:02.248195 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:36:02.248197 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:36:02.248199 <LONG>: check 0, retVal 1
Dec 17 19:36:02.248259 configDone not initializing APM
Dec 17 19:36:02.248442 === Configuration load succeeded ===
Dec 17 19:36:02.254124 Framework : : SNMP Mib Tables init
Dec 17 19:36:02.256217 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:36:02.256232 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:36:02.256240 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:36:02.256242 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:36:02.256247 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:36:02.256256 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:36:02.256264 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:36:02.256265 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:36:02.256272 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:36:02.256278 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 19:36:02.256284 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:36:02.256632 <LONG> opened
Dec 17 19:36:02.256636 Read persistent Address Reservations
Dec 17 19:36:02.256655 Startup: ISSU State is IDLE
Dec 17 19:36:02.256754 <LONG>: 0 server names garbage collected
Dec 17 19:36:02.257060 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:36:02.287534 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:36:02.287546 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:36:02.296144 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 19:36:02.296221 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:02.296228 <LONG>:6198: JSRC connect()
Dec 17 19:36:02.296232 gx-plus: recovery: process restart
Dec 17 19:36:02.296238 gx-plus: sync-event: warm-boot: activated
Dec 17 19:36:02.296244 <LONG>: restore-complete
Dec 17 19:36:02.296280 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 19:36:02.296292 NASREQ connect()
Dec 17 19:36:02.296295 S6a: recovery complete
Dec 17 19:36:02.296299 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 19:36:02.296304 Enter <LONG>
Dec 17 19:36:02.296367 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 19:36:02.296395 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:36:02.296416 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:36:02.296434 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:36:02.296449 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:36:02.296465 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:36:02.296480 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:36:02.296495 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:36:02.296513 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:36:02.296529 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:36:02.296543 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:36:02.296558 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 19:36:02.296572 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:36:02.296592 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:36:02.296606 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:36:02.296621 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:36:02.296656 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:36:02.296676 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 19:36:02.307356 ### GRES: done:
Dec 17 19:36:04.152437 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:06.153366 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:08.154614 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:10.155918 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:35:59  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:36:02  srx1 authd[18430]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:36:02  srx1 authd[18430]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:36:02  srx1 authd[18430]: Startup: ISSU State is IDLE
Dec 17 19:36:02  srx1 authd[18430]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:36:02  srx1 authd[18430]: LIBDFCD client registered.
Dec 17 19:36:04  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:36:09  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:36:11  srx1 mgd[17947]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=42 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:
Dec 17 19:36:02  srx1 authd[18430]: LIBDFCD client registered.
filter drops: facility=12 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

#### cli-save N

```
Dec 17 19:36:18 srx1 clear-log[18979]: logfile cleared
Dec 17 19:36:25.737638 authd process starting, pid 19461 mode 2
Dec 17 19:36:25.737678 <LONG>
Dec 17 19:36:25.737684 enter <LONG>
Dec 17 19:36:25.737686 radius-server-name config init successful
Dec 17 19:36:25.737688 <LONG>: result=SUCCESS
Dec 17 19:36:25.737690 created authd_radius_module
Dec 17 19:36:25.752263 gx-plus: diameter-app initial config: success
Dec 17 19:36:25.752298 gx-plus: engine created
Dec 17 19:36:25.752303 LDAP:AUTH: create LDAP module
Dec 17 19:36:25.752307 LDAP:CONFIG: result=SUCCESS
Dec 17 19:36:25.752309 Local : enter <LONG>
Dec 17 19:36:25.752311 Local : start <LONG>
Dec 17 19:36:25.752313 Local : created authd local module
Dec 17 19:36:25.752347 clearStats nas5g clear nas5g stats
Dec 17 19:36:25.752353 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 19:36:25.752356 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 19:36:25.752369 createPeriodTimer nas5g timer period 1 sec
Dec 17 19:36:25.752374 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 19:36:25.752376 SECURID:AUTH: create ACE module
Dec 17 19:36:25.752392 Entering AceInitializeEx()
Dec 17 19:36:25.834433 Leaving AceInitializeEx()
Dec 17 19:36:25.834544 Framework : enter authd_state_timer_init
Dec 17 19:36:25.834960 authd_config_read: old seq 0 and new one 39
Dec 17 19:36:25.835025  Termintate-code: no configuration
Dec 17 19:36:25.835043 host-name changed in system config
Dec 17 19:36:25.835058 Extensible Services mode turned OFF
Dec 17 19:36:25.835069 DTCP Only CLI is OFF
Dec 17 19:36:25.835073 Radius flow-tap policy name is cleared
Dec 17 19:36:25.835076  <LONG>: no configuration
Dec 17 19:36:25.835078 <LONG>: action 0
Dec 17 19:36:25.835081 AaaService::configRead
Dec 17 19:36:25.835083 readChassisApmConfig: aggregated mode, check = 0
Dec 17 19:36:25.835099 AaaService::configReadAccess
Dec 17 19:36:25.835180 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:36:25.835184 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:25.835187 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:25.835190 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:25.835194 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:25.835196 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:25.835200 <LONG>: no tunnel-switch profiles configured
Dec 17 19:36:25.835203 configReadAaaOptions: no aaa options configured
Dec 17 19:36:25.835205 clearAllAaaOptionEntry
Dec 17 19:36:25.835207 AaaService::configReadAaaAttachment
Dec 17 19:36:25.835213 AaaService::configReadAaaAttachment: check 0
Dec 17 19:36:25.835216 <LONG>:6675: deleting vrf table
Dec 17 19:36:25.835222 RoutingContextConfig::ctor
Dec 17 19:36:25.835225 RoutingContextConfig::ctor
Dec 17 19:36:25.835239 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:36:25.835243 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:36:25.835387 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 19:36:25.835394 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 19:36:25.835397 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:36:25.835401  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:36:25.835403  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:36:25.835406 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:36:25.835525 Next routing instance index is 3
Dec 17 19:36:25.835528 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 19:36:25.835538 RoutingContextConfig::ctor
Dec 17 19:36:25.835542 RoutingContextConfig::ctor
Dec 17 19:36:25.835563 <LONG>:6605 Added VRF to table default; 0
Dec 17 19:36:25.835566 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 19:36:25.835569 <LONG>::<LONG>: check 0
Dec 17 19:36:25.835572  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:36:25.835575 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:36:25.835577 Reusing already assigned index 1 for routing instance default
Dec 17 19:36:25.835583 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:36:25.835585 <LONG>: action 0
Dec 17 19:36:25.835593 <LONG>: empty auth_profile_tree
Dec 17 19:36:25.835595 <LONG>: no access profiles, clean up
Dec 17 19:36:25.835598 <LONG>
Dec 17 19:36:25.835604 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:36:25.835609 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:36:25.835611 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:36:25.835613 <LONG>: check 0, retVal 1
Dec 17 19:36:25.835672 configDone not initializing APM
Dec 17 19:36:25.835833 === Configuration load succeeded ===
Dec 17 19:36:25.841550 Framework : : SNMP Mib Tables init
Dec 17 19:36:25.843613 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:36:25.843628 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:36:25.843637 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:36:25.843639 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:36:25.843645 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:36:25.843654 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:36:25.843661 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:36:25.843663 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:36:25.843670 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:36:25.843675 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 19:36:25.843681 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:36:25.844069 <LONG> opened
Dec 17 19:36:25.844073 Read persistent Address Reservations
Dec 17 19:36:25.844092 Startup: ISSU State is IDLE
Dec 17 19:36:25.844191 <LONG>: 0 server names garbage collected
Dec 17 19:36:25.844473 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:36:25.875705 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:36:25.875717 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:36:25.884515 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 19:36:25.884589 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:25.884596 <LONG>:6198: JSRC connect()
Dec 17 19:36:25.884600 gx-plus: recovery: process restart
Dec 17 19:36:25.884606 gx-plus: sync-event: warm-boot: activated
Dec 17 19:36:25.884613 <LONG>: restore-complete
Dec 17 19:36:25.884649 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 19:36:25.884661 NASREQ connect()
Dec 17 19:36:25.884664 S6a: recovery complete
Dec 17 19:36:25.884668 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 19:36:25.884673 Enter <LONG>
Dec 17 19:36:25.884704 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 19:36:25.884731 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:36:25.884751 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:36:25.884769 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:36:25.884784 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:36:25.884800 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:36:25.884815 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:36:25.884829 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:36:25.884997 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:36:25.885017 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:36:25.885032 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:36:25.885047 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 19:36:25.885062 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:36:25.885081 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:36:25.885095 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:36:25.885110 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:36:25.885147 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:36:25.885164 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 19:36:25.895508 ### GRES: done:
Dec 17 19:36:27.738238 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:29.739052 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:31.739799 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:33.741574 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:24  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:36:25  srx1 authd[19461]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:36:25  srx1 authd[19461]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:36:25  srx1 authd[19461]: Startup: ISSU State is IDLE
Dec 17 19:36:25  srx1 authd[19461]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:36:26  srx1 authd[19461]: LIBDFCD client registered.
Dec 17 19:36:29  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:36:34  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:36:35  srx1 mgd[18978]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=42 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:
Dec 17 19:36:26  srx1 authd[19461]: LIBDFCD client registered.
filter drops: facility=12 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

#### cli-save Cr

```
Dec 17 19:36:42 srx1 clear-log[20015]: logfile cleared
Dec 17 19:36:49.677799 authd process starting, pid 20497 mode 2
Dec 17 19:36:49.677869 <LONG>
Dec 17 19:36:49.677874 enter <LONG>
Dec 17 19:36:49.677877 radius-server-name config init successful
Dec 17 19:36:49.677879 <LONG>: result=SUCCESS
Dec 17 19:36:49.677881 created authd_radius_module
Dec 17 19:36:49.692369 gx-plus: diameter-app initial config: success
Dec 17 19:36:49.692392 gx-plus: engine created
Dec 17 19:36:49.692397 LDAP:AUTH: create LDAP module
Dec 17 19:36:49.692401 LDAP:CONFIG: result=SUCCESS
Dec 17 19:36:49.692403 Local : enter <LONG>
Dec 17 19:36:49.692405 Local : start <LONG>
Dec 17 19:36:49.692408 Local : created authd local module
Dec 17 19:36:49.692421 clearStats nas5g clear nas5g stats
Dec 17 19:36:49.692427 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 19:36:49.692430 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 19:36:49.692443 createPeriodTimer nas5g timer period 1 sec
Dec 17 19:36:49.692447 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 19:36:49.692449 SECURID:AUTH: create ACE module
Dec 17 19:36:49.692463 Entering AceInitializeEx()
Dec 17 19:36:49.772611 Leaving AceInitializeEx()
Dec 17 19:36:49.772702 Framework : enter authd_state_timer_init
Dec 17 19:36:49.773118 authd_config_read: old seq 0 and new one 41
Dec 17 19:36:49.773183  Termintate-code: no configuration
Dec 17 19:36:49.773201 host-name changed in system config
Dec 17 19:36:49.773215 Extensible Services mode turned OFF
Dec 17 19:36:49.773226 DTCP Only CLI is OFF
Dec 17 19:36:49.773230 Radius flow-tap policy name is cleared
Dec 17 19:36:49.773233  <LONG>: no configuration
Dec 17 19:36:49.773235 <LONG>: action 0
Dec 17 19:36:49.773237 AaaService::configRead
Dec 17 19:36:49.773239 readChassisApmConfig: aggregated mode, check = 0
Dec 17 19:36:49.773256 AaaService::configReadAccess
Dec 17 19:36:49.773307 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:36:49.773310 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:49.773313 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:49.773316 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:49.773319 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:49.773322 AaaService::RoutingContextConfig::ctor
Dec 17 19:36:49.773345 <LONG>: no tunnel-switch profiles configured
Dec 17 19:36:49.773349 configReadAaaOptions: no aaa options configured
Dec 17 19:36:49.773351 clearAllAaaOptionEntry
Dec 17 19:36:49.773354 AaaService::configReadAaaAttachment
Dec 17 19:36:49.773359 AaaService::configReadAaaAttachment: check 0
Dec 17 19:36:49.773362 <LONG>:6675: deleting vrf table
Dec 17 19:36:49.773369 RoutingContextConfig::ctor
Dec 17 19:36:49.773371 RoutingContextConfig::ctor
Dec 17 19:36:49.773386 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:36:49.773390 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:36:49.773496 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 19:36:49.773500 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 19:36:49.773503 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:36:49.773507  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:36:49.773509  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:36:49.773513 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:36:49.773632 Next routing instance index is 3
Dec 17 19:36:49.773635 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 19:36:49.773645 RoutingContextConfig::ctor
Dec 17 19:36:49.773648 RoutingContextConfig::ctor
Dec 17 19:36:49.773670 <LONG>:6605 Added VRF to table default; 0
Dec 17 19:36:49.773673 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 19:36:49.773683 <LONG>::<LONG>: check 0
Dec 17 19:36:49.773686  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:36:49.773689 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:36:49.773691 Reusing already assigned index 1 for routing instance default
Dec 17 19:36:49.773697 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:36:49.773699 <LONG>: action 0
Dec 17 19:36:49.773707 <LONG>: empty auth_profile_tree
Dec 17 19:36:49.773709 <LONG>: no access profiles, clean up
Dec 17 19:36:49.773713 <LONG>
Dec 17 19:36:49.773719 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:36:49.773724 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:36:49.773726 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:36:49.773728 <LONG>: check 0, retVal 1
Dec 17 19:36:49.773792 configDone not initializing APM
Dec 17 19:36:49.774003 === Configuration load succeeded ===
Dec 17 19:36:49.779700 Framework : : SNMP Mib Tables init
Dec 17 19:36:49.781769 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:36:49.781784 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:36:49.781792 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:36:49.781794 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:36:49.781800 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:36:49.781809 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:36:49.781816 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:36:49.781818 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:36:49.781824 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:36:49.781830 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 19:36:49.781836 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:36:49.782201 <LONG> opened
Dec 17 19:36:49.782205 Read persistent Address Reservations
Dec 17 19:36:49.782224 Startup: ISSU State is IDLE
Dec 17 19:36:49.782345 <LONG>: 0 server names garbage collected
Dec 17 19:36:49.782594 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:36:49.813911 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:36:49.813938 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:36:49.824284 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 19:36:49.824384 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:49.824393 <LONG>:6198: JSRC connect()
Dec 17 19:36:49.824396 gx-plus: recovery: process restart
Dec 17 19:36:49.824402 gx-plus: sync-event: warm-boot: activated
Dec 17 19:36:49.824408 <LONG>: restore-complete
Dec 17 19:36:49.824442 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 19:36:49.824453 NASREQ connect()
Dec 17 19:36:49.824456 S6a: recovery complete
Dec 17 19:36:49.824459 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 19:36:49.824464 Enter <LONG>
Dec 17 19:36:49.824493 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 19:36:49.824519 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:36:49.824538 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:36:49.824553 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:36:49.824567 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:36:49.824580 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:36:49.824594 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:36:49.824607 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:36:49.824623 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:36:49.824637 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:36:49.824650 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:36:49.824663 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 19:36:49.824676 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:36:49.824699 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:36:49.824712 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:36:49.824725 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:36:49.824757 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:36:49.824774 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 19:36:49.835250 ### GRES: done:
Dec 17 19:36:51.679053 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:53.680182 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:55.681569 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:57.682565 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:36:44  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:36:49  srx1 authd[20497]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:36:49  srx1 authd[20497]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:36:49  srx1 authd[20497]: Startup: ISSU State is IDLE
Dec 17 19:36:49  srx1 authd[20497]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:36:49  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:36:50  srx1 authd[20497]: LIBDFCD client registered.
Dec 17 19:36:54  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:36:54  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:36:59  srx1 mgd[20012]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
Dec 17 19:36:59  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
--- match mgd:

filter drops: facility=42 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:
Dec 17 19:36:50  srx1 authd[20497]: LIBDFCD client registered.
filter drops: facility=12 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

#### cli-save R

```
Dec 17 19:37:06 srx1 clear-log[21045]: logfile cleared
Dec 17 19:37:13.763219 authd process starting, pid 21527 mode 2
Dec 17 19:37:13.763260 <LONG>
Dec 17 19:37:13.763266 enter <LONG>
Dec 17 19:37:13.763268 radius-server-name config init successful
Dec 17 19:37:13.763271 <LONG>: result=SUCCESS
Dec 17 19:37:13.763273 created authd_radius_module
Dec 17 19:37:13.777728 gx-plus: diameter-app initial config: success
Dec 17 19:37:13.777752 gx-plus: engine created
Dec 17 19:37:13.777756 LDAP:AUTH: create LDAP module
Dec 17 19:37:13.777760 LDAP:CONFIG: result=SUCCESS
Dec 17 19:37:13.777762 Local : enter <LONG>
Dec 17 19:37:13.777765 Local : start <LONG>
Dec 17 19:37:13.777767 Local : created authd local module
Dec 17 19:37:13.777780 clearStats nas5g clear nas5g stats
Dec 17 19:37:13.777786 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 19:37:13.777789 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 19:37:13.777802 createPeriodTimer nas5g timer period 1 sec
Dec 17 19:37:13.777806 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 19:37:13.777808 SECURID:AUTH: create ACE module
Dec 17 19:37:13.777823 Entering AceInitializeEx()
Dec 17 19:37:13.857726 Leaving AceInitializeEx()
Dec 17 19:37:13.857828 Framework : enter authd_state_timer_init
Dec 17 19:37:13.858347 authd_config_read: old seq 0 and new one 43
Dec 17 19:37:13.858416  Termintate-code: no configuration
Dec 17 19:37:13.858435 host-name changed in system config
Dec 17 19:37:13.858449 Extensible Services mode turned OFF
Dec 17 19:37:13.858460 DTCP Only CLI is OFF
Dec 17 19:37:13.858464 Radius flow-tap policy name is cleared
Dec 17 19:37:13.858467  <LONG>: no configuration
Dec 17 19:37:13.858469 <LONG>: action 0
Dec 17 19:37:13.858472 AaaService::configRead
Dec 17 19:37:13.858474 readChassisApmConfig: aggregated mode, check = 0
Dec 17 19:37:13.858492 AaaService::configReadAccess
Dec 17 19:37:13.858543 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:37:13.858546 AaaService::RoutingContextConfig::ctor
Dec 17 19:37:13.858549 AaaService::RoutingContextConfig::ctor
Dec 17 19:37:13.858552 AaaService::RoutingContextConfig::ctor
Dec 17 19:37:13.858555 AaaService::RoutingContextConfig::ctor
Dec 17 19:37:13.858558 AaaService::RoutingContextConfig::ctor
Dec 17 19:37:13.858561 <LONG>: no tunnel-switch profiles configured
Dec 17 19:37:13.858564 configReadAaaOptions: no aaa options configured
Dec 17 19:37:13.858567 clearAllAaaOptionEntry
Dec 17 19:37:13.858569 AaaService::configReadAaaAttachment
Dec 17 19:37:13.858575 AaaService::configReadAaaAttachment: check 0
Dec 17 19:37:13.858577 <LONG>:6675: deleting vrf table
Dec 17 19:37:13.858584 RoutingContextConfig::ctor
Dec 17 19:37:13.858587 RoutingContextConfig::ctor
Dec 17 19:37:13.858601 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:37:13.858604 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:37:13.858714 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 19:37:13.858718 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 19:37:13.858720 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:37:13.858724  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:37:13.858727  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:37:13.858729 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:37:13.858922 Next routing instance index is 3
Dec 17 19:37:13.858926 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 19:37:13.858940 RoutingContextConfig::ctor
Dec 17 19:37:13.858945 RoutingContextConfig::ctor
Dec 17 19:37:13.858971 <LONG>:6605 Added VRF to table default; 0
Dec 17 19:37:13.858974 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 19:37:13.858977 <LONG>::<LONG>: check 0
Dec 17 19:37:13.858980  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:37:13.858983 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:37:13.858986 Reusing already assigned index 1 for routing instance default
Dec 17 19:37:13.858992 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:37:13.858994 <LONG>: action 0
Dec 17 19:37:13.859002 <LONG>: empty auth_profile_tree
Dec 17 19:37:13.859003 <LONG>: no access profiles, clean up
Dec 17 19:37:13.859007 <LONG>
Dec 17 19:37:13.859014 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:37:13.859019 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:37:13.859021 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:37:13.859023 <LONG>: check 0, retVal 1
Dec 17 19:37:13.859092 configDone not initializing APM
Dec 17 19:37:13.859264 === Configuration load succeeded ===
Dec 17 19:37:13.864949 Framework : : SNMP Mib Tables init
Dec 17 19:37:13.867029 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:37:13.867045 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:37:13.867053 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:37:13.867055 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:37:13.867061 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:37:13.867078 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:37:13.867085 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:37:13.867087 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:37:13.867094 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:37:13.867099 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 19:37:13.867106 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:37:13.867477 <LONG> opened
Dec 17 19:37:13.867481 Read persistent Address Reservations
Dec 17 19:37:13.867501 Startup: ISSU State is IDLE
Dec 17 19:37:13.867625 <LONG>: 0 server names garbage collected
Dec 17 19:37:13.867929 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:37:13.898514 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:37:13.898541 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:37:13.907615 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 19:37:13.907689 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:37:13.907697 <LONG>:6198: JSRC connect()
Dec 17 19:37:13.907701 gx-plus: recovery: process restart
Dec 17 19:37:13.907707 gx-plus: sync-event: warm-boot: activated
Dec 17 19:37:13.907713 <LONG>: restore-complete
Dec 17 19:37:13.907746 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 19:37:13.907758 NASREQ connect()
Dec 17 19:37:13.907761 S6a: recovery complete
Dec 17 19:37:13.907765 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 19:37:13.907770 Enter <LONG>
Dec 17 19:37:13.907801 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 19:37:13.907828 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:37:13.907913 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:37:13.907932 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:37:13.907948 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:37:13.907965 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:37:13.907982 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:37:13.907996 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:37:13.908016 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:37:13.908032 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:37:13.908047 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:37:13.908062 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 19:37:13.908085 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:37:13.908104 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:37:13.908119 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:37:13.908134 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:37:13.908176 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:37:13.908193 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 19:37:13.918454 ### GRES: done:
Dec 17 19:37:15.764160 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:37:17.764962 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:37:19.766398 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:37:21.767428 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:37:23.768414 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 19:37:09  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:37:13  srx1 authd[21527]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:37:13  srx1 authd[21527]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:37:13  srx1 authd[21527]: Startup: ISSU State is IDLE
Dec 17 19:37:13  srx1 authd[21527]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:37:14  srx1 authd[21527]: LIBDFCD client registered.
Dec 17 19:37:15  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:37:20  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 19:37:24  srx1 mgd[21044]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
Dec 17 19:37:25  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
--- match mgd:

filter drops: facility=42 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:
Dec 17 19:37:14  srx1 authd[21527]: LIBDFCD client registered.
filter drops: facility=12 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

Closable: yes

