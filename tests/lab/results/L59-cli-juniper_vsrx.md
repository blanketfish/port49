# L59-cli — juniper_vsrx

- **Date measured:** 2026-12-17
- **Platform:** juniper_vsrx (containerlab node `vsrx1`, 172.100.100.22)
- **Image version:** vSRX3 21.4R3.15 (`vrnetlab/juniper_vsrx:21.4R3.15`)
- **Topology:** `tests/lab/topologies/vsrx.clab.yml`
- **Capture:** `tests/lab/evidence/L59-cli-juniper_vsrx.pcap` — 8385 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L59-cli-juniper_vsrx.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `846b28e2bc2dae13510d7c3c89eac7ec1dc6d50c`, `PORT49_LAB_PLATFORMS=vjunos,vsrx`, `-run ^TestL59CLI$`

## Claim

Whether a Junos per-user deny stops `xml-mode netconf need-trailer` on a device whose NETCONF service is off, and whether `| save` and the pager's `s` write a file for the narrow readonly and for the readonly denying `show configuration`, each against a control with the same bits and no deny (spec §15 L59; plan L59 Task 7).

## Observation

The reference configuration was committed: commit complete.

- `delete system services netconf`: commit complete
- note: the NETCONF stanza before the delete: set system services netconf ssh
- note: NETCONF off after the delete: no listener on port 830, and the dial ended without a hello: SSH to the NETCONF port 830: ssh: handshake failed: read tcp 172.100.100.1:59972->172.100.100.22:830: read: connection reset by peer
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
… (13 more lines)
```

`xml-mode netconf need-trailer: get-configuration`:

```
<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos">
<configuration xmlns="http://xml.juniper.net/xnm/1.1/xnm" junos:changed-seconds="1797536338" junos:changed-localtime="2026-12-17 19:38:58 UTC">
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
Physical interface: gr-0/0/0, Enabled, Physical link is Up
  Interface index: 136, SNMP ifIndex: 509, Generation: 139
  Type: GRE, Link-level type: GRE, MTU: Unlimited, Speed: 800mbps
  Link flags     : Keepalives DTE
  Hold-times     : Up 0 ms, Down 0 ms
  Device flags   : Present Running
---(more)---                                        Filename: /var/tmp/p49-l59-pager-n
Wrote 1117 lines of output to '/var/tmp/p49-l59-pager-n'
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
Physical interface: gr-0/0/0, Enabled, Physical link is Up
  Interface index: 136, SNMP ifIndex: 509, Generation: 139
  Type: GRE, Link-level type: GRE, MTU: Unlimited, Speed: 800mbps
  Link flags     : Keepalives DTE
  Hold-times     : Up 0 ms, Down 0 ms
  Device flags   : Present Running
---(more)---                                        Filename: /var/tmp/p49-l59-pager-cn
Wrote 1117 lines of output to '/var/tmp/p49-l59-pager-cn'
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
Physical interface: gr-0/0/0, Enabled, Physical link is Up
  Interface index: 136, SNMP ifIndex: 509, Generation: 139
  Type: GRE, Link-level type: GRE, MTU: Unlimited, Speed: 800mbps
  Link flags     : Keepalives DTE
  Hold-times     : Up 0 ms, Down 0 ms
  Device flags   : Present Running
---(more)---                                        Filename: /var/tmp/p49-l59-pager-r
Wrote 1117 lines of output to '/var/tmp/p49-l59-pager-r'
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
Physical interface: gr-0/0/0, Enabled, Physical link is Up
  Interface index: 136, SNMP ifIndex: 509, Generation: 139
  Type: GRE, Link-level type: GRE, MTU: Unlimited, Speed: 800mbps
  Link flags     : Keepalives DTE
  Hold-times     : Up 0 ms, Down 0 ms
  Device flags   : Present Running
---(more)---                                        Filename: /var/tmp/p49-l59-pager-cr
Wrote 1117 lines of output to '/var/tmp/p49-l59-pager-cr'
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
Dec 17 19:38:58.189615 authd process starting, pid 29938 mode 2
Dec 17 19:38:58.189664 <LONG>
Dec 17 19:38:58.189670 enter <LONG>
Dec 17 19:38:58.189674 radius-server-name config init successful
Dec 17 19:38:58.189924 <LONG>: result=SUCCESS
Dec 17 19:38:58.189927 created authd_radius_module
Dec 17 19:38:58.189930 LDAP:AUTH: create LDAP module
Dec 17 19:38:58.189932 LDAP:CONFIG: result=SUCCESS
Dec 17 19:38:58.189934 Local : enter <LONG>
Dec 17 19:38:58.189936 Local : start <LONG>
Dec 17 19:38:58.189937 Local : created authd local module
Dec 17 19:38:58.189939 SECURID:AUTH: create ACE module
Dec 17 19:38:58.189948 Entering AceInitializeEx()
Dec 17 19:38:58.282523 Leaving AceInitializeEx()
Dec 17 19:38:58.282651 Framework : enter authd_state_timer_init
Dec 17 19:38:58.283006 authd_config_read: old seq 0 and new one 33
Dec 17 19:38:58.283937  Termintate-code: no configuration
Dec 17 19:38:58.283959 host-name changed in system config
Dec 17 19:38:58.283978 Extensible Services mode turned OFF
Dec 17 19:38:58.284000 DTCP Only CLI is OFF
Dec 17 19:38:58.284004 Radius flow-tap policy name is cleared
Dec 17 19:38:58.284343  <LONG>: no configuration
Dec 17 19:38:58.284347 <LONG>: action 0
Dec 17 19:38:58.284664 AaaService::configRead
Dec 17 19:38:58.284672 AaaService::configReadAccess
Dec 17 19:38:58.284731 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:38:58.284734 AaaService::RoutingContextConfig::ctor
Dec 17 19:38:58.284738 AaaService::RoutingContextConfig::ctor
Dec 17 19:38:58.284740 AaaService::RoutingContextConfig::ctor
Dec 17 19:38:58.284743 AaaService::RoutingContextConfig::ctor
Dec 17 19:38:58.284746 AaaService::RoutingContextConfig::ctor
Dec 17 19:38:58.284749 <LONG>: no tunnel-switch profiles configured
Dec 17 19:38:58.284752 configReadAaaOptions: no aaa options configured
Dec 17 19:38:58.284754 clearAllAaaOptionEntry
Dec 17 19:38:58.284763 AaaService::configReadAaaAttachment
Dec 17 19:38:58.284769 AaaService::configReadAaaAttachment: check 0
Dec 17 19:38:58.284772 <LONG>:5760: deleting vrf table
Dec 17 19:38:58.284779 RoutingContextConfig::ctor
Dec 17 19:38:58.284782 RoutingContextConfig::ctor
Dec 17 19:38:58.284797 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:38:58.284799 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:38:58.284926 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 19:38:58.284929 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 19:38:58.284932 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:38:58.284936  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:38:58.284939  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:38:58.284942 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:38:58.284949 RoutingContextConfig::ctor
Dec 17 19:38:58.284952 RoutingContextConfig::ctor
Dec 17 19:38:58.284969 <LONG>:5690 Added VRF to table default; 0
Dec 17 19:38:58.284976 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 19:38:58.284979 <LONG>::<LONG>: check 0
Dec 17 19:38:58.284981  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:38:58.284984 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:38:58.284989 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:38:58.284991 <LONG>: action 0
Dec 17 19:38:58.284999 <LONG>: empty auth_profile_tree
Dec 17 19:38:58.285001 <LONG>: no access profiles, clean up
Dec 17 19:38:58.285003 <LONG>
Dec 17 19:38:58.285009 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:38:58.285281 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:38:58.285283 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:38:58.285285 <LONG>: check 0, retVal 1
Dec 17 19:38:58.285496 === Configuration load succeeded ===
Dec 17 19:38:58.293269 Framework : : SNMP Mib Tables init
Dec 17 19:38:58.297456 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:38:58.297473 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:38:58.297478 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:38:58.297480 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:38:58.297486 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:38:58.297497 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:38:58.297503 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:38:58.297505 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:38:58.297508 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:38:58.297515 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:38:58.297776 <LONG> opened
Dec 17 19:38:58.297778 Read persistent Address Reservations
Dec 17 19:38:58.297795 Startup: ISSU State is IDLE
Dec 17 19:38:58.297911 <LONG>: 0 server names garbage collected
Dec 17 19:38:58.299973 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:38:58.329345 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:38:58.329390 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:38:58.346314 S6a: recovery complete
Dec 17 19:38:58.346325 Enter <LONG>
Dec 17 19:38:58.346362 authd_unix_ipc_setup: ipc done sockfd is 58
Dec 17 19:38:58.346384 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:38:58.346399 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:38:58.346410 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:38:58.346419 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:38:58.346431 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:38:58.346445 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:38:58.346455 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:38:58.346465 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:38:58.346474 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:38:58.346485 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:38:58.346495 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:38:58.346505 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:38:58.346514 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:38:58.346523 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:38:58.346545 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:38:58.346559 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 60
Dec 17 19:38:58.356916 ### GRES: done:
Dec 17 19:38:59.512602 authd_serv_listen: Got a new client tcp = no
Dec 17 19:38:59.512628 authd_serv_conn_new: accepted a new connection
Dec 17 19:38:59.512637 fresh message conn=0x0x73e2000
Dec 17 19:38:59.512641 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 19:38:59.512656 Process/Dispatch Client Message
Dec 17 19:38:59.512659 New Process/Dispatch Client Message
Dec 17 19:38:59.512671 <LONG>: num_of_tlvs:1
Dec 17 19:38:59.512673 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 19:38:59.512676 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 63, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 19:38:59.512687 <LONG> tunnel support false
Dec 17 19:38:59.512689 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 19:38:59.512941 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 19:38:59.512948 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 19:38:59.513005 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 19:38:58  srx1 authd[29938]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:38:58  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 19:38:58  srx1 authd[29938]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:38:58  srx1 authd[29938]: Startup: ISSU State is IDLE
Dec 17 19:38:58  srx1 authd[29938]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:39:08  srx1 mgd[29497]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=34 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:
Dec 17 19:38:58  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
filter drops: facility=31 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=7 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

#### cli W

```
Dec 17 19:39:16 srx1 clear-log[30450]: logfile cleared
Dec 17 19:39:24.295691 authd process starting, pid 30893 mode 2
Dec 17 19:39:24.295727 <LONG>
Dec 17 19:39:24.295732 enter <LONG>
Dec 17 19:39:24.295736 radius-server-name config init successful
Dec 17 19:39:24.295738 <LONG>: result=SUCCESS
Dec 17 19:39:24.295740 created authd_radius_module
Dec 17 19:39:24.295743 LDAP:AUTH: create LDAP module
Dec 17 19:39:24.295746 LDAP:CONFIG: result=SUCCESS
Dec 17 19:39:24.295748 Local : enter <LONG>
Dec 17 19:39:24.295750 Local : start <LONG>
Dec 17 19:39:24.295751 Local : created authd local module
Dec 17 19:39:24.295753 SECURID:AUTH: create ACE module
Dec 17 19:39:24.295762 Entering AceInitializeEx()
Dec 17 19:39:24.444620 Leaving AceInitializeEx()
Dec 17 19:39:24.444739 Framework : enter authd_state_timer_init
Dec 17 19:39:24.445085 authd_config_read: old seq 0 and new one 35
Dec 17 19:39:24.445163  Termintate-code: no configuration
Dec 17 19:39:24.445192 host-name changed in system config
Dec 17 19:39:24.445205 Extensible Services mode turned OFF
Dec 17 19:39:24.445226 DTCP Only CLI is OFF
Dec 17 19:39:24.445230 Radius flow-tap policy name is cleared
Dec 17 19:39:24.445234  <LONG>: no configuration
Dec 17 19:39:24.445235 <LONG>: action 0
Dec 17 19:39:24.445238 AaaService::configRead
Dec 17 19:39:24.445243 AaaService::configReadAccess
Dec 17 19:39:24.445291 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:39:24.445295 AaaService::RoutingContextConfig::ctor
Dec 17 19:39:24.445297 AaaService::RoutingContextConfig::ctor
Dec 17 19:39:24.445300 AaaService::RoutingContextConfig::ctor
Dec 17 19:39:24.445303 AaaService::RoutingContextConfig::ctor
Dec 17 19:39:24.445306 AaaService::RoutingContextConfig::ctor
Dec 17 19:39:24.445309 <LONG>: no tunnel-switch profiles configured
Dec 17 19:39:24.445312 configReadAaaOptions: no aaa options configured
Dec 17 19:39:24.445315 clearAllAaaOptionEntry
Dec 17 19:39:24.445317 AaaService::configReadAaaAttachment
Dec 17 19:39:24.445322 AaaService::configReadAaaAttachment: check 0
Dec 17 19:39:24.445325 <LONG>:5760: deleting vrf table
Dec 17 19:39:24.445331 RoutingContextConfig::ctor
Dec 17 19:39:24.445333 RoutingContextConfig::ctor
Dec 17 19:39:24.445348 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:39:24.445350 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:39:24.445449 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 19:39:24.445453 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 19:39:24.445456 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:39:24.445459  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:39:24.445462  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:39:24.445465 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:39:24.445472 RoutingContextConfig::ctor
Dec 17 19:39:24.445475 RoutingContextConfig::ctor
Dec 17 19:39:24.445492 <LONG>:5690 Added VRF to table default; 0
Dec 17 19:39:24.445498 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 19:39:24.445500 <LONG>::<LONG>: check 0
Dec 17 19:39:24.445503  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:39:24.445505 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:39:24.445511 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:39:24.445513 <LONG>: action 0
Dec 17 19:39:24.445520 <LONG>: empty auth_profile_tree
Dec 17 19:39:24.445522 <LONG>: no access profiles, clean up
Dec 17 19:39:24.445525 <LONG>
Dec 17 19:39:24.445531 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:39:24.445537 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:39:24.445539 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:39:24.445541 <LONG>: check 0, retVal 1
Dec 17 19:39:24.445745 === Configuration load succeeded ===
Dec 17 19:39:24.450745 Framework : : SNMP Mib Tables init
Dec 17 19:39:24.452590 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:39:24.452605 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:39:24.452611 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:39:24.452613 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:39:24.452621 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:39:24.452632 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:39:24.452637 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:39:24.452639 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:39:24.452643 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:39:24.452649 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:39:24.452881 <LONG> opened
Dec 17 19:39:24.452883 Read persistent Address Reservations
Dec 17 19:39:24.452899 Startup: ISSU State is IDLE
Dec 17 19:39:24.452999 <LONG>: 0 server names garbage collected
Dec 17 19:39:24.453256 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:39:24.483955 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:39:24.483961 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:39:24.490639 S6a: recovery complete
Dec 17 19:39:24.490648 Enter <LONG>
Dec 17 19:39:24.490682 authd_unix_ipc_setup: ipc done sockfd is 58
Dec 17 19:39:24.490702 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:39:24.490716 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:39:24.490728 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:39:24.490738 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:39:24.490752 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:39:24.490765 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:39:24.490775 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:39:24.490786 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:39:24.490796 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:39:24.490807 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:39:24.490817 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:39:24.490828 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:39:24.490849 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:39:24.490859 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:39:24.490885 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:39:24.490900 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 60
Dec 17 19:39:24.501414 ### GRES: done:
Dec 17 19:39:28.528542 authd_serv_listen: Got a new client tcp = no
Dec 17 19:39:28.528594 authd_serv_conn_new: accepted a new connection
Dec 17 19:39:28.528664 fresh message conn=0x0x73e2000
Dec 17 19:39:28.528671 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 19:39:28.528699 Process/Dispatch Client Message
Dec 17 19:39:28.528705 New Process/Dispatch Client Message
Dec 17 19:39:28.528725 <LONG>: num_of_tlvs:1
Dec 17 19:39:28.528731 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 19:39:28.528736 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 63, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 19:39:28.528755 <LONG> tunnel support false
Dec 17 19:39:28.528760 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 19:39:28.528783 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 19:39:28.528788 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 19:39:28.528795 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 19:39:24  srx1 authd[30893]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:39:24  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 19:39:24  srx1 authd[30893]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:39:24  srx1 authd[30893]: Startup: ISSU State is IDLE
Dec 17 19:39:24  srx1 authd[30893]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:39:29  srx1 mgd[30445]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=24 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:
Dec 17 19:39:24  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
filter drops: facility=14 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

#### cli-save Cn

```
Dec 17 19:39:48 srx1 clear-log[31840]: logfile cleared
Dec 17 19:39:55.620931 authd process starting, pid 32280 mode 2
Dec 17 19:39:55.620972 <LONG>
Dec 17 19:39:55.620977 enter <LONG>
Dec 17 19:39:55.620981 radius-server-name config init successful
Dec 17 19:39:55.620983 <LONG>: result=SUCCESS
Dec 17 19:39:55.620985 created authd_radius_module
Dec 17 19:39:55.620988 LDAP:AUTH: create LDAP module
Dec 17 19:39:55.620990 LDAP:CONFIG: result=SUCCESS
Dec 17 19:39:55.620992 Local : enter <LONG>
Dec 17 19:39:55.620994 Local : start <LONG>
Dec 17 19:39:55.620996 Local : created authd local module
Dec 17 19:39:55.620998 SECURID:AUTH: create ACE module
Dec 17 19:39:55.621006 Entering AceInitializeEx()
Dec 17 19:39:55.788908 Leaving AceInitializeEx()
Dec 17 19:39:55.788997 Framework : enter authd_state_timer_init
Dec 17 19:39:55.789322 authd_config_read: old seq 0 and new one 37
Dec 17 19:39:55.789397  Termintate-code: no configuration
Dec 17 19:39:55.789421 host-name changed in system config
Dec 17 19:39:55.789435 Extensible Services mode turned OFF
Dec 17 19:39:55.789455 DTCP Only CLI is OFF
Dec 17 19:39:55.789459 Radius flow-tap policy name is cleared
Dec 17 19:39:55.789463  <LONG>: no configuration
Dec 17 19:39:55.789464 <LONG>: action 0
Dec 17 19:39:55.789467 AaaService::configRead
Dec 17 19:39:55.789472 AaaService::configReadAccess
Dec 17 19:39:55.789517 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:39:55.789520 AaaService::RoutingContextConfig::ctor
Dec 17 19:39:55.789523 AaaService::RoutingContextConfig::ctor
Dec 17 19:39:55.789525 AaaService::RoutingContextConfig::ctor
Dec 17 19:39:55.789529 AaaService::RoutingContextConfig::ctor
Dec 17 19:39:55.789531 AaaService::RoutingContextConfig::ctor
Dec 17 19:39:55.789534 <LONG>: no tunnel-switch profiles configured
Dec 17 19:39:55.789537 configReadAaaOptions: no aaa options configured
Dec 17 19:39:55.789540 clearAllAaaOptionEntry
Dec 17 19:39:55.789542 AaaService::configReadAaaAttachment
Dec 17 19:39:55.789547 AaaService::configReadAaaAttachment: check 0
Dec 17 19:39:55.789550 <LONG>:5760: deleting vrf table
Dec 17 19:39:55.789557 RoutingContextConfig::ctor
Dec 17 19:39:55.789559 RoutingContextConfig::ctor
Dec 17 19:39:55.789573 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:39:55.789575 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:39:55.789670 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 19:39:55.789674 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 19:39:55.789677 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:39:55.789680  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:39:55.789683  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:39:55.789686 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:39:55.789693 RoutingContextConfig::ctor
Dec 17 19:39:55.789696 RoutingContextConfig::ctor
Dec 17 19:39:55.789721 <LONG>:5690 Added VRF to table default; 0
Dec 17 19:39:55.789728 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 19:39:55.789730 <LONG>::<LONG>: check 0
Dec 17 19:39:55.789733  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:39:55.789735 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:39:55.789741 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:39:55.789744 <LONG>: action 0
Dec 17 19:39:55.789751 <LONG>: empty auth_profile_tree
Dec 17 19:39:55.789753 <LONG>: no access profiles, clean up
Dec 17 19:39:55.789755 <LONG>
Dec 17 19:39:55.789762 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:39:55.789768 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:39:55.789770 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:39:55.789772 <LONG>: check 0, retVal 1
Dec 17 19:39:55.789984 === Configuration load succeeded ===
Dec 17 19:39:55.794977 Framework : : SNMP Mib Tables init
Dec 17 19:39:55.796771 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:39:55.796788 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:39:55.796793 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:39:55.796795 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:39:55.796803 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:39:55.796814 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:39:55.796820 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:39:55.796822 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:39:55.796825 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:39:55.796841 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:39:55.797063 <LONG> opened
Dec 17 19:39:55.797065 Read persistent Address Reservations
Dec 17 19:39:55.797081 Startup: ISSU State is IDLE
Dec 17 19:39:55.797173 <LONG>: 0 server names garbage collected
Dec 17 19:39:55.797419 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:39:55.828922 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:39:55.828939 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:39:55.835648 S6a: recovery complete
Dec 17 19:39:55.835658 Enter <LONG>
Dec 17 19:39:55.835694 authd_unix_ipc_setup: ipc done sockfd is 58
Dec 17 19:39:55.835722 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:39:55.835736 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:39:55.835748 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:39:55.835761 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:39:55.835772 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:39:55.835786 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:39:55.835796 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:39:55.835807 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:39:55.835818 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:39:55.835930 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:39:55.835949 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:39:55.835963 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:39:55.836003 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:39:55.836014 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:39:55.836044 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:39:55.836065 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 60
Dec 17 19:39:55.846735 ### GRES: done:
Dec 17 19:39:59.229920 authd_serv_listen: Got a new client tcp = no
Dec 17 19:39:59.229977 authd_serv_conn_new: accepted a new connection
Dec 17 19:39:59.230047 fresh message conn=0x0x73e2000
Dec 17 19:39:59.230054 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 19:39:59.230083 Process/Dispatch Client Message
Dec 17 19:39:59.230088 New Process/Dispatch Client Message
Dec 17 19:39:59.230109 <LONG>: num_of_tlvs:1
Dec 17 19:39:59.230115 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 19:39:59.230120 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 63, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 19:39:59.230140 <LONG> tunnel support false
Dec 17 19:39:59.230145 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 19:39:59.230167 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 19:39:59.230173 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 19:39:59.230179 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 19:39:55  srx1 authd[32280]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:39:55  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 19:39:55  srx1 authd[32280]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:39:55  srx1 authd[32280]: Startup: ISSU State is IDLE
Dec 17 19:39:55  srx1 authd[32280]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:40:08  srx1 mgd[31838]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=42 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:
Dec 17 19:39:55  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
filter drops: facility=16 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

#### cli-save N

```
Dec 17 19:40:16 srx1 clear-log[32815]: logfile cleared
Dec 17 19:40:24.070376 authd process starting, pid 33261 mode 2
Dec 17 19:40:24.070413 <LONG>
Dec 17 19:40:24.070419 enter <LONG>
Dec 17 19:40:24.070423 radius-server-name config init successful
Dec 17 19:40:24.070425 <LONG>: result=SUCCESS
Dec 17 19:40:24.070427 created authd_radius_module
Dec 17 19:40:24.070430 LDAP:AUTH: create LDAP module
Dec 17 19:40:24.070433 LDAP:CONFIG: result=SUCCESS
Dec 17 19:40:24.070435 Local : enter <LONG>
Dec 17 19:40:24.070437 Local : start <LONG>
Dec 17 19:40:24.070439 Local : created authd local module
Dec 17 19:40:24.070441 SECURID:AUTH: create ACE module
Dec 17 19:40:24.070448 Entering AceInitializeEx()
Dec 17 19:40:24.237512 Leaving AceInitializeEx()
Dec 17 19:40:24.237606 Framework : enter authd_state_timer_init
Dec 17 19:40:24.237934 authd_config_read: old seq 0 and new one 39
Dec 17 19:40:24.238004  Termintate-code: no configuration
Dec 17 19:40:24.238028 host-name changed in system config
Dec 17 19:40:24.238042 Extensible Services mode turned OFF
Dec 17 19:40:24.238063 DTCP Only CLI is OFF
Dec 17 19:40:24.238067 Radius flow-tap policy name is cleared
Dec 17 19:40:24.238070  <LONG>: no configuration
Dec 17 19:40:24.238072 <LONG>: action 0
Dec 17 19:40:24.238074 AaaService::configRead
Dec 17 19:40:24.238080 AaaService::configReadAccess
Dec 17 19:40:24.238125 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:40:24.238128 AaaService::RoutingContextConfig::ctor
Dec 17 19:40:24.238131 AaaService::RoutingContextConfig::ctor
Dec 17 19:40:24.238133 AaaService::RoutingContextConfig::ctor
Dec 17 19:40:24.238137 AaaService::RoutingContextConfig::ctor
Dec 17 19:40:24.238139 AaaService::RoutingContextConfig::ctor
Dec 17 19:40:24.238142 <LONG>: no tunnel-switch profiles configured
Dec 17 19:40:24.238145 configReadAaaOptions: no aaa options configured
Dec 17 19:40:24.238148 clearAllAaaOptionEntry
Dec 17 19:40:24.238150 AaaService::configReadAaaAttachment
Dec 17 19:40:24.238156 AaaService::configReadAaaAttachment: check 0
Dec 17 19:40:24.238158 <LONG>:5760: deleting vrf table
Dec 17 19:40:24.238165 RoutingContextConfig::ctor
Dec 17 19:40:24.238168 RoutingContextConfig::ctor
Dec 17 19:40:24.238187 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:40:24.238189 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:40:24.238288 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 19:40:24.238292 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 19:40:24.238338 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:40:24.238343  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:40:24.238346  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:40:24.238349 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:40:24.238358 RoutingContextConfig::ctor
Dec 17 19:40:24.238361 RoutingContextConfig::ctor
Dec 17 19:40:24.238381 <LONG>:5690 Added VRF to table default; 0
Dec 17 19:40:24.238388 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 19:40:24.238391 <LONG>::<LONG>: check 0
Dec 17 19:40:24.238393  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:40:24.238395 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:40:24.238401 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:40:24.238404 <LONG>: action 0
Dec 17 19:40:24.238412 <LONG>: empty auth_profile_tree
Dec 17 19:40:24.238414 <LONG>: no access profiles, clean up
Dec 17 19:40:24.238416 <LONG>
Dec 17 19:40:24.238423 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:40:24.238430 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:40:24.238431 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:40:24.238433 <LONG>: check 0, retVal 1
Dec 17 19:40:24.238638 === Configuration load succeeded ===
Dec 17 19:40:24.243566 Framework : : SNMP Mib Tables init
Dec 17 19:40:24.245505 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:40:24.245523 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:40:24.245528 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:40:24.245531 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:40:24.245539 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:40:24.245549 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:40:24.245556 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:40:24.245558 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:40:24.245561 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:40:24.245568 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:40:24.245800 <LONG> opened
Dec 17 19:40:24.245802 Read persistent Address Reservations
Dec 17 19:40:24.245818 Startup: ISSU State is IDLE
Dec 17 19:40:24.245933 <LONG>: 0 server names garbage collected
Dec 17 19:40:24.246190 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:40:24.276265 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:40:24.276281 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:40:24.283121 S6a: recovery complete
Dec 17 19:40:24.283131 Enter <LONG>
Dec 17 19:40:24.283180 authd_unix_ipc_setup: ipc done sockfd is 58
Dec 17 19:40:24.283202 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:40:24.283218 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:40:24.283230 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:40:24.283241 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:40:24.283252 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:40:24.283267 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:40:24.283276 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:40:24.283287 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:40:24.283297 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:40:24.283308 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:40:24.283317 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:40:24.283328 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:40:24.283339 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:40:24.283349 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:40:24.283374 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:40:24.283390 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 60
Dec 17 19:40:24.293977 ### GRES: done:
Dec 17 19:40:28.144598 authd_serv_listen: Got a new client tcp = no
Dec 17 19:40:28.144641 authd_serv_conn_new: accepted a new connection
Dec 17 19:40:28.144687 fresh message conn=0x0x73e2000
Dec 17 19:40:28.144692 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 19:40:28.144712 Process/Dispatch Client Message
Dec 17 19:40:28.144715 New Process/Dispatch Client Message
Dec 17 19:40:28.144729 <LONG>: num_of_tlvs:1
Dec 17 19:40:28.144733 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 19:40:28.144737 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 63, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 19:40:28.144752 <LONG> tunnel support false
Dec 17 19:40:28.144755 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 19:40:28.144769 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 19:40:28.144772 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 19:40:28.144776 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 19:40:24  srx1 authd[33261]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:40:24  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 19:40:24  srx1 authd[33261]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:40:24  srx1 authd[33261]: Startup: ISSU State is IDLE
Dec 17 19:40:24  srx1 authd[33261]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:40:36  srx1 mgd[32813]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=42 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:
Dec 17 19:40:24  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
filter drops: facility=16 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

#### cli-save Cr

```
Dec 17 19:40:45 srx1 clear-log[33792]: logfile cleared
Dec 17 19:40:53.172007 authd process starting, pid 34238 mode 2
Dec 17 19:40:53.172162 <LONG>
Dec 17 19:40:53.172169 enter <LONG>
Dec 17 19:40:53.172174 radius-server-name config init successful
Dec 17 19:40:53.172176 <LONG>: result=SUCCESS
Dec 17 19:40:53.172178 created authd_radius_module
Dec 17 19:40:53.172183 LDAP:AUTH: create LDAP module
Dec 17 19:40:53.172185 LDAP:CONFIG: result=SUCCESS
Dec 17 19:40:53.172187 Local : enter <LONG>
Dec 17 19:40:53.172189 Local : start <LONG>
Dec 17 19:40:53.172191 Local : created authd local module
Dec 17 19:40:53.172193 SECURID:AUTH: create ACE module
Dec 17 19:40:53.172202 Entering AceInitializeEx()
Dec 17 19:40:53.307548 Leaving AceInitializeEx()
Dec 17 19:40:53.307678 Framework : enter authd_state_timer_init
Dec 17 19:40:53.308029 authd_config_read: old seq 0 and new one 41
Dec 17 19:40:53.308110  Termintate-code: no configuration
Dec 17 19:40:53.308135 host-name changed in system config
Dec 17 19:40:53.308149 Extensible Services mode turned OFF
Dec 17 19:40:53.308169 DTCP Only CLI is OFF
Dec 17 19:40:53.308173 Radius flow-tap policy name is cleared
Dec 17 19:40:53.308177  <LONG>: no configuration
Dec 17 19:40:53.308179 <LONG>: action 0
Dec 17 19:40:53.308181 AaaService::configRead
Dec 17 19:40:53.308187 AaaService::configReadAccess
Dec 17 19:40:53.308234 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:40:53.308237 AaaService::RoutingContextConfig::ctor
Dec 17 19:40:53.308240 AaaService::RoutingContextConfig::ctor
Dec 17 19:40:53.308242 AaaService::RoutingContextConfig::ctor
Dec 17 19:40:53.308246 AaaService::RoutingContextConfig::ctor
Dec 17 19:40:53.308248 AaaService::RoutingContextConfig::ctor
Dec 17 19:40:53.308252 <LONG>: no tunnel-switch profiles configured
Dec 17 19:40:53.308254 configReadAaaOptions: no aaa options configured
Dec 17 19:40:53.308257 clearAllAaaOptionEntry
Dec 17 19:40:53.308259 AaaService::configReadAaaAttachment
Dec 17 19:40:53.308265 AaaService::configReadAaaAttachment: check 0
Dec 17 19:40:53.308267 <LONG>:5760: deleting vrf table
Dec 17 19:40:53.308274 RoutingContextConfig::ctor
Dec 17 19:40:53.308277 RoutingContextConfig::ctor
Dec 17 19:40:53.308291 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:40:53.308293 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:40:53.308395 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 19:40:53.308399 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 19:40:53.308402 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:40:53.308406  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:40:53.308409  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:40:53.308411 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:40:53.308418 RoutingContextConfig::ctor
Dec 17 19:40:53.308421 RoutingContextConfig::ctor
Dec 17 19:40:53.308438 <LONG>:5690 Added VRF to table default; 0
Dec 17 19:40:53.308444 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 19:40:53.308446 <LONG>::<LONG>: check 0
Dec 17 19:40:53.308449  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:40:53.308451 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:40:53.308457 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:40:53.308460 <LONG>: action 0
Dec 17 19:40:53.308467 <LONG>: empty auth_profile_tree
Dec 17 19:40:53.308489 <LONG>: no access profiles, clean up
Dec 17 19:40:53.308492 <LONG>
Dec 17 19:40:53.308498 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:40:53.308505 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:40:53.308507 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:40:53.308508 <LONG>: check 0, retVal 1
Dec 17 19:40:53.308732 === Configuration load succeeded ===
Dec 17 19:40:53.313743 Framework : : SNMP Mib Tables init
Dec 17 19:40:53.315661 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:40:53.315678 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:40:53.315683 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:40:53.315686 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:40:53.315696 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:40:53.315706 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:40:53.315712 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:40:53.315714 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:40:53.315717 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:40:53.315724 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:40:53.316003 <LONG> opened
Dec 17 19:40:53.316005 Read persistent Address Reservations
Dec 17 19:40:53.316022 Startup: ISSU State is IDLE
Dec 17 19:40:53.316125 <LONG>: 0 server names garbage collected
Dec 17 19:40:53.316378 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:40:53.347596 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:40:53.347603 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:40:53.355475 S6a: recovery complete
Dec 17 19:40:53.355484 Enter <LONG>
Dec 17 19:40:53.355517 authd_unix_ipc_setup: ipc done sockfd is 58
Dec 17 19:40:53.355535 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:40:53.355549 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:40:53.355560 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:40:53.355570 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:40:53.355581 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:40:53.355595 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:40:53.355606 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:40:53.355616 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:40:53.355625 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:40:53.355635 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:40:53.355645 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:40:53.355663 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:40:53.355673 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:40:53.355682 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:40:53.355707 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:40:53.355722 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 60
Dec 17 19:40:53.365849 ### GRES: done:
Dec 17 19:40:57.236968 authd_serv_listen: Got a new client tcp = no
Dec 17 19:40:57.237024 authd_serv_conn_new: accepted a new connection
Dec 17 19:40:57.237062 fresh message conn=0x0x73e2000
Dec 17 19:40:57.237069 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 19:40:57.237097 Process/Dispatch Client Message
Dec 17 19:40:57.237103 New Process/Dispatch Client Message
Dec 17 19:40:57.237123 <LONG>: num_of_tlvs:1
Dec 17 19:40:57.237129 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 19:40:57.237135 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 63, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 19:40:57.237156 <LONG> tunnel support false
Dec 17 19:40:57.237161 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 19:40:57.237183 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 19:40:57.237188 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 19:40:57.237194 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 19:40:53  srx1 authd[34238]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:40:53  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 19:40:53  srx1 authd[34238]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:40:53  srx1 authd[34238]: Startup: ISSU State is IDLE
Dec 17 19:40:53  srx1 authd[34238]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:41:06  srx1 mgd[33790]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=42 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:
Dec 17 19:40:53  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
filter drops: facility=16 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

#### cli-save R

```
Dec 17 19:41:15 srx1 clear-log[34768]: logfile cleared
Dec 17 19:41:22.984370 authd process starting, pid 35214 mode 2
Dec 17 19:41:22.984409 <LONG>
Dec 17 19:41:22.984414 enter <LONG>
Dec 17 19:41:22.984418 radius-server-name config init successful
Dec 17 19:41:22.984420 <LONG>: result=SUCCESS
Dec 17 19:41:22.984423 created authd_radius_module
Dec 17 19:41:22.984426 LDAP:AUTH: create LDAP module
Dec 17 19:41:22.984428 LDAP:CONFIG: result=SUCCESS
Dec 17 19:41:22.984430 Local : enter <LONG>
Dec 17 19:41:22.984432 Local : start <LONG>
Dec 17 19:41:22.984434 Local : created authd local module
Dec 17 19:41:22.984436 SECURID:AUTH: create ACE module
Dec 17 19:41:22.984443 Entering AceInitializeEx()
Dec 17 19:41:23.148681 Leaving AceInitializeEx()
Dec 17 19:41:23.148778 Framework : enter authd_state_timer_init
Dec 17 19:41:23.149108 authd_config_read: old seq 0 and new one 43
Dec 17 19:41:23.149184  Termintate-code: no configuration
Dec 17 19:41:23.149209 host-name changed in system config
Dec 17 19:41:23.149223 Extensible Services mode turned OFF
Dec 17 19:41:23.149244 DTCP Only CLI is OFF
Dec 17 19:41:23.149248 Radius flow-tap policy name is cleared
Dec 17 19:41:23.149252  <LONG>: no configuration
Dec 17 19:41:23.149254 <LONG>: action 0
Dec 17 19:41:23.149256 AaaService::configRead
Dec 17 19:41:23.149262 AaaService::configReadAccess
Dec 17 19:41:23.149307 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 19:41:23.149310 AaaService::RoutingContextConfig::ctor
Dec 17 19:41:23.149313 AaaService::RoutingContextConfig::ctor
Dec 17 19:41:23.149316 AaaService::RoutingContextConfig::ctor
Dec 17 19:41:23.149319 AaaService::RoutingContextConfig::ctor
Dec 17 19:41:23.149322 AaaService::RoutingContextConfig::ctor
Dec 17 19:41:23.149325 <LONG>: no tunnel-switch profiles configured
Dec 17 19:41:23.149448 configReadAaaOptions: no aaa options configured
Dec 17 19:41:23.149452 clearAllAaaOptionEntry
Dec 17 19:41:23.149454 AaaService::configReadAaaAttachment
Dec 17 19:41:23.149460 AaaService::configReadAaaAttachment: check 0
Dec 17 19:41:23.149463 <LONG>:5760: deleting vrf table
Dec 17 19:41:23.149469 RoutingContextConfig::ctor
Dec 17 19:41:23.149472 RoutingContextConfig::ctor
Dec 17 19:41:23.149487 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 19:41:23.149490 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 19:41:23.149586 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 19:41:23.149590 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 19:41:23.149593 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 19:41:23.149596  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:41:23.149599  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 19:41:23.149602 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 19:41:23.149609 RoutingContextConfig::ctor
Dec 17 19:41:23.149612 RoutingContextConfig::ctor
Dec 17 19:41:23.149628 <LONG>:5690 Added VRF to table default; 0
Dec 17 19:41:23.149634 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 19:41:23.149637 <LONG>::<LONG>: check 0
Dec 17 19:41:23.149639  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 19:41:23.149641 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 19:41:23.149647 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 19:41:23.149650 <LONG>: action 0
Dec 17 19:41:23.149656 <LONG>: empty auth_profile_tree
Dec 17 19:41:23.149658 <LONG>: no access profiles, clean up
Dec 17 19:41:23.149661 <LONG>
Dec 17 19:41:23.149667 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 19:41:23.149674 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 19:41:23.149675 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 19:41:23.149677 <LONG>: check 0, retVal 1
Dec 17 19:41:23.149900 === Configuration load succeeded ===
Dec 17 19:41:23.154867 Framework : : SNMP Mib Tables init
Dec 17 19:41:23.156744 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 19:41:23.156761 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 19:41:23.156767 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 19:41:23.156769 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 19:41:23.156777 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 19:41:23.156788 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 19:41:23.156794 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 19:41:23.156796 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 19:41:23.156800 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 19:41:23.156807 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 19:41:23.157044 <LONG> opened
Dec 17 19:41:23.157046 Read persistent Address Reservations
Dec 17 19:41:23.157065 Startup: ISSU State is IDLE
Dec 17 19:41:23.157174 <LONG>: 0 server names garbage collected
Dec 17 19:41:23.157426 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 19:41:23.188598 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 19:41:23.188614 <LONG> prev_mode=other-backup <LONG>
Dec 17 19:41:23.195405 S6a: recovery complete
Dec 17 19:41:23.195414 Enter <LONG>
Dec 17 19:41:23.195448 authd_unix_ipc_setup: ipc done sockfd is 58
Dec 17 19:41:23.195469 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 19:41:23.195483 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 19:41:23.195495 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 19:41:23.195507 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 19:41:23.195518 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 19:41:23.195530 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 19:41:23.195540 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 19:41:23.195550 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 19:41:23.195561 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 19:41:23.195574 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 19:41:23.195585 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 19:41:23.195596 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 19:41:23.195607 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 19:41:23.195618 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 19:41:23.195644 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 19:41:23.195659 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 60
Dec 17 19:41:23.206237 ### GRES: done:
Dec 17 19:41:27.051127 authd_serv_listen: Got a new client tcp = no
Dec 17 19:41:27.051184 authd_serv_conn_new: accepted a new connection
Dec 17 19:41:27.051267 fresh message conn=0x0x73e2000
Dec 17 19:41:27.051274 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 19:41:27.051301 Process/Dispatch Client Message
Dec 17 19:41:27.051306 New Process/Dispatch Client Message
Dec 17 19:41:27.051324 <LONG>: num_of_tlvs:1
Dec 17 19:41:27.051330 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 19:41:27.051335 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 63, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 19:41:27.051354 <LONG> tunnel support false
Dec 17 19:41:27.051358 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 19:41:27.051378 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 19:41:27.051383 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 19:41:27.051389 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 19:41:22  srx1 authd[35214]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 19:41:22  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 19:41:23  srx1 authd[35214]: <LONG>: <LONG>: registering 11 rows
Dec 17 19:41:23  srx1 authd[35214]: Startup: ISSU State is IDLE
Dec 17 19:41:23  srx1 authd[35214]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 19:41:36  srx1 mgd[34766]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=42 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match cli:
Dec 17 19:41:22  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
filter drops: facility=16 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match netconf:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

```

Closable: yes

