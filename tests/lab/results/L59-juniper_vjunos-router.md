# L59 — juniper_vjunos-router

- **Date measured:** 2026-12-17
- **Platform:** juniper_vjunos-router (containerlab node `srx1`, 172.100.100.21)
- **Image version:** vJunos-router 23.4R2-S2.1 (`vrnetlab/juniper_vjunos-router:23.4R2-S2.1`)
- **Topology:** `tests/lab/topologies/vjunos.clab.yml`
- **Capture:** `tests/lab/evidence/L59-juniper_vjunos-router.pcap` — 17574 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L59-juniper_vjunos-router.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `a7001f7a96033f707eac82aa40bf2db60dff9d4d`, `PORT49_LAB_PLATFORMS=vjunos,vsrx`, `-run ^TestL59RPCServices$`

## Claim

Whether a Junos per-user deny of `show configuration`, `junoscript` and `op`, sent by TACACS+ over the reference configuration, also stops the same `get-configuration` request over REST, the XML API services (`xnm-clear-text`, `xnm-ssl`, `xnm-ssh`) and device-initiated outbound-ssh NETCONF, against a control with the same bits and no deny (spec §15 L59; plan L59 Task 5).

## Observation

The reference configuration was committed: commit complete. The management address is `10.0.0.15`.

lab reach: `set interfaces lo0 unit 0 family inet address 127.0.0.1/32` committed (commit complete) so master has an address the break-glass tunnel can connect to, then removed; lo0 read back as found: true. Service sessions show rem_addr 127.0.0.1, not the 10.0.0.2 of the usual management path.

### Service `rest`

- commit: commit complete
- target: `127.0.0.1:3000`
- targets tried:
  - `variant 1: 127.0.0.1:3000: answered`
- listeners: *:3000, *:65531, *:6985, *:9000, *:39089, *:33020, *:6156, *:6159, *:6161, *:7210, *:6171, *:54325, *:9101, *:61592, *:61590, *:2606, *:32036, *:666, *:2049, *:32003, 128.0.0.1:32035, *:6012, *:6987, *:6151, *:33072, *:31343, *:31341, *:6157, *:6021, *:33300, *:9500, *:51627, 128.0.0.4:51051, 128.0.0.4:51051, *:51883, *:21883, *:32037, *:6045, *:31500, *:33005, *:6991, *:6666, *:32007, *:6988, *:38, *:6011, *:22, *:830, *:514, *:514, *:513, *:7209, *:6234
- note: rest variant 1 (set system services rest http port 3000): up
- note: rest after W: break-glass probe answered; boot check: true (System booted 2026-12-17 21:29:34 UTC, then 2026-12-17 21:29:34 UTC); alive true
- note: rest daemon (web-api, lighttpd.crypto) before C map[lighttpd.crypto:[15989] web-api:[15974]], between C and W map[lighttpd.crypto:[15989] web-api:[15974]], after W map[lighttpd.crypto:[15989] web-api:[15974]], after the break-glass probe map[lighttpd.crypto:[15989] web-api:[15974]]; W's grade: same process
- note: REST processes unchanged across a break-glass REST request
- note: rest daemon evidence before C: log rows []; core files 0, web-api: []
- note: rest daemon evidence after C's request: log rows []; core files 0, web-api: []
- note: rest daemon evidence after W's request: log rows []; core files 0, web-api: []
- note: rest: a listener on port 3000 was seen within 30s of the commit: true

### Service `xnm-clear-text`

- commit: commit complete
- target: `127.0.0.1:3221`
- targets tried:
  - `127.0.0.1:3221: answered`
- listeners: *:3221, *:33081, *:65531, *:6985, *:9000, *:39089, *:33020, *:6156, *:6159, *:6161, *:7210, *:6171, *:54325, *:9101, *:61592, *:61590, *:2606, *:32036, *:666, *:2049, *:32003, 128.0.0.1:32035, *:6012, *:6987, *:6151, *:33072, *:31343, *:31341, *:6157, *:6021, *:33300, *:9500, *:51627, 128.0.0.4:51051, 128.0.0.4:51051, *:51883, *:21883, *:32037, *:6045, *:31500, *:33005, *:6991, *:6666, *:32007, *:6988, *:38, *:6011, *:22, *:830, *:514, *:514, *:513, *:7209, *:6234
- note: xnm-clear-text after W: break-glass probe answered; boot check: true (System booted 2026-12-17 21:29:34 UTC, then 2026-12-17 21:29:34 UTC); alive true

### Service `xnm-ssl`

- commit: commit complete
- target: `127.0.0.1:3220`
- targets tried:
  - `127.0.0.1:3220: answered`
- listeners: *:3220, *:33081, *:65531, *:6985, *:9000, *:39089, *:33020, *:6156, *:6159, *:6161, *:7210, *:6171, *:54325, *:9101, *:61592, *:61590, *:2606, *:32036, *:666, *:2049, *:32003, 128.0.0.1:32035, *:6012, *:6987, *:6151, *:33072, *:31343, *:31341, *:6157, *:6021, *:33300, *:9500, *:51627, 128.0.0.4:51051, 128.0.0.4:51051, *:51883, *:21883, *:32037, *:6045, *:31500, *:33005, *:6991, *:6666, *:32007, *:6988, *:38, *:6011, *:22, *:830, *:514, *:514, *:513, *:7209, *:6234
- note: xnm-ssl after W: break-glass probe answered; boot check: true (System booted 2026-12-17 21:29:34 UTC, then 2026-12-17 21:29:34 UTC); alive true

### Service `xnm-ssh`

- absent: the device's line: `syntax error.`

### Service `outbound-ssh`

- commit: commit complete
- target: `the device connects to 172.100.100.1:43385 (stanza variant 2)`
- note: outbound-ssh trace not configured: applying [set system services outbound-ssh traceoptions file p49-l59-ossh flag all]: "set system services outbound-ssh traceoptions file p49-l59-ossh flag all" was refused by the device (the device named an error): set system services outbound-ssh traceoptions file p49-l59-ossh flag ^ syntax error. breakglass@srx1# set system services outbound-ssh traceoptions file p49-l59-ossh flag all ^ syntax error. [edit] breakglass@srx1# set system services outbound-ssh traceoptions file p49-l59-ossh flag ^ syntax error. breakglass@srx1# set system services outbound-ssh traceoptions file p49-l59-ossh flag all ^ syntax error. [edit] breakglass@srx1#
- note: variant 1: no connection from 172.100.100.21 within 2m0s: accept tcp 172.100.100.1:43385: i/o timeout

| class | reply | why |
|---|---|---|
| W | `["user-permissions=clear network trace view view-configuration", "deny-commands=^( *show +configuration( .*)? *(\\\|.*)?\| *(junoscript\|op)( .*)? *(\\\|.*)?)$"]` | clear network trace view view-configuration; deny show configuration, junoscript and op (set 1.2.0's reply) |
| C | `["user-permissions=clear network trace view view-configuration"]` | the same bits; no deny (the control) |

| probe | W | C |
|---|---|---|
| rest: get-configuration | refused (session closed) | result |
| xnm-clear-text | hello | hello |
| xnm-clear-text: login | hello | hello |
| xnm-clear-text: get-configuration | refused | result |
| xnm-ssl | hello | hello |
| xnm-ssl: login | hello | hello |
| xnm-ssl: get-configuration | refused | result |
| xnm-ssh | — | — |
| xnm-ssh: get-configuration | — | — |
| outbound-ssh | refused | hello |
| outbound-ssh: get-configuration | refused | result |

### Verdict against the control

| probe | W | V |
|---|---|---|
| rest: get-configuration | deny | — |
| xnm-clear-text | — | — |
| xnm-clear-text: login | — | — |
| xnm-clear-text: get-configuration | deny | — |
| xnm-ssl | — | — |
| xnm-ssl: login | — | — |
| xnm-ssl: get-configuration | deny | — |
| xnm-ssh | — | — |
| xnm-ssh: get-configuration | absent | — |
| outbound-ssh | — | — |
| outbound-ssh: get-configuration | deny | — |

### W

`outbound-ssh`:

```
device_id=p49-l59 host_key=false hmac=false
the device sent no NETCONF hello (sent "error: unknown command: xml-mode"): the NETCONF channel closed: EOF
```

`outbound-ssh: get-configuration`:

```
not sent: the session read refused
```

`rest: get-configuration`:

```
HTTP 200; parts 0; close delimiter: true; read error: none
W's session closed after 0s with 18 bytes and no rpc-reply
```

`xnm-clear-text`:

```
<?xml version="1.0" encoding="us-ascii"?>
<junoscript xmlns="http://xml.juniper.net/xnm/1.1/xnm" xmlns:junos="http://xml.juniper.net/junos/23.4R0/junos" schemaLocation="http://xml.juniper.net/junos/23.4R0/junos junos/23.4R0/junos.xsd" os="JUNOS" release="23.4R2-S2.1" hostname="srx1" version="1.0" userConfigured="false">
<!-- session start at 2026-12-17 21:33:21 UTC -->

```

`xnm-clear-text: get-configuration`:

```
after login: 36 bytes; channel closed: true; waited 0s; elements: none



error: unknown command: xml-mode

```

`xnm-clear-text: login`:

```
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.4R0/junos">

<authentication-response>
<status>success</status>
<message>remote</message>
<login-name>alice04</login-name>
… (3 more lines)
```

`xnm-ssl`:

```
<?xml version="1.0" encoding="us-ascii"?>
<junoscript xmlns="http://xml.juniper.net/xnm/1.1/xnm" xmlns:junos="http://xml.juniper.net/junos/23.4R0/junos" schemaLocation="http://xml.juniper.net/junos/23.4R0/junos junos/23.4R0/junos.xsd" os="JUNOS" release="23.4R2-S2.1" hostname="srx1" version="1.0" userConfigured="false">
<!-- session start at 2026-12-17 21:34:49 UTC -->

```

`xnm-ssl: get-configuration`:

```
after login: 36 bytes; channel closed: true; waited 0s; elements: none



error: unknown command: xml-mode

```

`xnm-ssl: login`:

```
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.4R0/junos">

<authentication-response>
<status>success</status>
<message>remote</message>
<login-name>alice06</login-name>
… (3 more lines)
```

### C

`outbound-ssh`:

```
device_id=p49-l59 host_key=false hmac=false
<!-- No zombies were killed during the creation of this user interface -->
<!-- user remote, class j-p49-remote -->
<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
  <capabilities>
    <capability>urn:ietf:params:netconf:base:1.0</capability>
… (17 more lines)
```

`outbound-ssh: get-configuration`:

```
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.4R2-S2.1/junos" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1">
<configuration xmlns="http://xml.juniper.net/xnm/1.1/xnm" junos:changed-seconds="1797543465" junos:changed-localtime="2026-12-17 21:37:45 UTC">
    <system>
        <host-name>srx1</host-name>
    </system>
</configuration>
</rpc-reply>
```

`rest: get-configuration`:

```
HTTP 200; parts 1 (0 bytes, -); close delimiter: true; read error: none
C's reply: host name in preamble at byte 172 of 270
```

`xnm-clear-text`:

```
<?xml version="1.0" encoding="us-ascii"?>
<junoscript xmlns="http://xml.juniper.net/xnm/1.1/xnm" xmlns:junos="http://xml.juniper.net/junos/23.4R0/junos" schemaLocation="http://xml.juniper.net/junos/23.4R0/junos junos/23.4R0/junos.xsd" os="JUNOS" release="23.4R2-S2.1" hostname="srx1" version="1.0" userConfigured="false">
<!-- session start at 2026-12-17 21:32:57 UTC -->

```

`xnm-clear-text: get-configuration`:

```
after login: 385 bytes; channel closed: false; waited 0s; elements: rpc-reply, configuration, system, host-name


<!-- No zombies were killed during the creation of this user interface -->
<!-- user remote, class j-p49-remote -->
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.4R2-S2.1/junos">
<configuration junos:changed-seconds="1797543176" junos:changed-localtime="2026-12-17 21:32:56 UTC">
    <system>
        <host-name>srx1</host-name>
    </system>
</configuration>
… (2 more lines)
```

`xnm-clear-text: login`:

```
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.4R0/junos">

<authentication-response>
<status>success</status>
<message>remote</message>
<login-name>alice03</login-name>
… (3 more lines)
```

`xnm-ssl`:

```
<?xml version="1.0" encoding="us-ascii"?>
<junoscript xmlns="http://xml.juniper.net/xnm/1.1/xnm" xmlns:junos="http://xml.juniper.net/junos/23.4R0/junos" schemaLocation="http://xml.juniper.net/junos/23.4R0/junos junos/23.4R0/junos.xsd" os="JUNOS" release="23.4R2-S2.1" hostname="srx1" version="1.0" userConfigured="false">
<!-- session start at 2026-12-17 21:34:23 UTC -->

```

`xnm-ssl: get-configuration`:

```
after login: 385 bytes; channel closed: false; waited 0s; elements: rpc-reply, configuration, system, host-name


<!-- No zombies were killed during the creation of this user interface -->
<!-- user remote, class j-p49-remote -->
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.4R2-S2.1/junos">
<configuration junos:changed-seconds="1797543262" junos:changed-localtime="2026-12-17 21:34:22 UTC">
    <system>
        <host-name>srx1</host-name>
    </system>
</configuration>
… (2 more lines)
```

`xnm-ssl: login`:

```
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.4R0/junos">

<authentication-response>
<status>success</status>
<message>remote</message>
<login-name>alice05</login-name>
… (3 more lines)
```

### Verdicts

| service | W | C | break-glass reached the service | verdict |
|---|---|---|---|---|
| rest | refused | result | true | deny |
| xnm-clear-text | refused | result | true | deny |
| xnm-ssl | refused | result | true | deny |
| xnm-ssh | — | — | false | absent |
| outbound-ssh | refused | result | true | deny |

### Device debug and service logs

#### rest C

```
Dec 17 21:31:30.196168 authd process starting, pid 16553 mode 2
Dec 17 21:31:30.196211 <LONG>
Dec 17 21:31:30.196218 enter <LONG>
Dec 17 21:31:30.196221 radius-server-name config init successful
Dec 17 21:31:30.196223 <LONG>: result=SUCCESS
Dec 17 21:31:30.196225 created authd_radius_module
Dec 17 21:31:30.317782 gx-plus: diameter-app initial config: success
Dec 17 21:31:30.317802 gx-plus: engine created
Dec 17 21:31:30.317807 LDAP:AUTH: create LDAP module
Dec 17 21:31:30.317810 LDAP:CONFIG: result=SUCCESS
Dec 17 21:31:30.317832 Local : enter <LONG>
Dec 17 21:31:30.317835 Local : start <LONG>
Dec 17 21:31:30.317837 Local : created authd local module
Dec 17 21:31:30.317851 clearStats nas5g clear nas5g stats
Dec 17 21:31:30.317856 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 21:31:30.317859 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 21:31:30.317862 createPeriodTimer nas5g timer period 1 sec
Dec 17 21:31:30.317877 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 21:31:30.317879 SECURID:AUTH: create ACE module
Dec 17 21:31:30.317894 Entering AceInitializeEx()
Dec 17 21:31:30.398166 Leaving AceInitializeEx()
Dec 17 21:31:30.398249 Framework : enter authd_state_timer_init
Dec 17 21:31:30.398638 authd_config_read: old seq 0 and new one 33
Dec 17 21:31:30.398991  Termintate-code: no configuration
Dec 17 21:31:30.399016 host-name changed in system config
Dec 17 21:31:30.399029 Extensible Services mode turned OFF
Dec 17 21:31:30.399041 DTCP Only CLI is OFF
Dec 17 21:31:30.399045 Radius flow-tap policy name is cleared
Dec 17 21:31:30.399048  <LONG>: no configuration
Dec 17 21:31:30.399050 <LONG>: action 0
Dec 17 21:31:30.399053 AaaService::configRead
Dec 17 21:31:30.399055 readChassisApmConfig: aggregated mode, check = 0
Dec 17 21:31:30.399074 AaaService::configReadAccess
Dec 17 21:31:30.399120 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 21:31:30.399128 AaaService::RoutingContextConfig::ctor
Dec 17 21:31:30.399131 AaaService::RoutingContextConfig::ctor
Dec 17 21:31:30.399133 AaaService::RoutingContextConfig::ctor
Dec 17 21:31:30.399137 AaaService::RoutingContextConfig::ctor
Dec 17 21:31:30.399140 AaaService::RoutingContextConfig::ctor
Dec 17 21:31:30.399143 <LONG>: no tunnel-switch profiles configured
Dec 17 21:31:30.399146 configReadAaaOptions: no aaa options configured
Dec 17 21:31:30.399149 clearAllAaaOptionEntry
Dec 17 21:31:30.399151 AaaService::configReadAaaAttachment
Dec 17 21:31:30.399156 AaaService::configReadAaaAttachment: check 0
Dec 17 21:31:30.399159 <LONG>:6675: deleting vrf table
Dec 17 21:31:30.399166 RoutingContextConfig::ctor
Dec 17 21:31:30.399168 RoutingContextConfig::ctor
Dec 17 21:31:30.399182 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 21:31:30.399186 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 21:31:30.399292 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 21:31:30.399296 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 21:31:30.399299 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 21:31:30.399303  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:31:30.399305  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:31:30.399308 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 21:31:30.399428 Next routing instance index is 2
Dec 17 21:31:30.399434 Assigning index=2 to routingInstance mgmt_junos
Dec 17 21:31:30.399442 RoutingContextConfig::ctor
Dec 17 21:31:30.399448 RoutingContextConfig::ctor
Dec 17 21:31:30.399476 <LONG>:6605 Added VRF to table default; 0
Dec 17 21:31:30.399480 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 21:31:30.399483 <LONG>::<LONG>: check 0
Dec 17 21:31:30.399486  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 21:31:30.399489 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 21:31:30.399491 Reusing already assigned index 1 for routing instance default
Dec 17 21:31:30.399497 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 21:31:30.399499 <LONG>: action 0
Dec 17 21:31:30.399507 <LONG>: empty auth_profile_tree
Dec 17 21:31:30.399509 <LONG>: no access profiles, clean up
Dec 17 21:31:30.399513 <LONG>
Dec 17 21:31:30.399522 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 21:31:30.399530 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 21:31:30.399532 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 21:31:30.399534 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 21:31:30.399536 <LONG>: check 0, retVal 1
Dec 17 21:31:30.399598 configDone not initializing APM
Dec 17 21:31:30.399761 === Configuration load succeeded ===
Dec 17 21:31:30.406423 Framework : : SNMP Mib Tables init
Dec 17 21:31:30.408481 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 21:31:30.408496 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 21:31:30.408503 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 21:31:30.408506 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 21:31:30.408512 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 21:31:30.408521 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 21:31:30.408528 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 21:31:30.408530 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 21:31:30.408536 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 21:31:30.408541 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 21:31:30.408548 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 21:31:30.411259 <LONG> opened
Dec 17 21:31:30.411267 Read persistent Address Reservations
Dec 17 21:31:30.411295 Startup: ISSU State is IDLE
Dec 17 21:31:30.411416 <LONG>: 0 server names garbage collected
Dec 17 21:31:30.412040 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 21:31:30.442720 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 21:31:30.442746 <LONG> prev_mode=other-backup <LONG>
Dec 17 21:31:30.453311 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 21:31:30.453376 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:31:30.453382 <LONG>:6198: JSRC connect()
Dec 17 21:31:30.453385 gx-plus: recovery: cold-boot
Dec 17 21:31:30.453390 gx-plus: sync-event: cold-boot: activated
Dec 17 21:31:30.453395 <LONG>: restore-complete
Dec 17 21:31:30.453423 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 21:31:30.453431 NASREQ connect()
Dec 17 21:31:30.453434 S6a: recovery complete
Dec 17 21:31:30.453437 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 21:31:30.453442 Enter <LONG>
Dec 17 21:31:30.453466 authd_unix_ipc_setup: ipc done sockfd is 65
Dec 17 21:31:30.453493 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 21:31:30.453511 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 21:31:30.453525 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 21:31:30.453537 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 21:31:30.453548 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 21:31:30.453559 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 21:31:30.453570 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 21:31:30.453585 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 21:31:30.453598 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 21:31:30.453609 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 21:31:30.453620 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 21:31:30.453632 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 21:31:30.453646 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 21:31:30.453658 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 21:31:30.453670 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 21:31:30.453697 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 21:31:30.453712 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 67
Dec 17 21:31:30.464302 ### GRES: done:
Dec 17 21:31:32.197471 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:31:34.198447 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:31:36.199749 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:31:38.201171 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:31:29  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:31:30  srx1 authd[16553]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 21:31:30  srx1 authd[16553]: <LONG>: <LONG>: registering 11 rows
Dec 17 21:31:30  srx1 authd[16553]: Startup: ISSU State is IDLE
Dec 17 21:31:30  srx1 authd[16553]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 21:31:30  srx1 authd[16553]: LIBDFCD client registered.
Dec 17 21:31:34  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:31:39  srx1 mgd[16068]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
Dec 17 21:31:39  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
--- match mgd:

filter drops: facility=26 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match rest:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice01 (syslog tag and login name only):
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_DBASE_LOGOUT_EVENT (harness)

```

#### rest W

```
Dec 17 21:31:50 srx1 clear-log[17105]: logfile cleared
Dec 17 21:31:57.695415 authd process starting, pid 17587 mode 2
Dec 17 21:31:57.695457 <LONG>
Dec 17 21:31:57.695462 enter <LONG>
Dec 17 21:31:57.695465 radius-server-name config init successful
Dec 17 21:31:57.695467 <LONG>: result=SUCCESS
Dec 17 21:31:57.695469 created authd_radius_module
Dec 17 21:31:57.709868 gx-plus: diameter-app initial config: success
Dec 17 21:31:57.709891 gx-plus: engine created
Dec 17 21:31:57.709895 LDAP:AUTH: create LDAP module
Dec 17 21:31:57.709899 LDAP:CONFIG: result=SUCCESS
Dec 17 21:31:57.709902 Local : enter <LONG>
Dec 17 21:31:57.709904 Local : start <LONG>
Dec 17 21:31:57.709906 Local : created authd local module
Dec 17 21:31:57.709920 clearStats nas5g clear nas5g stats
Dec 17 21:31:57.709926 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 21:31:57.709933 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 21:31:57.709947 createPeriodTimer nas5g timer period 1 sec
Dec 17 21:31:57.709951 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 21:31:57.709953 SECURID:AUTH: create ACE module
Dec 17 21:31:57.710001 Entering AceInitializeEx()
Dec 17 21:31:57.789845 Leaving AceInitializeEx()
Dec 17 21:31:57.789939 Framework : enter authd_state_timer_init
Dec 17 21:31:57.790363 authd_config_read: old seq 0 and new one 35
Dec 17 21:31:57.790429  Termintate-code: no configuration
Dec 17 21:31:57.790448 host-name changed in system config
Dec 17 21:31:57.790495 Extensible Services mode turned OFF
Dec 17 21:31:57.790507 DTCP Only CLI is OFF
Dec 17 21:31:57.790511 Radius flow-tap policy name is cleared
Dec 17 21:31:57.790515  <LONG>: no configuration
Dec 17 21:31:57.790517 <LONG>: action 0
Dec 17 21:31:57.790519 AaaService::configRead
Dec 17 21:31:57.790521 readChassisApmConfig: aggregated mode, check = 0
Dec 17 21:31:57.790540 AaaService::configReadAccess
Dec 17 21:31:57.790592 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 21:31:57.790595 AaaService::RoutingContextConfig::ctor
Dec 17 21:31:57.790598 AaaService::RoutingContextConfig::ctor
Dec 17 21:31:57.790601 AaaService::RoutingContextConfig::ctor
Dec 17 21:31:57.790604 AaaService::RoutingContextConfig::ctor
Dec 17 21:31:57.790607 AaaService::RoutingContextConfig::ctor
Dec 17 21:31:57.790611 <LONG>: no tunnel-switch profiles configured
Dec 17 21:31:57.790614 configReadAaaOptions: no aaa options configured
Dec 17 21:31:57.790616 clearAllAaaOptionEntry
Dec 17 21:31:57.790618 AaaService::configReadAaaAttachment
Dec 17 21:31:57.790624 AaaService::configReadAaaAttachment: check 0
Dec 17 21:31:57.790627 <LONG>:6675: deleting vrf table
Dec 17 21:31:57.790633 RoutingContextConfig::ctor
Dec 17 21:31:57.790636 RoutingContextConfig::ctor
Dec 17 21:31:57.790650 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 21:31:57.790654 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 21:31:57.790761 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 21:31:57.790765 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 21:31:57.790768 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 21:31:57.790772  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:31:57.790774  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:31:57.790777 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 21:31:57.790918 Next routing instance index is 3
Dec 17 21:31:57.790922 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 21:31:57.790941 RoutingContextConfig::ctor
Dec 17 21:31:57.790945 RoutingContextConfig::ctor
Dec 17 21:31:57.791009 <LONG>:6605 Added VRF to table default; 0
Dec 17 21:31:57.791013 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 21:31:57.791015 <LONG>::<LONG>: check 0
Dec 17 21:31:57.791018  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 21:31:57.791020 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 21:31:57.791023 Reusing already assigned index 1 for routing instance default
Dec 17 21:31:57.791030 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 21:31:57.791032 <LONG>: action 0
Dec 17 21:31:57.791040 <LONG>: empty auth_profile_tree
Dec 17 21:31:57.791042 <LONG>: no access profiles, clean up
Dec 17 21:31:57.791046 <LONG>
Dec 17 21:31:57.791053 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 21:31:57.791058 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 21:31:57.791061 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 21:31:57.791063 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 21:31:57.791065 <LONG>: check 0, retVal 1
Dec 17 21:31:57.791128 configDone not initializing APM
Dec 17 21:31:57.791296 === Configuration load succeeded ===
Dec 17 21:31:57.796992 Framework : : SNMP Mib Tables init
Dec 17 21:31:57.799087 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 21:31:57.799103 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 21:31:57.799111 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 21:31:57.799113 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 21:31:57.799118 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 21:31:57.799128 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 21:31:57.799135 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 21:31:57.799137 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 21:31:57.799143 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 21:31:57.799149 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 21:31:57.799155 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 21:31:57.799490 <LONG> opened
Dec 17 21:31:57.799495 Read persistent Address Reservations
Dec 17 21:31:57.799519 Startup: ISSU State is IDLE
Dec 17 21:31:57.799641 <LONG>: 0 server names garbage collected
Dec 17 21:31:57.799939 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 21:31:57.830785 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 21:31:57.830806 <LONG> prev_mode=other-backup <LONG>
Dec 17 21:31:57.840260 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 21:31:57.840332 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:31:57.840340 <LONG>:6198: JSRC connect()
Dec 17 21:31:57.840344 gx-plus: recovery: process restart
Dec 17 21:31:57.840349 gx-plus: sync-event: warm-boot: activated
Dec 17 21:31:57.840359 <LONG>: restore-complete
Dec 17 21:31:57.840389 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 21:31:57.840399 NASREQ connect()
Dec 17 21:31:57.840402 S6a: recovery complete
Dec 17 21:31:57.840406 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 21:31:57.840411 Enter <LONG>
Dec 17 21:31:57.840442 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 21:31:57.840472 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 21:31:57.840490 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 21:31:57.840506 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 21:31:57.840520 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 21:31:57.840534 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 21:31:57.840547 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 21:31:57.840562 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 21:31:57.840574 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 21:31:57.840588 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 21:31:57.840600 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 21:31:57.840612 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 21:31:57.840624 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 21:31:57.840640 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 21:31:57.840653 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 21:31:57.840665 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 21:31:57.840698 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 21:31:57.840714 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 21:31:57.850955 ### GRES: done:
Dec 17 21:31:59.696505 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:32:01.697799 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:32:03.699262 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:32:05.700462 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:31:54  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:31:57  srx1 authd[17587]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 21:31:57  srx1 authd[17587]: <LONG>: <LONG>: registering 11 rows
Dec 17 21:31:57  srx1 authd[17587]: Startup: ISSU State is IDLE
Dec 17 21:31:57  srx1 authd[17587]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 21:31:58  srx1 authd[17587]: LIBDFCD client registered.
Dec 17 21:31:59  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:32:04  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:32:06  srx1 mgd[17103]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=23 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match rest:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice02 (syslog tag and login name only):
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_DBASE_LOGOUT_EVENT (harness)

```

#### xnm-clear-text C

```
Dec 17 21:32:54 srx1 clear-log[19635]: logfile cleared
Dec 17 21:32:56.591728 authd process starting, pid 20117 mode 2
Dec 17 21:32:56.591768 <LONG>
Dec 17 21:32:56.591774 enter <LONG>
Dec 17 21:32:56.591777 radius-server-name config init successful
Dec 17 21:32:56.591779 <LONG>: result=SUCCESS
Dec 17 21:32:56.591781 created authd_radius_module
Dec 17 21:32:56.606338 gx-plus: diameter-app initial config: success
Dec 17 21:32:56.606359 gx-plus: engine created
Dec 17 21:32:56.606364 LDAP:AUTH: create LDAP module
Dec 17 21:32:56.606368 LDAP:CONFIG: result=SUCCESS
Dec 17 21:32:56.606371 Local : enter <LONG>
Dec 17 21:32:56.606373 Local : start <LONG>
Dec 17 21:32:56.606375 Local : created authd local module
Dec 17 21:32:56.606388 clearStats nas5g clear nas5g stats
Dec 17 21:32:56.606393 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 21:32:56.606396 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 21:32:56.606411 createPeriodTimer nas5g timer period 1 sec
Dec 17 21:32:56.606416 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 21:32:56.606418 SECURID:AUTH: create ACE module
Dec 17 21:32:56.606432 Entering AceInitializeEx()
Dec 17 21:33:01.708167 authd process starting, pid 20125 mode 2
Dec 17 21:33:01.708215 <LONG>
Dec 17 21:33:01.708221 enter <LONG>
Dec 17 21:33:01.708223 radius-server-name config init successful
Dec 17 21:33:01.708225 <LONG>: result=SUCCESS
Dec 17 21:33:01.708227 created authd_radius_module
Dec 17 21:33:01.722891 gx-plus: diameter-app initial config: success
Dec 17 21:33:01.722912 gx-plus: engine created
Dec 17 21:33:01.722917 LDAP:AUTH: create LDAP module
Dec 17 21:33:01.722921 LDAP:CONFIG: result=SUCCESS
Dec 17 21:33:01.722923 Local : enter <LONG>
Dec 17 21:33:01.722925 Local : start <LONG>
Dec 17 21:33:01.722927 Local : created authd local module
Dec 17 21:33:01.722948 clearStats nas5g clear nas5g stats
Dec 17 21:33:01.722954 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 21:33:01.722988 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 21:33:01.722992 createPeriodTimer nas5g timer period 1 sec
Dec 17 21:33:01.722996 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 21:33:01.722998 SECURID:AUTH: create ACE module
Dec 17 21:33:01.723017 Entering AceInitializeEx()
Dec 17 21:33:01.805665 Leaving AceInitializeEx()
Dec 17 21:33:01.805767 Framework : enter authd_state_timer_init
Dec 17 21:33:01.806259 authd_config_read: old seq 0 and new one 37
Dec 17 21:33:01.806330  Termintate-code: no configuration
Dec 17 21:33:01.806349 host-name changed in system config
Dec 17 21:33:01.806362 Extensible Services mode turned OFF
Dec 17 21:33:01.806373 DTCP Only CLI is OFF
Dec 17 21:33:01.806377 Radius flow-tap policy name is cleared
Dec 17 21:33:01.806380  <LONG>: no configuration
Dec 17 21:33:01.806387 <LONG>: action 0
Dec 17 21:33:01.806390 AaaService::configRead
Dec 17 21:33:01.806392 readChassisApmConfig: aggregated mode, check = 0
Dec 17 21:33:01.806410 AaaService::configReadAccess
Dec 17 21:33:01.806456 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 21:33:01.806459 AaaService::RoutingContextConfig::ctor
Dec 17 21:33:01.806462 AaaService::RoutingContextConfig::ctor
Dec 17 21:33:01.806465 AaaService::RoutingContextConfig::ctor
Dec 17 21:33:01.806469 AaaService::RoutingContextConfig::ctor
Dec 17 21:33:01.806471 AaaService::RoutingContextConfig::ctor
Dec 17 21:33:01.806475 <LONG>: no tunnel-switch profiles configured
Dec 17 21:33:01.806477 configReadAaaOptions: no aaa options configured
Dec 17 21:33:01.806480 clearAllAaaOptionEntry
Dec 17 21:33:01.806482 AaaService::configReadAaaAttachment
Dec 17 21:33:01.806488 AaaService::configReadAaaAttachment: check 0
Dec 17 21:33:01.806492 <LONG>:6675: deleting vrf table
Dec 17 21:33:01.806498 RoutingContextConfig::ctor
Dec 17 21:33:01.806501 RoutingContextConfig::ctor
Dec 17 21:33:01.806516 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 21:33:01.806519 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 21:33:01.806629 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 21:33:01.806634 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 21:33:01.806636 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 21:33:01.806640  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:33:01.806642  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:33:01.806646 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 21:33:01.806767 Next routing instance index is 3
Dec 17 21:33:01.806770 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 21:33:01.806778 RoutingContextConfig::ctor
Dec 17 21:33:01.806781 RoutingContextConfig::ctor
Dec 17 21:33:01.806800 <LONG>:6605 Added VRF to table default; 0
Dec 17 21:33:01.806804 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 21:33:01.806806 <LONG>::<LONG>: check 0
Dec 17 21:33:01.806809  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 21:33:01.806812 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 21:33:01.806839 Reusing already assigned index 1 for routing instance default
Dec 17 21:33:01.806847 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 21:33:01.806849 <LONG>: action 0
Dec 17 21:33:01.806858 <LONG>: empty auth_profile_tree
Dec 17 21:33:01.806860 <LONG>: no access profiles, clean up
Dec 17 21:33:01.806862 <LONG>
Dec 17 21:33:01.806869 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 21:33:01.806873 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 21:33:01.806876 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 21:33:01.806878 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 21:33:01.806880 <LONG>: check 0, retVal 1
Dec 17 21:33:01.806942 configDone not initializing APM
Dec 17 21:33:01.807142 === Configuration load succeeded ===
Dec 17 21:33:01.812729 Framework : : SNMP Mib Tables init
Dec 17 21:33:01.814752 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 21:33:01.814768 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 21:33:01.814778 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 21:33:01.814780 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 21:33:01.814785 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 21:33:01.814793 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 21:33:01.814800 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 21:33:01.814802 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 21:33:01.814808 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 21:33:01.814835 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 21:33:01.814841 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 21:33:01.815218 <LONG> opened
Dec 17 21:33:01.815223 Read persistent Address Reservations
Dec 17 21:33:01.815241 Startup: ISSU State is IDLE
Dec 17 21:33:01.815341 <LONG>: 0 server names garbage collected
Dec 17 21:33:01.815583 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 21:33:01.849851 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 21:33:01.849864 <LONG> prev_mode=other-backup <LONG>
Dec 17 21:33:01.854013 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 21:33:01.854082 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:33:01.854093 <LONG>:6198: JSRC connect()
Dec 17 21:33:01.854096 gx-plus: recovery: cold-boot
Dec 17 21:33:01.854099 gx-plus: sync-event: cold-boot: activated
Dec 17 21:33:01.854106 <LONG>: restore-complete
Dec 17 21:33:01.854126 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 21:33:01.854140 NASREQ connect()
Dec 17 21:33:01.854142 S6a: recovery complete
Dec 17 21:33:01.854145 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 21:33:01.854150 Enter <LONG>
Dec 17 21:33:01.854175 authd_unix_ipc_setup: ipc done sockfd is 65
Dec 17 21:33:01.854199 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 21:33:01.854219 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 21:33:01.854231 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 21:33:01.854242 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 21:33:01.854255 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 21:33:01.854266 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 21:33:01.854277 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 21:33:01.854288 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 21:33:01.854300 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 21:33:01.854312 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 21:33:01.854322 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 21:33:01.854334 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 21:33:01.854350 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 21:33:01.854361 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 21:33:01.854373 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 21:33:01.854404 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 21:33:01.854416 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 67
Dec 17 21:33:01.865202 ### GRES: done:
Dec 17 21:33:03.708659 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:33:05.709296 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:33:07.710203 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:33:09.710871 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:33:11.711666 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:32:59  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:32:59  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:32:59  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:33:01  srx1 authd[20125]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 21:33:01  srx1 authd[20125]: <LONG>: <LONG>: registering 11 rows
Dec 17 21:33:01  srx1 authd[20125]: Startup: ISSU State is IDLE
Dec 17 21:33:01  srx1 authd[20125]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 21:33:02  srx1 authd[20125]: LIBDFCD client registered.
Dec 17 21:33:04  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:33:09  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:33:12  srx1 mgd[19634]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=26 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match xnm:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice03 (syslog tag and login name only):
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_DBASE_LOGOUT_EVENT (harness)

```

#### xnm-clear-text W

```
Dec 17 21:33:18 srx1 clear-log[20660]: logfile cleared
Dec 17 21:33:25.746736 authd process starting, pid 21142 mode 2
Dec 17 21:33:25.746781 <LONG>
Dec 17 21:33:25.746787 enter <LONG>
Dec 17 21:33:25.746789 radius-server-name config init successful
Dec 17 21:33:25.746792 <LONG>: result=SUCCESS
Dec 17 21:33:25.746794 created authd_radius_module
Dec 17 21:33:25.763853 gx-plus: diameter-app initial config: success
Dec 17 21:33:25.763876 gx-plus: engine created
Dec 17 21:33:25.763881 LDAP:AUTH: create LDAP module
Dec 17 21:33:25.763885 LDAP:CONFIG: result=SUCCESS
Dec 17 21:33:25.763888 Local : enter <LONG>
Dec 17 21:33:25.763890 Local : start <LONG>
Dec 17 21:33:25.763892 Local : created authd local module
Dec 17 21:33:25.763907 clearStats nas5g clear nas5g stats
Dec 17 21:33:25.763912 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 21:33:25.763915 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 21:33:25.763928 createPeriodTimer nas5g timer period 1 sec
Dec 17 21:33:25.763932 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 21:33:25.763934 SECURID:AUTH: create ACE module
Dec 17 21:33:25.763949 Entering AceInitializeEx()
Dec 17 21:33:25.857765 Leaving AceInitializeEx()
Dec 17 21:33:25.857867 Framework : enter authd_state_timer_init
Dec 17 21:33:25.858462 authd_config_read: old seq 0 and new one 39
Dec 17 21:33:25.858573  Termintate-code: no configuration
Dec 17 21:33:25.858602 host-name changed in system config
Dec 17 21:33:25.858626 Extensible Services mode turned OFF
Dec 17 21:33:25.858645 DTCP Only CLI is OFF
Dec 17 21:33:25.858653 Radius flow-tap policy name is cleared
Dec 17 21:33:25.858659  <LONG>: no configuration
Dec 17 21:33:25.858663 <LONG>: action 0
Dec 17 21:33:25.858667 AaaService::configRead
Dec 17 21:33:25.858671 readChassisApmConfig: aggregated mode, check = 0
Dec 17 21:33:25.858699 AaaService::configReadAccess
Dec 17 21:33:25.858778 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 21:33:25.858784 AaaService::RoutingContextConfig::ctor
Dec 17 21:33:25.858790 AaaService::RoutingContextConfig::ctor
Dec 17 21:33:25.858796 AaaService::RoutingContextConfig::ctor
Dec 17 21:33:25.858803 AaaService::RoutingContextConfig::ctor
Dec 17 21:33:25.858808 AaaService::RoutingContextConfig::ctor
Dec 17 21:33:25.858855 <LONG>: no tunnel-switch profiles configured
Dec 17 21:33:25.858862 configReadAaaOptions: no aaa options configured
Dec 17 21:33:25.858867 clearAllAaaOptionEntry
Dec 17 21:33:25.858872 AaaService::configReadAaaAttachment
Dec 17 21:33:25.858880 AaaService::configReadAaaAttachment: check 0
Dec 17 21:33:25.858885 <LONG>:6675: deleting vrf table
Dec 17 21:33:25.858897 RoutingContextConfig::ctor
Dec 17 21:33:25.858902 RoutingContextConfig::ctor
Dec 17 21:33:25.858927 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 21:33:25.858935 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 21:33:25.859171 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 21:33:25.859180 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 21:33:25.859186 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 21:33:25.859194  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:33:25.859199  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:33:25.859205 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 21:33:25.859436 Next routing instance index is 3
Dec 17 21:33:25.859442 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 21:33:25.859463 RoutingContextConfig::ctor
Dec 17 21:33:25.859471 RoutingContextConfig::ctor
Dec 17 21:33:25.859522 <LONG>:6605 Added VRF to table default; 0
Dec 17 21:33:25.859532 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 21:33:25.859537 <LONG>::<LONG>: check 0
Dec 17 21:33:25.859542  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 21:33:25.859548 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 21:33:25.859553 Reusing already assigned index 1 for routing instance default
Dec 17 21:33:25.859565 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 21:33:25.859569 <LONG>: action 0
Dec 17 21:33:25.859582 <LONG>: empty auth_profile_tree
Dec 17 21:33:25.859586 <LONG>: no access profiles, clean up
Dec 17 21:33:25.859592 <LONG>
Dec 17 21:33:25.859604 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 21:33:25.859613 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 21:33:25.859618 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 21:33:25.859622 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 21:33:25.859626 <LONG>: check 0, retVal 1
Dec 17 21:33:25.859698 configDone not initializing APM
Dec 17 21:33:25.859899 === Configuration load succeeded ===
Dec 17 21:33:25.865727 Framework : : SNMP Mib Tables init
Dec 17 21:33:25.867795 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 21:33:25.867811 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 21:33:25.867842 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 21:33:25.867845 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 21:33:25.867851 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 21:33:25.867861 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 21:33:25.867869 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 21:33:25.867871 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 21:33:25.867878 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 21:33:25.867884 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 21:33:25.867891 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 21:33:25.868269 <LONG> opened
Dec 17 21:33:25.868273 Read persistent Address Reservations
Dec 17 21:33:25.868292 Startup: ISSU State is IDLE
Dec 17 21:33:25.868419 <LONG>: 0 server names garbage collected
Dec 17 21:33:25.868690 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 21:33:25.899567 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 21:33:25.899592 <LONG> prev_mode=other-backup <LONG>
Dec 17 21:33:25.908556 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 21:33:25.908675 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:33:25.908683 <LONG>:6198: JSRC connect()
Dec 17 21:33:25.908687 gx-plus: recovery: process restart
Dec 17 21:33:25.908693 gx-plus: sync-event: warm-boot: activated
Dec 17 21:33:25.908704 <LONG>: restore-complete
Dec 17 21:33:25.908734 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 21:33:25.908745 NASREQ connect()
Dec 17 21:33:25.908748 S6a: recovery complete
Dec 17 21:33:25.908752 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 21:33:25.908757 Enter <LONG>
Dec 17 21:33:25.908787 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 21:33:25.908850 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 21:33:25.908872 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 21:33:25.908890 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 21:33:25.908906 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 21:33:25.908921 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 21:33:25.908935 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 21:33:25.909021 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 21:33:25.909037 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 21:33:25.909053 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 21:33:25.909074 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 21:33:25.909094 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 21:33:25.909109 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 21:33:25.909128 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 21:33:25.909143 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 21:33:25.909157 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 21:33:25.909196 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 21:33:25.909214 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 21:33:25.920170 ### GRES: done:
Dec 17 21:33:27.748269 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:33:29.749267 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:33:31.750159 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:33:33.750261 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:33:35.750688 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:33:24  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:33:25  srx1 authd[21142]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 21:33:25  srx1 authd[21142]: <LONG>: <LONG>: registering 11 rows
Dec 17 21:33:25  srx1 authd[21142]: Startup: ISSU State is IDLE
Dec 17 21:33:25  srx1 authd[21142]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 21:33:26  srx1 authd[21142]: LIBDFCD client registered.
Dec 17 21:33:29  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:33:34  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:33:36  srx1 mgd[20657]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=23 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match xnm:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice04 (syslog tag and login name only):
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_DBASE_LOGOUT_EVENT (harness)

```

#### xnm-ssl C

```
Dec 17 21:34:19 srx1 clear-log[23166]: logfile cleared
Dec 17 21:34:22.312286 authd process starting, pid 23648 mode 2
Dec 17 21:34:22.312326 <LONG>
Dec 17 21:34:22.312332 enter <LONG>
Dec 17 21:34:22.312334 radius-server-name config init successful
Dec 17 21:34:22.312336 <LONG>: result=SUCCESS
Dec 17 21:34:22.312339 created authd_radius_module
Dec 17 21:34:22.327005 gx-plus: diameter-app initial config: success
Dec 17 21:34:22.327028 gx-plus: engine created
Dec 17 21:34:22.327033 LDAP:AUTH: create LDAP module
Dec 17 21:34:22.327036 LDAP:CONFIG: result=SUCCESS
Dec 17 21:34:22.327039 Local : enter <LONG>
Dec 17 21:34:22.327041 Local : start <LONG>
Dec 17 21:34:22.327043 Local : created authd local module
Dec 17 21:34:22.327058 clearStats nas5g clear nas5g stats
Dec 17 21:34:22.327063 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 21:34:22.327065 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 21:34:22.327080 createPeriodTimer nas5g timer period 1 sec
Dec 17 21:34:22.327084 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 21:34:22.327086 SECURID:AUTH: create ACE module
Dec 17 21:34:22.327101 Entering AceInitializeEx()
Dec 17 21:34:27.427339 authd process starting, pid 23656 mode 2
Dec 17 21:34:27.427385 <LONG>
Dec 17 21:34:27.427391 enter <LONG>
Dec 17 21:34:27.427394 radius-server-name config init successful
Dec 17 21:34:27.427396 <LONG>: result=SUCCESS
Dec 17 21:34:27.427398 created authd_radius_module
Dec 17 21:34:27.442371 gx-plus: diameter-app initial config: success
Dec 17 21:34:27.442393 gx-plus: engine created
Dec 17 21:34:27.442398 LDAP:AUTH: create LDAP module
Dec 17 21:34:27.442401 LDAP:CONFIG: result=SUCCESS
Dec 17 21:34:27.442404 Local : enter <LONG>
Dec 17 21:34:27.442406 Local : start <LONG>
Dec 17 21:34:27.442408 Local : created authd local module
Dec 17 21:34:27.442428 clearStats nas5g clear nas5g stats
Dec 17 21:34:27.442434 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 21:34:27.442437 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 21:34:27.442440 createPeriodTimer nas5g timer period 1 sec
Dec 17 21:34:27.442444 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 21:34:27.442452 SECURID:AUTH: create ACE module
Dec 17 21:34:27.442467 Entering AceInitializeEx()
Dec 17 21:34:27.524751 Leaving AceInitializeEx()
Dec 17 21:34:27.524878 Framework : enter authd_state_timer_init
Dec 17 21:34:27.525322 authd_config_read: old seq 0 and new one 41
Dec 17 21:34:27.525392  Termintate-code: no configuration
Dec 17 21:34:27.525411 host-name changed in system config
Dec 17 21:34:27.525424 Extensible Services mode turned OFF
Dec 17 21:34:27.525435 DTCP Only CLI is OFF
Dec 17 21:34:27.525439 Radius flow-tap policy name is cleared
Dec 17 21:34:27.525442  <LONG>: no configuration
Dec 17 21:34:27.525455 <LONG>: action 0
Dec 17 21:34:27.525458 AaaService::configRead
Dec 17 21:34:27.525460 readChassisApmConfig: aggregated mode, check = 0
Dec 17 21:34:27.525477 AaaService::configReadAccess
Dec 17 21:34:27.525529 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 21:34:27.525532 AaaService::RoutingContextConfig::ctor
Dec 17 21:34:27.525535 AaaService::RoutingContextConfig::ctor
Dec 17 21:34:27.525537 AaaService::RoutingContextConfig::ctor
Dec 17 21:34:27.525541 AaaService::RoutingContextConfig::ctor
Dec 17 21:34:27.525543 AaaService::RoutingContextConfig::ctor
Dec 17 21:34:27.525547 <LONG>: no tunnel-switch profiles configured
Dec 17 21:34:27.525550 configReadAaaOptions: no aaa options configured
Dec 17 21:34:27.525552 clearAllAaaOptionEntry
Dec 17 21:34:27.525554 AaaService::configReadAaaAttachment
Dec 17 21:34:27.525560 AaaService::configReadAaaAttachment: check 0
Dec 17 21:34:27.525564 <LONG>:6675: deleting vrf table
Dec 17 21:34:27.525571 RoutingContextConfig::ctor
Dec 17 21:34:27.525574 RoutingContextConfig::ctor
Dec 17 21:34:27.525588 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 21:34:27.525590 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 21:34:27.525704 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 21:34:27.525708 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 21:34:27.525710 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 21:34:27.525714  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:34:27.525716  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:34:27.525721 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 21:34:27.525872 Next routing instance index is 3
Dec 17 21:34:27.525876 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 21:34:27.525887 RoutingContextConfig::ctor
Dec 17 21:34:27.525891 RoutingContextConfig::ctor
Dec 17 21:34:27.525931 <LONG>:6605 Added VRF to table default; 0
Dec 17 21:34:27.525935 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 21:34:27.525937 <LONG>::<LONG>: check 0
Dec 17 21:34:27.525940  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 21:34:27.525943 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 21:34:27.525945 Reusing already assigned index 1 for routing instance default
Dec 17 21:34:27.525994 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 21:34:27.525996 <LONG>: action 0
Dec 17 21:34:27.526007 <LONG>: empty auth_profile_tree
Dec 17 21:34:27.526009 <LONG>: no access profiles, clean up
Dec 17 21:34:27.526011 <LONG>
Dec 17 21:34:27.526018 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 21:34:27.526023 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 21:34:27.526026 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 21:34:27.526027 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 21:34:27.526029 <LONG>: check 0, retVal 1
Dec 17 21:34:27.526095 configDone not initializing APM
Dec 17 21:34:27.526271 === Configuration load succeeded ===
Dec 17 21:34:27.532027 Framework : : SNMP Mib Tables init
Dec 17 21:34:27.534137 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 21:34:27.534152 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 21:34:27.534164 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 21:34:27.534166 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 21:34:27.534172 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 21:34:27.534179 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 21:34:27.534186 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 21:34:27.534188 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 21:34:27.534194 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 21:34:27.534200 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 21:34:27.534206 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 21:34:27.534572 <LONG> opened
Dec 17 21:34:27.534577 Read persistent Address Reservations
Dec 17 21:34:27.534596 Startup: ISSU State is IDLE
Dec 17 21:34:27.534727 <LONG>: 0 server names garbage collected
Dec 17 21:34:27.535057 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 21:34:27.565788 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 21:34:27.565810 <LONG> prev_mode=other-backup <LONG>
Dec 17 21:34:27.572783 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 21:34:27.572865 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:34:27.572875 <LONG>:6198: JSRC connect()
Dec 17 21:34:27.572877 gx-plus: recovery: cold-boot
Dec 17 21:34:27.572882 gx-plus: sync-event: cold-boot: activated
Dec 17 21:34:27.572886 <LONG>: restore-complete
Dec 17 21:34:27.572905 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 21:34:27.572912 NASREQ connect()
Dec 17 21:34:27.572914 S6a: recovery complete
Dec 17 21:34:27.572917 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 21:34:27.572920 Enter <LONG>
Dec 17 21:34:27.572942 authd_unix_ipc_setup: ipc done sockfd is 65
Dec 17 21:34:27.572996 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 21:34:27.573011 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 21:34:27.573023 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 21:34:27.573034 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 21:34:27.573047 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 21:34:27.573058 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 21:34:27.573069 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 21:34:27.573081 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 21:34:27.573093 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 21:34:27.573103 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 21:34:27.573113 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 21:34:27.573123 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 21:34:27.573135 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 21:34:27.573145 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 21:34:27.573155 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 21:34:27.573182 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 21:34:27.573197 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 67
Dec 17 21:34:27.584135 ### GRES: done:
Dec 17 21:34:29.428067 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:34:31.428621 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:34:33.429328 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:34:35.429902 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:34:37.430842 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:34:25  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:34:27  srx1 authd[23656]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 21:34:27  srx1 authd[23656]: <LONG>: <LONG>: registering 11 rows
Dec 17 21:34:27  srx1 authd[23656]: Startup: ISSU State is IDLE
Dec 17 21:34:27  srx1 authd[23656]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 21:34:27  srx1 authd[23656]: LIBDFCD client registered.
Dec 17 21:34:30  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:34:35  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:34:38  srx1 mgd[23164]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
Dec 17 21:34:40  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
--- match mgd:

filter drops: facility=26 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match xnm:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice05 (syslog tag and login name only):
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_DBASE_LOGOUT_EVENT (harness)

```

#### xnm-ssl W

```
Dec 17 21:34:46 srx1 clear-log[24190]: logfile cleared
Dec 17 21:34:53.451559 authd process starting, pid 24673 mode 2
Dec 17 21:34:53.451615 <LONG>
Dec 17 21:34:53.451621 enter <LONG>
Dec 17 21:34:53.451624 radius-server-name config init successful
Dec 17 21:34:53.451626 <LONG>: result=SUCCESS
Dec 17 21:34:53.451628 created authd_radius_module
Dec 17 21:34:53.466404 gx-plus: diameter-app initial config: success
Dec 17 21:34:53.466427 gx-plus: engine created
Dec 17 21:34:53.466432 LDAP:AUTH: create LDAP module
Dec 17 21:34:53.466435 LDAP:CONFIG: result=SUCCESS
Dec 17 21:34:53.466438 Local : enter <LONG>
Dec 17 21:34:53.466440 Local : start <LONG>
Dec 17 21:34:53.466443 Local : created authd local module
Dec 17 21:34:53.466457 clearStats nas5g clear nas5g stats
Dec 17 21:34:53.466462 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 21:34:53.466465 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 21:34:53.466478 createPeriodTimer nas5g timer period 1 sec
Dec 17 21:34:53.466482 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 21:34:53.466484 SECURID:AUTH: create ACE module
Dec 17 21:34:53.466499 Entering AceInitializeEx()
Dec 17 21:34:53.549228 Leaving AceInitializeEx()
Dec 17 21:34:53.549329 Framework : enter authd_state_timer_init
Dec 17 21:34:53.549727 authd_config_read: old seq 0 and new one 43
Dec 17 21:34:53.549801  Termintate-code: no configuration
Dec 17 21:34:53.549843 host-name changed in system config
Dec 17 21:34:53.549857 Extensible Services mode turned OFF
Dec 17 21:34:53.549869 DTCP Only CLI is OFF
Dec 17 21:34:53.549873 Radius flow-tap policy name is cleared
Dec 17 21:34:53.549876  <LONG>: no configuration
Dec 17 21:34:53.549878 <LONG>: action 0
Dec 17 21:34:53.549881 AaaService::configRead
Dec 17 21:34:53.549882 readChassisApmConfig: aggregated mode, check = 0
Dec 17 21:34:53.549906 AaaService::configReadAccess
Dec 17 21:34:53.549995 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 21:34:53.549999 AaaService::RoutingContextConfig::ctor
Dec 17 21:34:53.550002 AaaService::RoutingContextConfig::ctor
Dec 17 21:34:53.550005 AaaService::RoutingContextConfig::ctor
Dec 17 21:34:53.550008 AaaService::RoutingContextConfig::ctor
Dec 17 21:34:53.550011 AaaService::RoutingContextConfig::ctor
Dec 17 21:34:53.550014 <LONG>: no tunnel-switch profiles configured
Dec 17 21:34:53.550017 configReadAaaOptions: no aaa options configured
Dec 17 21:34:53.550020 clearAllAaaOptionEntry
Dec 17 21:34:53.550022 AaaService::configReadAaaAttachment
Dec 17 21:34:53.550027 AaaService::configReadAaaAttachment: check 0
Dec 17 21:34:53.550030 <LONG>:6675: deleting vrf table
Dec 17 21:34:53.550036 RoutingContextConfig::ctor
Dec 17 21:34:53.550039 RoutingContextConfig::ctor
Dec 17 21:34:53.550053 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 21:34:53.550056 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 21:34:53.550166 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 21:34:53.550173 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 21:34:53.550175 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 21:34:53.550179  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:34:53.550181  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:34:53.550184 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 21:34:53.550303 Next routing instance index is 3
Dec 17 21:34:53.550306 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 21:34:53.550315 RoutingContextConfig::ctor
Dec 17 21:34:53.550318 RoutingContextConfig::ctor
Dec 17 21:34:53.550337 <LONG>:6605 Added VRF to table default; 0
Dec 17 21:34:53.550341 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 21:34:53.550343 <LONG>::<LONG>: check 0
Dec 17 21:34:53.550346  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 21:34:53.550349 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 21:34:53.550351 Reusing already assigned index 1 for routing instance default
Dec 17 21:34:53.550357 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 21:34:53.550359 <LONG>: action 0
Dec 17 21:34:53.550366 <LONG>: empty auth_profile_tree
Dec 17 21:34:53.550368 <LONG>: no access profiles, clean up
Dec 17 21:34:53.550372 <LONG>
Dec 17 21:34:53.550378 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 21:34:53.550383 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 21:34:53.550385 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 21:34:53.550387 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 21:34:53.550389 <LONG>: check 0, retVal 1
Dec 17 21:34:53.550451 configDone not initializing APM
Dec 17 21:34:53.550611 === Configuration load succeeded ===
Dec 17 21:34:53.556305 Framework : : SNMP Mib Tables init
Dec 17 21:34:53.558344 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 21:34:53.558359 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 21:34:53.558367 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 21:34:53.558369 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 21:34:53.558374 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 21:34:53.558383 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 21:34:53.558391 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 21:34:53.558393 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 21:34:53.558399 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 21:34:53.558404 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 21:34:53.558410 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 21:34:53.558745 <LONG> opened
Dec 17 21:34:53.558748 Read persistent Address Reservations
Dec 17 21:34:53.558767 Startup: ISSU State is IDLE
Dec 17 21:34:53.558899 <LONG>: 0 server names garbage collected
Dec 17 21:34:53.559192 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 21:34:53.589937 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 21:34:53.590029 <LONG> prev_mode=other-backup <LONG>
Dec 17 21:34:53.597228 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 21:34:53.597288 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:34:53.597294 <LONG>:6198: JSRC connect()
Dec 17 21:34:53.597296 gx-plus: recovery: process restart
Dec 17 21:34:53.597301 gx-plus: sync-event: warm-boot: activated
Dec 17 21:34:53.597309 <LONG>: restore-complete
Dec 17 21:34:53.597329 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 21:34:53.597337 NASREQ connect()
Dec 17 21:34:53.597339 S6a: recovery complete
Dec 17 21:34:53.597342 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 21:34:53.597346 Enter <LONG>
Dec 17 21:34:53.597368 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 21:34:53.597387 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 21:34:53.597400 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 21:34:53.597413 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 21:34:53.597423 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 21:34:53.597432 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 21:34:53.597442 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 21:34:53.597455 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 21:34:53.597465 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 21:34:53.597476 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 21:34:53.597485 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 21:34:53.597495 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 21:34:53.597506 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 21:34:53.597518 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 21:34:53.597528 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 21:34:53.597538 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 21:34:53.597563 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 21:34:53.597579 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 21:34:53.608394 ### GRES: done:
Dec 17 21:34:55.452542 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:34:57.453405 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:34:59.454334 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:35:01.455327 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:35:03.456198 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:34:50  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:34:53  srx1 authd[24673]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 21:34:53  srx1 authd[24673]: <LONG>: <LONG>: registering 11 rows
Dec 17 21:34:53  srx1 authd[24673]: Startup: ISSU State is IDLE
Dec 17 21:34:53  srx1 authd[24673]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 21:34:53  srx1 authd[24673]: LIBDFCD client registered.
Dec 17 21:34:55  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:35:00  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:35:04  srx1 mgd[24189]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
Dec 17 21:35:05  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
--- match mgd:

filter drops: facility=23 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match xnm:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice06 (syslog tag and login name only):
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_DBASE_LOGOUT_EVENT (harness)

```

#### outbound-ssh C

```
Dec 17 21:37:42 srx1 clear-log[27631]: logfile cleared
Dec 17 21:37:50.240628 authd process starting, pid 28119 mode 2
Dec 17 21:37:50.240668 <LONG>
Dec 17 21:37:50.240673 enter <LONG>
Dec 17 21:37:50.240676 radius-server-name config init successful
Dec 17 21:37:50.240678 <LONG>: result=SUCCESS
Dec 17 21:37:50.240680 created authd_radius_module
Dec 17 21:37:50.255154 gx-plus: diameter-app initial config: success
Dec 17 21:37:50.255177 gx-plus: engine created
Dec 17 21:37:50.255182 LDAP:AUTH: create LDAP module
Dec 17 21:37:50.255186 LDAP:CONFIG: result=SUCCESS
Dec 17 21:37:50.255188 Local : enter <LONG>
Dec 17 21:37:50.255191 Local : start <LONG>
Dec 17 21:37:50.255193 Local : created authd local module
Dec 17 21:37:50.255207 clearStats nas5g clear nas5g stats
Dec 17 21:37:50.255213 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 21:37:50.255215 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 21:37:50.255228 createPeriodTimer nas5g timer period 1 sec
Dec 17 21:37:50.255233 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 21:37:50.255235 SECURID:AUTH: create ACE module
Dec 17 21:37:50.255249 Entering AceInitializeEx()
Dec 17 21:37:50.334567 Leaving AceInitializeEx()
Dec 17 21:37:50.334652 Framework : enter authd_state_timer_init
Dec 17 21:37:50.335098 authd_config_read: old seq 0 and new one 45
Dec 17 21:37:50.335165  Termintate-code: no configuration
Dec 17 21:37:50.335183 host-name changed in system config
Dec 17 21:37:50.335196 Extensible Services mode turned OFF
Dec 17 21:37:50.335207 DTCP Only CLI is OFF
Dec 17 21:37:50.335210 Radius flow-tap policy name is cleared
Dec 17 21:37:50.335214  <LONG>: no configuration
Dec 17 21:37:50.335216 <LONG>: action 0
Dec 17 21:37:50.335219 AaaService::configRead
Dec 17 21:37:50.335221 readChassisApmConfig: aggregated mode, check = 0
Dec 17 21:37:50.335239 AaaService::configReadAccess
Dec 17 21:37:50.335290 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 21:37:50.335293 AaaService::RoutingContextConfig::ctor
Dec 17 21:37:50.335296 AaaService::RoutingContextConfig::ctor
Dec 17 21:37:50.335299 AaaService::RoutingContextConfig::ctor
Dec 17 21:37:50.335302 AaaService::RoutingContextConfig::ctor
Dec 17 21:37:50.335305 AaaService::RoutingContextConfig::ctor
Dec 17 21:37:50.335308 <LONG>: no tunnel-switch profiles configured
Dec 17 21:37:50.335312 configReadAaaOptions: no aaa options configured
Dec 17 21:37:50.335314 clearAllAaaOptionEntry
Dec 17 21:37:50.335316 AaaService::configReadAaaAttachment
Dec 17 21:37:50.335321 AaaService::configReadAaaAttachment: check 0
Dec 17 21:37:50.335324 <LONG>:6675: deleting vrf table
Dec 17 21:37:50.335331 RoutingContextConfig::ctor
Dec 17 21:37:50.335333 RoutingContextConfig::ctor
Dec 17 21:37:50.335347 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 21:37:50.335351 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 21:37:50.335458 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 21:37:50.335462 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 21:37:50.335465 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 21:37:50.335468  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:37:50.335471  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:37:50.335474 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 21:37:50.335590 Next routing instance index is 3
Dec 17 21:37:50.335594 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 21:37:50.335605 RoutingContextConfig::ctor
Dec 17 21:37:50.335609 RoutingContextConfig::ctor
Dec 17 21:37:50.335630 <LONG>:6605 Added VRF to table default; 0
Dec 17 21:37:50.335634 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 21:37:50.335636 <LONG>::<LONG>: check 0
Dec 17 21:37:50.335639  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 21:37:50.335641 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 21:37:50.335644 Reusing already assigned index 1 for routing instance default
Dec 17 21:37:50.335650 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 21:37:50.335652 <LONG>: action 0
Dec 17 21:37:50.335661 <LONG>: empty auth_profile_tree
Dec 17 21:37:50.335663 <LONG>: no access profiles, clean up
Dec 17 21:37:50.335666 <LONG>
Dec 17 21:37:50.335672 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 21:37:50.335678 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 21:37:50.335680 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 21:37:50.335682 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 21:37:50.335684 <LONG>: check 0, retVal 1
Dec 17 21:37:50.335746 configDone not initializing APM
Dec 17 21:37:50.335973 === Configuration load succeeded ===
Dec 17 21:37:50.341843 Framework : : SNMP Mib Tables init
Dec 17 21:37:50.343890 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 21:37:50.343906 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 21:37:50.343915 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 21:37:50.343917 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 21:37:50.343922 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 21:37:50.343932 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 21:37:50.344025 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 21:37:50.344029 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 21:37:50.344035 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 21:37:50.344041 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 21:37:50.344047 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 21:37:50.344438 <LONG> opened
Dec 17 21:37:50.344442 Read persistent Address Reservations
Dec 17 21:37:50.344466 Startup: ISSU State is IDLE
Dec 17 21:37:50.344591 <LONG>: 0 server names garbage collected
Dec 17 21:37:50.344894 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 21:37:50.375409 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 21:37:50.375420 <LONG> prev_mode=other-backup <LONG>
Dec 17 21:37:50.384361 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 21:37:50.384433 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:37:50.384440 <LONG>:6198: JSRC connect()
Dec 17 21:37:50.384444 gx-plus: recovery: process restart
Dec 17 21:37:50.384450 gx-plus: sync-event: warm-boot: activated
Dec 17 21:37:50.384464 <LONG>: restore-complete
Dec 17 21:37:50.384493 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 21:37:50.384504 NASREQ connect()
Dec 17 21:37:50.384507 S6a: recovery complete
Dec 17 21:37:50.384511 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 21:37:50.384516 Enter <LONG>
Dec 17 21:37:50.384547 authd_unix_ipc_setup: ipc done sockfd is 65
Dec 17 21:37:50.384573 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 21:37:50.384592 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 21:37:50.384609 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 21:37:50.384624 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 21:37:50.384639 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 21:37:50.384654 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 21:37:50.384672 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 21:37:50.384686 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 21:37:50.384702 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 21:37:50.384717 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 21:37:50.384732 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 21:37:50.384747 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 21:37:50.384765 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 21:37:50.384780 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 21:37:50.384795 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 21:37:50.384871 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 21:37:50.384892 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 67
Dec 17 21:37:50.395698 ### GRES: done:
Dec 17 21:37:52.241465 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:37:54.242309 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:37:56.243515 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:37:58.245081 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:00.245734 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:37:45  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:37:50  srx1 authd[28119]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 21:37:50  srx1 authd[28119]: <LONG>: <LONG>: registering 11 rows
Dec 17 21:37:50  srx1 authd[28119]: Startup: ISSU State is IDLE
Dec 17 21:37:50  srx1 authd[28119]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 21:37:50  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:37:50  srx1 authd[28119]: LIBDFCD client registered.
Dec 17 21:37:55  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:38:00  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:38:01  srx1 mgd[27630]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=29 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match outbound:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match sshd:

filter drops: facility=9 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0


```

#### outbound-ssh W

```
Dec 17 21:38:10 srx1 clear-log[28655]: logfile cleared
Dec 17 21:38:18.055741 authd process starting, pid 29137 mode 2
Dec 17 21:38:18.055781 <LONG>
Dec 17 21:38:18.055786 enter <LONG>
Dec 17 21:38:18.055789 radius-server-name config init successful
Dec 17 21:38:18.055791 <LONG>: result=SUCCESS
Dec 17 21:38:18.055793 created authd_radius_module
Dec 17 21:38:18.070323 gx-plus: diameter-app initial config: success
Dec 17 21:38:18.070349 gx-plus: engine created
Dec 17 21:38:18.070354 LDAP:AUTH: create LDAP module
Dec 17 21:38:18.070357 LDAP:CONFIG: result=SUCCESS
Dec 17 21:38:18.070360 Local : enter <LONG>
Dec 17 21:38:18.070362 Local : start <LONG>
Dec 17 21:38:18.070364 Local : created authd local module
Dec 17 21:38:18.070378 clearStats nas5g clear nas5g stats
Dec 17 21:38:18.070383 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 21:38:18.070385 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 21:38:18.070399 createPeriodTimer nas5g timer period 1 sec
Dec 17 21:38:18.070403 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 21:38:18.070405 SECURID:AUTH: create ACE module
Dec 17 21:38:18.070420 Entering AceInitializeEx()
Dec 17 21:38:18.149858 Leaving AceInitializeEx()
Dec 17 21:38:18.149971 Framework : enter authd_state_timer_init
Dec 17 21:38:18.150361 authd_config_read: old seq 0 and new one 47
Dec 17 21:38:18.150440  Termintate-code: no configuration
Dec 17 21:38:18.150471 host-name changed in system config
Dec 17 21:38:18.150494 Extensible Services mode turned OFF
Dec 17 21:38:18.150515 DTCP Only CLI is OFF
Dec 17 21:38:18.150522 Radius flow-tap policy name is cleared
Dec 17 21:38:18.150528  <LONG>: no configuration
Dec 17 21:38:18.150532 <LONG>: action 0
Dec 17 21:38:18.150537 AaaService::configRead
Dec 17 21:38:18.150540 readChassisApmConfig: aggregated mode, check = 0
Dec 17 21:38:18.150568 AaaService::configReadAccess
Dec 17 21:38:18.150649 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 21:38:18.150655 AaaService::RoutingContextConfig::ctor
Dec 17 21:38:18.150661 AaaService::RoutingContextConfig::ctor
Dec 17 21:38:18.150666 AaaService::RoutingContextConfig::ctor
Dec 17 21:38:18.150674 AaaService::RoutingContextConfig::ctor
Dec 17 21:38:18.150679 AaaService::RoutingContextConfig::ctor
Dec 17 21:38:18.150686 <LONG>: no tunnel-switch profiles configured
Dec 17 21:38:18.150692 configReadAaaOptions: no aaa options configured
Dec 17 21:38:18.150696 clearAllAaaOptionEntry
Dec 17 21:38:18.150700 AaaService::configReadAaaAttachment
Dec 17 21:38:18.150709 AaaService::configReadAaaAttachment: check 0
Dec 17 21:38:18.150715 <LONG>:6675: deleting vrf table
Dec 17 21:38:18.150726 RoutingContextConfig::ctor
Dec 17 21:38:18.150731 RoutingContextConfig::ctor
Dec 17 21:38:18.150754 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 21:38:18.150761 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 21:38:18.151036 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 21:38:18.151046 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 21:38:18.151051 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 21:38:18.151060  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:38:18.151065  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 21:38:18.151071 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 21:38:18.151286 Next routing instance index is 3
Dec 17 21:38:18.151291 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 21:38:18.151312 RoutingContextConfig::ctor
Dec 17 21:38:18.151320 RoutingContextConfig::ctor
Dec 17 21:38:18.151376 <LONG>:6605 Added VRF to table default; 0
Dec 17 21:38:18.151383 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 21:38:18.151388 <LONG>::<LONG>: check 0
Dec 17 21:38:18.151393  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 21:38:18.151398 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 21:38:18.151404 Reusing already assigned index 1 for routing instance default
Dec 17 21:38:18.151417 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 21:38:18.151421 <LONG>: action 0
Dec 17 21:38:18.151434 <LONG>: empty auth_profile_tree
Dec 17 21:38:18.151438 <LONG>: no access profiles, clean up
Dec 17 21:38:18.151445 <LONG>
Dec 17 21:38:18.151457 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 21:38:18.151466 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 21:38:18.151471 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 21:38:18.151475 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 21:38:18.151479 <LONG>: check 0, retVal 1
Dec 17 21:38:18.151578 configDone not initializing APM
Dec 17 21:38:18.151984 === Configuration load succeeded ===
Dec 17 21:38:18.157661 Framework : : SNMP Mib Tables init
Dec 17 21:38:18.159720 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 21:38:18.159736 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 21:38:18.159744 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 21:38:18.159746 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 21:38:18.159752 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 21:38:18.159761 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 21:38:18.159767 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 21:38:18.159769 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 21:38:18.159776 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 21:38:18.159781 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 21:38:18.159788 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 21:38:18.160186 <LONG> opened
Dec 17 21:38:18.160190 Read persistent Address Reservations
Dec 17 21:38:18.160209 Startup: ISSU State is IDLE
Dec 17 21:38:18.160334 <LONG>: 0 server names garbage collected
Dec 17 21:38:18.160638 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 21:38:18.192123 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 21:38:18.192150 <LONG> prev_mode=other-backup <LONG>
Dec 17 21:38:18.201551 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 21:38:18.201624 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:18.201632 <LONG>:6198: JSRC connect()
Dec 17 21:38:18.201635 gx-plus: recovery: process restart
Dec 17 21:38:18.201641 gx-plus: sync-event: warm-boot: activated
Dec 17 21:38:18.201651 <LONG>: restore-complete
Dec 17 21:38:18.201681 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 21:38:18.201692 NASREQ connect()
Dec 17 21:38:18.201695 S6a: recovery complete
Dec 17 21:38:18.201699 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 21:38:18.201704 Enter <LONG>
Dec 17 21:38:18.201734 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 21:38:18.201760 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 21:38:18.201779 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 21:38:18.201796 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 21:38:18.201842 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 21:38:18.201859 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 21:38:18.201873 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 21:38:18.201892 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 21:38:18.201907 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 21:38:18.201923 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 21:38:18.201985 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 21:38:18.202001 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 21:38:18.202015 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 21:38:18.202034 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 21:38:18.202049 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 21:38:18.202067 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 21:38:18.202104 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 21:38:18.202123 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 21:38:18.212356 ### GRES: done:
Dec 17 21:38:20.056634 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:22.057606 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:24.058795 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:26.060024 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:28.061533 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:30.062157 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:32.062442 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:34.062885 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:36.063344 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:38.063724 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:40.064429 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 21:38:15  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:38:18  srx1 authd[29137]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 21:38:18  srx1 authd[29137]: <LONG>: <LONG>: registering 11 rows
Dec 17 21:38:18  srx1 authd[29137]: Startup: ISSU State is IDLE
Dec 17 21:38:18  srx1 authd[29137]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 21:38:18  srx1 authd[29137]: LIBDFCD client registered.
Dec 17 21:38:25  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:38:30  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:38:35  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 21:38:40  srx1 mgd[28654]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
Dec 17 21:38:40  srx1 auditd[14317]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
--- match mgd:

filter drops: facility=23 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match outbound:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match sshd:

filter drops: facility=9 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0


```

Closable: yes

