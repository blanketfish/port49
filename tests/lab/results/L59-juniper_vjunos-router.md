# L59 — juniper_vjunos-router

- **Date measured:** 2026-12-17
- **Platform:** juniper_vjunos-router (containerlab node `srx1`, 172.100.100.21)
- **Image version:** vJunos-router 23.4R2-S2.1 (`vrnetlab/juniper_vjunos-router:23.4R2-S2.1`)
- **Topology:** `tests/lab/topologies/vjunos.clab.yml`
- **Capture:** `tests/lab/evidence/L59-juniper_vjunos-router.pcap` — 17274 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L59-juniper_vjunos-router.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `a9c277ce0eff65d60d4b64cc84c1a5a4adf021fd`, `PORT49_LAB_PLATFORMS=vjunos,vsrx`, `-run ^TestL59RPCServices$`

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
- listeners: *:3000, *:65531, *:32037, *:31500, *:6045, *:6985, *:9000, *:39089, *:33020, *:6159, *:6156, *:6161, *:7210, *:6171, *:2606, *:49206, *:9101, *:61592, *:61590, *:32036, *:2049, *:32003, 128.0.0.1:32035, *:6012, *:666, *:6987, *:6151, *:33072, *:31343, *:31341, *:6157, *:6021, *:33300, *:9500, *:51627, 128.0.0.4:51051, 128.0.0.4:51051, *:51883, *:21883, *:6991, *:33005, *:6666, *:32007, *:6988, *:22, *:830, *:38, *:6011, *:514, *:514, *:513, *:7209, *:6234
- note: rest variant 1 (set system services rest http port 3000): up
- note: rest after W: break-glass probe answered; boot check: true (System booted 2026-12-17 20:04:18 UTC, then 2026-12-17 20:04:18 UTC); alive true
- note: rest daemon (web-api, lighttpd.crypto) before map[lighttpd.crypto:[15991] web-api:[15976]], after map[lighttpd.crypto:[15991] web-api:[15976]]: same process
- note: rest: a listener on port 3000 was seen within 30s of the commit: true

### Service `xnm-clear-text`

- commit: commit complete
- target: `127.0.0.1:3221`
- targets tried:
  - `127.0.0.1:3221: answered`
- listeners: *:33081, *:3221, *:65531, *:32037, *:31500, *:6045, *:6985, *:9000, *:39089, *:33020, *:6159, *:6156, *:6161, *:7210, *:6171, *:2606, *:49206, *:9101, *:61592, *:61590, *:32036, *:2049, *:32003, 128.0.0.1:32035, *:6012, *:666, *:6987, *:6151, *:33072, *:31343, *:31341, *:6157, *:6021, *:33300, *:9500, *:51627, 128.0.0.4:51051, 128.0.0.4:51051, *:51883, *:21883, *:6991, *:33005, *:6666, *:32007, *:6988, *:22, *:830, *:38, *:6011, *:514, *:514, *:513, *:7209, *:6234
- note: xnm-clear-text after W: break-glass probe answered; boot check: true (System booted 2026-12-17 20:04:18 UTC, then 2026-12-17 20:04:18 UTC); alive true

### Service `xnm-ssl`

- commit: commit complete
- target: `127.0.0.1:3220`
- targets tried:
  - `127.0.0.1:3220: answered`
- listeners: *:3220, *:33081, *:65531, *:32037, *:31500, *:6045, *:6985, *:9000, *:39089, *:33020, *:6159, *:6156, *:6161, *:7210, *:6171, *:2606, *:49206, *:9101, *:61592, *:61590, *:32036, *:2049, *:32003, 128.0.0.1:32035, *:6012, *:666, *:6987, *:6151, *:33072, *:31343, *:31341, *:6157, *:6021, *:33300, *:9500, *:51627, 128.0.0.4:51051, 128.0.0.4:51051, *:51883, *:21883, *:6991, *:33005, *:6666, *:32007, *:6988, *:22, *:830, *:38, *:6011, *:514, *:514, *:513, *:7209, *:6234
- note: xnm-ssl after W: break-glass probe answered; boot check: true (System booted 2026-12-17 20:04:18 UTC, then 2026-12-17 20:04:18 UTC); alive true

### Service `xnm-ssh`

- absent: the device's line: `syntax error.`

### Service `outbound-ssh`

- commit: commit complete
- target: `the device connects to 172.100.100.1:46789 (stanza variant 2)`
- note: outbound-ssh trace not configured: applying [set system services outbound-ssh traceoptions file p49-l59-ossh flag all]: "set system services outbound-ssh traceoptions file p49-l59-ossh flag all" was refused by the device (the device named an error): set system services outbound-ssh traceoptions file p49-l59-ossh flag ^ syntax error. breakglass@srx1# set system services outbound-ssh traceoptions file p49-l59-ossh flag all ^ syntax error. [edit] breakglass@srx1# set system services outbound-ssh traceoptions file p49-l59-ossh flag ^ syntax error. breakglass@srx1# set system services outbound-ssh traceoptions file p49-l59-ossh flag all ^ syntax error. [edit] breakglass@srx1#
- note: variant 1: no connection from 172.100.100.21 within 2m0s: accept tcp 172.100.100.1:46789: i/o timeout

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
<!-- session start at 2026-12-17 20:07:51 UTC -->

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
<!-- session start at 2026-12-17 20:09:18 UTC -->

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
<configuration xmlns="http://xml.juniper.net/xnm/1.1/xnm" junos:changed-seconds="1797538334" junos:changed-localtime="2026-12-17 20:12:14 UTC">
    <system>
        <host-name>srx1</host-name>
    </system>
</configuration>
</rpc-reply>
```

`rest: get-configuration`:

```
HTTP 200; parts 1 (0 bytes, -); close delimiter: true; read error: none
C's session closed after 0s with 270 bytes and no rpc-reply
```

`xnm-clear-text`:

```
<?xml version="1.0" encoding="us-ascii"?>
<junoscript xmlns="http://xml.juniper.net/xnm/1.1/xnm" xmlns:junos="http://xml.juniper.net/junos/23.4R0/junos" schemaLocation="http://xml.juniper.net/junos/23.4R0/junos junos/23.4R0/junos.xsd" os="JUNOS" release="23.4R2-S2.1" hostname="srx1" version="1.0" userConfigured="false">
<!-- session start at 2026-12-17 20:07:26 UTC -->

```

`xnm-clear-text: get-configuration`:

```
after login: 385 bytes; channel closed: false; waited 0s; elements: rpc-reply, configuration, system, host-name


<!-- No zombies were killed during the creation of this user interface -->
<!-- user remote, class j-p49-remote -->
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.4R2-S2.1/junos">
<configuration junos:changed-seconds="1797538045" junos:changed-localtime="2026-12-17 20:07:25 UTC">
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
<!-- session start at 2026-12-17 20:08:52 UTC -->

```

`xnm-ssl: get-configuration`:

```
after login: 385 bytes; channel closed: false; waited 0s; elements: rpc-reply, configuration, system, host-name


<!-- No zombies were killed during the creation of this user interface -->
<!-- user remote, class j-p49-remote -->
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.4R2-S2.1/junos">
<configuration junos:changed-seconds="1797538131" junos:changed-localtime="2026-12-17 20:08:51 UTC">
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
Dec 17 20:06:11.289342 authd process starting, pid 16546 mode 2
Dec 17 20:06:11.289392 <LONG>
Dec 17 20:06:11.289398 enter <LONG>
Dec 17 20:06:11.289401 radius-server-name config init successful
Dec 17 20:06:11.289403 <LONG>: result=SUCCESS
Dec 17 20:06:11.289405 created authd_radius_module
Dec 17 20:06:11.448167 gx-plus: diameter-app initial config: success
Dec 17 20:06:11.448191 gx-plus: engine created
Dec 17 20:06:11.448201 LDAP:AUTH: create LDAP module
Dec 17 20:06:11.448206 LDAP:CONFIG: result=SUCCESS
Dec 17 20:06:11.448208 Local : enter <LONG>
Dec 17 20:06:11.448211 Local : start <LONG>
Dec 17 20:06:11.448213 Local : created authd local module
Dec 17 20:06:11.448226 clearStats nas5g clear nas5g stats
Dec 17 20:06:11.448232 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 20:06:11.448235 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 20:06:11.448238 createPeriodTimer nas5g timer period 1 sec
Dec 17 20:06:11.448253 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 20:06:11.448255 SECURID:AUTH: create ACE module
Dec 17 20:06:11.448269 Entering AceInitializeEx()
Dec 17 20:06:11.528429 Leaving AceInitializeEx()
Dec 17 20:06:11.528508 Framework : enter authd_state_timer_init
Dec 17 20:06:11.528939 authd_config_read: old seq 0 and new one 32
Dec 17 20:06:11.529276  Termintate-code: no configuration
Dec 17 20:06:11.529299 host-name changed in system config
Dec 17 20:06:11.529312 Extensible Services mode turned OFF
Dec 17 20:06:11.529324 DTCP Only CLI is OFF
Dec 17 20:06:11.529327 Radius flow-tap policy name is cleared
Dec 17 20:06:11.529331  <LONG>: no configuration
Dec 17 20:06:11.529333 <LONG>: action 0
Dec 17 20:06:11.529335 AaaService::configRead
Dec 17 20:06:11.529337 readChassisApmConfig: aggregated mode, check = 0
Dec 17 20:06:11.529355 AaaService::configReadAccess
Dec 17 20:06:11.529409 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:06:11.529417 AaaService::RoutingContextConfig::ctor
Dec 17 20:06:11.529420 AaaService::RoutingContextConfig::ctor
Dec 17 20:06:11.529422 AaaService::RoutingContextConfig::ctor
Dec 17 20:06:11.529426 AaaService::RoutingContextConfig::ctor
Dec 17 20:06:11.529429 AaaService::RoutingContextConfig::ctor
Dec 17 20:06:11.529433 <LONG>: no tunnel-switch profiles configured
Dec 17 20:06:11.529435 configReadAaaOptions: no aaa options configured
Dec 17 20:06:11.529438 clearAllAaaOptionEntry
Dec 17 20:06:11.529440 AaaService::configReadAaaAttachment
Dec 17 20:06:11.529445 AaaService::configReadAaaAttachment: check 0
Dec 17 20:06:11.529448 <LONG>:6675: deleting vrf table
Dec 17 20:06:11.529455 RoutingContextConfig::ctor
Dec 17 20:06:11.529458 RoutingContextConfig::ctor
Dec 17 20:06:11.529473 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:06:11.529476 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:06:11.529584 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 20:06:11.529588 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 20:06:11.529591 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:06:11.529594  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:06:11.529597  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:06:11.529600 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:06:11.529720 Next routing instance index is 2
Dec 17 20:06:11.529726 Assigning index=2 to routingInstance mgmt_junos
Dec 17 20:06:11.529733 RoutingContextConfig::ctor
Dec 17 20:06:11.529740 RoutingContextConfig::ctor
Dec 17 20:06:11.529828 <LONG>:6605 Added VRF to table default; 0
Dec 17 20:06:11.529834 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 20:06:11.529837 <LONG>::<LONG>: check 0
Dec 17 20:06:11.529840  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:06:11.529843 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:06:11.529846 Reusing already assigned index 1 for routing instance default
Dec 17 20:06:11.529854 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:06:11.529856 <LONG>: action 0
Dec 17 20:06:11.529865 <LONG>: empty auth_profile_tree
Dec 17 20:06:11.529866 <LONG>: no access profiles, clean up
Dec 17 20:06:11.529871 <LONG>
Dec 17 20:06:11.529878 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:06:11.529884 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:06:11.529886 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:06:11.529888 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:06:11.529890 <LONG>: check 0, retVal 1
Dec 17 20:06:11.529954 configDone not initializing APM
Dec 17 20:06:11.530119 === Configuration load succeeded ===
Dec 17 20:06:11.537607 Framework : : SNMP Mib Tables init
Dec 17 20:06:11.539734 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:06:11.539786 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:06:11.539795 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:06:11.539797 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:06:11.539803 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:06:11.539827 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:06:11.539835 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:06:11.539837 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:06:11.539843 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:06:11.539849 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 20:06:11.539855 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:06:11.542960 <LONG> opened
Dec 17 20:06:11.542967 Read persistent Address Reservations
Dec 17 20:06:11.542991 Startup: ISSU State is IDLE
Dec 17 20:06:11.543126 <LONG>: 0 server names garbage collected
Dec 17 20:06:11.543711 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:06:11.574481 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:06:11.574507 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:06:11.585579 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 20:06:11.585639 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:06:11.585647 <LONG>:6198: JSRC connect()
Dec 17 20:06:11.585650 gx-plus: recovery: cold-boot
Dec 17 20:06:11.585655 gx-plus: sync-event: cold-boot: activated
Dec 17 20:06:11.585661 <LONG>: restore-complete
Dec 17 20:06:11.585691 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 20:06:11.585702 NASREQ connect()
Dec 17 20:06:11.585705 S6a: recovery complete
Dec 17 20:06:11.585708 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 20:06:11.585713 Enter <LONG>
Dec 17 20:06:11.585739 authd_unix_ipc_setup: ipc done sockfd is 65
Dec 17 20:06:11.585842 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:06:11.585861 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:06:11.585877 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:06:11.585890 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:06:11.585902 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:06:11.585915 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:06:11.585927 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:06:11.585943 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:06:11.585957 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:06:11.585969 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:06:11.585982 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 20:06:11.585998 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:06:11.586014 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:06:11.586025 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:06:11.586035 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:06:11.586062 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:06:11.586079 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 67
Dec 17 20:06:11.596452 ### GRES: done:
Dec 17 20:06:13.290716 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:06:15.291392 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:06:17.292412 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:06:19.293707 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:06:08  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:06:11  srx1 authd[16546]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:06:11  srx1 authd[16546]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:06:11  srx1 authd[16546]: Startup: ISSU State is IDLE
Dec 17 20:06:11  srx1 authd[16546]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:06:11  srx1 authd[16546]: LIBDFCD client registered.
Dec 17 20:06:13  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:06:18  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:06:20  srx1 mgd[16059]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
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
Dec 17 20:06:25 srx1 clear-log[17080]: logfile cleared
Dec 17 20:06:32.830117 authd process starting, pid 17562 mode 2
Dec 17 20:06:32.830158 <LONG>
Dec 17 20:06:32.830163 enter <LONG>
Dec 17 20:06:32.830166 radius-server-name config init successful
Dec 17 20:06:32.830168 <LONG>: result=SUCCESS
Dec 17 20:06:32.830170 created authd_radius_module
Dec 17 20:06:32.844722 gx-plus: diameter-app initial config: success
Dec 17 20:06:32.844779 gx-plus: engine created
Dec 17 20:06:32.844784 LDAP:AUTH: create LDAP module
Dec 17 20:06:32.844788 LDAP:CONFIG: result=SUCCESS
Dec 17 20:06:32.844791 Local : enter <LONG>
Dec 17 20:06:32.844793 Local : start <LONG>
Dec 17 20:06:32.844795 Local : created authd local module
Dec 17 20:06:32.844809 clearStats nas5g clear nas5g stats
Dec 17 20:06:32.844829 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 20:06:32.844832 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 20:06:32.844845 createPeriodTimer nas5g timer period 1 sec
Dec 17 20:06:32.844850 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 20:06:32.844852 SECURID:AUTH: create ACE module
Dec 17 20:06:32.844868 Entering AceInitializeEx()
Dec 17 20:06:32.924595 Leaving AceInitializeEx()
Dec 17 20:06:32.924686 Framework : enter authd_state_timer_init
Dec 17 20:06:32.925125 authd_config_read: old seq 0 and new one 34
Dec 17 20:06:32.925192  Termintate-code: no configuration
Dec 17 20:06:32.925211 host-name changed in system config
Dec 17 20:06:32.925224 Extensible Services mode turned OFF
Dec 17 20:06:32.925236 DTCP Only CLI is OFF
Dec 17 20:06:32.925240 Radius flow-tap policy name is cleared
Dec 17 20:06:32.925244  <LONG>: no configuration
Dec 17 20:06:32.925246 <LONG>: action 0
Dec 17 20:06:32.925248 AaaService::configRead
Dec 17 20:06:32.925250 readChassisApmConfig: aggregated mode, check = 0
Dec 17 20:06:32.925268 AaaService::configReadAccess
Dec 17 20:06:32.925319 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:06:32.925323 AaaService::RoutingContextConfig::ctor
Dec 17 20:06:32.925326 AaaService::RoutingContextConfig::ctor
Dec 17 20:06:32.925328 AaaService::RoutingContextConfig::ctor
Dec 17 20:06:32.925332 AaaService::RoutingContextConfig::ctor
Dec 17 20:06:32.925335 AaaService::RoutingContextConfig::ctor
Dec 17 20:06:32.925338 <LONG>: no tunnel-switch profiles configured
Dec 17 20:06:32.925341 configReadAaaOptions: no aaa options configured
Dec 17 20:06:32.925344 clearAllAaaOptionEntry
Dec 17 20:06:32.925346 AaaService::configReadAaaAttachment
Dec 17 20:06:32.925351 AaaService::configReadAaaAttachment: check 0
Dec 17 20:06:32.925354 <LONG>:6675: deleting vrf table
Dec 17 20:06:32.925360 RoutingContextConfig::ctor
Dec 17 20:06:32.925363 RoutingContextConfig::ctor
Dec 17 20:06:32.925377 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:06:32.925381 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:06:32.925489 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 20:06:32.925493 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 20:06:32.925496 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:06:32.925500  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:06:32.925502  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:06:32.925505 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:06:32.925625 Next routing instance index is 3
Dec 17 20:06:32.925628 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 20:06:32.925638 RoutingContextConfig::ctor
Dec 17 20:06:32.925642 RoutingContextConfig::ctor
Dec 17 20:06:32.925664 <LONG>:6605 Added VRF to table default; 0
Dec 17 20:06:32.925667 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 20:06:32.925669 <LONG>::<LONG>: check 0
Dec 17 20:06:32.925672  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:06:32.925675 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:06:32.925678 Reusing already assigned index 1 for routing instance default
Dec 17 20:06:32.925684 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:06:32.925686 <LONG>: action 0
Dec 17 20:06:32.925694 <LONG>: empty auth_profile_tree
Dec 17 20:06:32.925696 <LONG>: no access profiles, clean up
Dec 17 20:06:32.925699 <LONG>
Dec 17 20:06:32.925706 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:06:32.925711 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:06:32.925713 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:06:32.925715 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:06:32.925717 <LONG>: check 0, retVal 1
Dec 17 20:06:32.925844 configDone not initializing APM
Dec 17 20:06:32.926045 === Configuration load succeeded ===
Dec 17 20:06:32.931787 Framework : : SNMP Mib Tables init
Dec 17 20:06:32.933918 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:06:32.933934 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:06:32.933942 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:06:32.933945 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:06:32.933950 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:06:32.933960 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:06:32.933968 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:06:32.933970 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:06:32.933976 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:06:32.933981 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 20:06:32.933988 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:06:32.934327 <LONG> opened
Dec 17 20:06:32.934331 Read persistent Address Reservations
Dec 17 20:06:32.934355 Startup: ISSU State is IDLE
Dec 17 20:06:32.934478 <LONG>: 0 server names garbage collected
Dec 17 20:06:32.934890 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:06:32.965941 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:06:32.965965 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:06:32.975205 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 20:06:32.975278 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:06:32.975285 <LONG>:6198: JSRC connect()
Dec 17 20:06:32.975289 gx-plus: recovery: process restart
Dec 17 20:06:32.975295 gx-plus: sync-event: warm-boot: activated
Dec 17 20:06:32.975305 <LONG>: restore-complete
Dec 17 20:06:32.975334 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 20:06:32.975358 NASREQ connect()
Dec 17 20:06:32.975360 S6a: recovery complete
Dec 17 20:06:32.975364 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 20:06:32.975369 Enter <LONG>
Dec 17 20:06:32.975399 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 20:06:32.975423 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:06:32.975442 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:06:32.975458 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:06:32.975473 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:06:32.975488 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:06:32.975503 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:06:32.975521 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:06:32.975535 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:06:32.975550 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:06:32.975565 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:06:32.975579 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 20:06:32.975593 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:06:32.975611 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:06:32.975625 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:06:32.975639 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:06:32.975673 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:06:32.975691 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 20:06:32.986020 ### GRES: done:
Dec 17 20:06:34.831047 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:06:36.832299 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:06:38.833714 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:06:40.835193 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:06:28  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:06:32  srx1 authd[17562]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:06:32  srx1 authd[17562]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:06:32  srx1 authd[17562]: Startup: ISSU State is IDLE
Dec 17 20:06:32  srx1 authd[17562]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:06:33  srx1 authd[17562]: LIBDFCD client registered.
Dec 17 20:06:33  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:06:38  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:06:41  srx1 mgd[17079]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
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
Dec 17 20:07:23 srx1 clear-log[19592]: logfile cleared
Dec 17 20:07:25.770864 authd process starting, pid 20074 mode 2
Dec 17 20:07:25.770905 <LONG>
Dec 17 20:07:25.770910 enter <LONG>
Dec 17 20:07:25.770913 radius-server-name config init successful
Dec 17 20:07:25.770915 <LONG>: result=SUCCESS
Dec 17 20:07:25.770917 created authd_radius_module
Dec 17 20:07:25.785459 gx-plus: diameter-app initial config: success
Dec 17 20:07:25.785481 gx-plus: engine created
Dec 17 20:07:25.785487 LDAP:AUTH: create LDAP module
Dec 17 20:07:25.785490 LDAP:CONFIG: result=SUCCESS
Dec 17 20:07:25.785492 Local : enter <LONG>
Dec 17 20:07:25.785495 Local : start <LONG>
Dec 17 20:07:25.785497 Local : created authd local module
Dec 17 20:07:25.785511 clearStats nas5g clear nas5g stats
Dec 17 20:07:25.785516 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 20:07:25.785519 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 20:07:25.785534 createPeriodTimer nas5g timer period 1 sec
Dec 17 20:07:25.785539 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 20:07:25.785541 SECURID:AUTH: create ACE module
Dec 17 20:07:25.785555 Entering AceInitializeEx()
Dec 17 20:07:30.884609 authd process starting, pid 20082 mode 2
Dec 17 20:07:30.884659 <LONG>
Dec 17 20:07:30.884666 enter <LONG>
Dec 17 20:07:30.884668 radius-server-name config init successful
Dec 17 20:07:30.884671 <LONG>: result=SUCCESS
Dec 17 20:07:30.884673 created authd_radius_module
Dec 17 20:07:30.899316 gx-plus: diameter-app initial config: success
Dec 17 20:07:30.899340 gx-plus: engine created
Dec 17 20:07:30.899345 LDAP:AUTH: create LDAP module
Dec 17 20:07:30.899349 LDAP:CONFIG: result=SUCCESS
Dec 17 20:07:30.899352 Local : enter <LONG>
Dec 17 20:07:30.899354 Local : start <LONG>
Dec 17 20:07:30.899356 Local : created authd local module
Dec 17 20:07:30.899376 clearStats nas5g clear nas5g stats
Dec 17 20:07:30.899382 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 20:07:30.899384 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 20:07:30.899388 createPeriodTimer nas5g timer period 1 sec
Dec 17 20:07:30.899392 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 20:07:30.899394 SECURID:AUTH: create ACE module
Dec 17 20:07:30.899408 Entering AceInitializeEx()
Dec 17 20:07:30.982989 Leaving AceInitializeEx()
Dec 17 20:07:30.983096 Framework : enter authd_state_timer_init
Dec 17 20:07:30.983496 authd_config_read: old seq 0 and new one 36
Dec 17 20:07:30.983566  Termintate-code: no configuration
Dec 17 20:07:30.983585 host-name changed in system config
Dec 17 20:07:30.983598 Extensible Services mode turned OFF
Dec 17 20:07:30.983610 DTCP Only CLI is OFF
Dec 17 20:07:30.983614 Radius flow-tap policy name is cleared
Dec 17 20:07:30.983617  <LONG>: no configuration
Dec 17 20:07:30.983625 <LONG>: action 0
Dec 17 20:07:30.983627 AaaService::configRead
Dec 17 20:07:30.983629 readChassisApmConfig: aggregated mode, check = 0
Dec 17 20:07:30.983647 AaaService::configReadAccess
Dec 17 20:07:30.983695 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:07:30.983698 AaaService::RoutingContextConfig::ctor
Dec 17 20:07:30.983701 AaaService::RoutingContextConfig::ctor
Dec 17 20:07:30.983704 AaaService::RoutingContextConfig::ctor
Dec 17 20:07:30.983707 AaaService::RoutingContextConfig::ctor
Dec 17 20:07:30.983710 AaaService::RoutingContextConfig::ctor
Dec 17 20:07:30.983714 <LONG>: no tunnel-switch profiles configured
Dec 17 20:07:30.983717 configReadAaaOptions: no aaa options configured
Dec 17 20:07:30.983719 clearAllAaaOptionEntry
Dec 17 20:07:30.983721 AaaService::configReadAaaAttachment
Dec 17 20:07:30.983727 AaaService::configReadAaaAttachment: check 0
Dec 17 20:07:30.983738 <LONG>:6675: deleting vrf table
Dec 17 20:07:30.983787 RoutingContextConfig::ctor
Dec 17 20:07:30.983791 RoutingContextConfig::ctor
Dec 17 20:07:30.983808 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:07:30.983811 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:07:30.983944 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 20:07:30.983949 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 20:07:30.983952 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:07:30.983957  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:07:30.983959  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:07:30.983964 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:07:30.984091 Next routing instance index is 3
Dec 17 20:07:30.984094 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 20:07:30.984103 RoutingContextConfig::ctor
Dec 17 20:07:30.984107 RoutingContextConfig::ctor
Dec 17 20:07:30.984131 <LONG>:6605 Added VRF to table default; 0
Dec 17 20:07:30.984134 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 20:07:30.984137 <LONG>::<LONG>: check 0
Dec 17 20:07:30.984139  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:07:30.984142 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:07:30.984145 Reusing already assigned index 1 for routing instance default
Dec 17 20:07:30.984153 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:07:30.984155 <LONG>: action 0
Dec 17 20:07:30.984162 <LONG>: empty auth_profile_tree
Dec 17 20:07:30.984164 <LONG>: no access profiles, clean up
Dec 17 20:07:30.984166 <LONG>
Dec 17 20:07:30.984173 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:07:30.984178 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:07:30.984181 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:07:30.984183 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:07:30.984185 <LONG>: check 0, retVal 1
Dec 17 20:07:30.984249 configDone not initializing APM
Dec 17 20:07:30.984428 === Configuration load succeeded ===
Dec 17 20:07:30.990184 Framework : : SNMP Mib Tables init
Dec 17 20:07:30.992257 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:07:30.992274 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:07:30.992284 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:07:30.992286 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:07:30.992292 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:07:30.992299 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:07:30.992306 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:07:30.992308 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:07:30.992314 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:07:30.992320 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 20:07:30.992326 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:07:30.992675 <LONG> opened
Dec 17 20:07:30.992680 Read persistent Address Reservations
Dec 17 20:07:30.992700 Startup: ISSU State is IDLE
Dec 17 20:07:30.992898 <LONG>: 0 server names garbage collected
Dec 17 20:07:30.993166 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:07:31.035795 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:07:31.035808 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:07:31.044093 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 20:07:31.044180 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:07:31.044189 <LONG>:6198: JSRC connect()
Dec 17 20:07:31.044192 gx-plus: recovery: cold-boot
Dec 17 20:07:31.044196 gx-plus: sync-event: cold-boot: activated
Dec 17 20:07:31.044201 <LONG>: restore-complete
Dec 17 20:07:31.044221 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 20:07:31.044229 NASREQ connect()
Dec 17 20:07:31.044231 S6a: recovery complete
Dec 17 20:07:31.044234 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 20:07:31.044238 Enter <LONG>
Dec 17 20:07:31.044260 authd_unix_ipc_setup: ipc done sockfd is 65
Dec 17 20:07:31.044278 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:07:31.044292 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:07:31.044305 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:07:31.044316 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:07:31.044328 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:07:31.044339 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:07:31.044349 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:07:31.044360 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:07:31.044371 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:07:31.044382 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:07:31.044392 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 20:07:31.044403 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:07:31.044415 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:07:31.044425 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:07:31.044434 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:07:31.044461 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:07:31.044474 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 67
Dec 17 20:07:31.054837 ### GRES: done:
Dec 17 20:07:32.885180 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:07:34.885480 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:07:36.886076 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:07:38.886506 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:07:40.887204 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:07:28  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:07:30  srx1 authd[20082]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:07:30  srx1 authd[20082]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:07:30  srx1 authd[20082]: Startup: ISSU State is IDLE
Dec 17 20:07:30  srx1 authd[20082]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:07:31  srx1 authd[20082]: LIBDFCD client registered.
Dec 17 20:07:33  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:07:38  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:07:41  srx1 mgd[19591]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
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
Dec 17 20:07:47 srx1 clear-log[20617]: logfile cleared
Dec 17 20:07:54.968613 authd process starting, pid 21099 mode 2
Dec 17 20:07:54.968654 <LONG>
Dec 17 20:07:54.968660 enter <LONG>
Dec 17 20:07:54.968663 radius-server-name config init successful
Dec 17 20:07:54.968665 <LONG>: result=SUCCESS
Dec 17 20:07:54.968667 created authd_radius_module
Dec 17 20:07:54.983024 gx-plus: diameter-app initial config: success
Dec 17 20:07:54.983048 gx-plus: engine created
Dec 17 20:07:54.983053 LDAP:AUTH: create LDAP module
Dec 17 20:07:54.983057 LDAP:CONFIG: result=SUCCESS
Dec 17 20:07:54.983059 Local : enter <LONG>
Dec 17 20:07:54.983061 Local : start <LONG>
Dec 17 20:07:54.983064 Local : created authd local module
Dec 17 20:07:54.983077 clearStats nas5g clear nas5g stats
Dec 17 20:07:54.983083 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 20:07:54.983086 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 20:07:54.983099 createPeriodTimer nas5g timer period 1 sec
Dec 17 20:07:54.983104 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 20:07:54.983106 SECURID:AUTH: create ACE module
Dec 17 20:07:54.983129 Entering AceInitializeEx()
Dec 17 20:07:55.073617 Leaving AceInitializeEx()
Dec 17 20:07:55.073704 Framework : enter authd_state_timer_init
Dec 17 20:07:55.074146 authd_config_read: old seq 0 and new one 38
Dec 17 20:07:55.074214  Termintate-code: no configuration
Dec 17 20:07:55.074234 host-name changed in system config
Dec 17 20:07:55.074248 Extensible Services mode turned OFF
Dec 17 20:07:55.074259 DTCP Only CLI is OFF
Dec 17 20:07:55.074263 Radius flow-tap policy name is cleared
Dec 17 20:07:55.074266  <LONG>: no configuration
Dec 17 20:07:55.074268 <LONG>: action 0
Dec 17 20:07:55.074270 AaaService::configRead
Dec 17 20:07:55.074272 readChassisApmConfig: aggregated mode, check = 0
Dec 17 20:07:55.074289 AaaService::configReadAccess
Dec 17 20:07:55.074338 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:07:55.074341 AaaService::RoutingContextConfig::ctor
Dec 17 20:07:55.074344 AaaService::RoutingContextConfig::ctor
Dec 17 20:07:55.074347 AaaService::RoutingContextConfig::ctor
Dec 17 20:07:55.074350 AaaService::RoutingContextConfig::ctor
Dec 17 20:07:55.074353 AaaService::RoutingContextConfig::ctor
Dec 17 20:07:55.074357 <LONG>: no tunnel-switch profiles configured
Dec 17 20:07:55.074360 configReadAaaOptions: no aaa options configured
Dec 17 20:07:55.074362 clearAllAaaOptionEntry
Dec 17 20:07:55.074364 AaaService::configReadAaaAttachment
Dec 17 20:07:55.074370 AaaService::configReadAaaAttachment: check 0
Dec 17 20:07:55.074373 <LONG>:6675: deleting vrf table
Dec 17 20:07:55.074379 RoutingContextConfig::ctor
Dec 17 20:07:55.074382 RoutingContextConfig::ctor
Dec 17 20:07:55.074396 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:07:55.074400 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:07:55.074510 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 20:07:55.074515 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 20:07:55.074517 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:07:55.074521  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:07:55.074523  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:07:55.074527 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:07:55.074648 Next routing instance index is 3
Dec 17 20:07:55.074651 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 20:07:55.074661 RoutingContextConfig::ctor
Dec 17 20:07:55.074665 RoutingContextConfig::ctor
Dec 17 20:07:55.074687 <LONG>:6605 Added VRF to table default; 0
Dec 17 20:07:55.074690 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 20:07:55.074693 <LONG>::<LONG>: check 0
Dec 17 20:07:55.074695  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:07:55.074698 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:07:55.074701 Reusing already assigned index 1 for routing instance default
Dec 17 20:07:55.074706 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:07:55.074708 <LONG>: action 0
Dec 17 20:07:55.074716 <LONG>: empty auth_profile_tree
Dec 17 20:07:55.074717 <LONG>: no access profiles, clean up
Dec 17 20:07:55.074721 <LONG>
Dec 17 20:07:55.074728 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:07:55.074733 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:07:55.074735 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:07:55.074783 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:07:55.074786 <LONG>: check 0, retVal 1
Dec 17 20:07:55.074866 configDone not initializing APM
Dec 17 20:07:55.075034 === Configuration load succeeded ===
Dec 17 20:07:55.080683 Framework : : SNMP Mib Tables init
Dec 17 20:07:55.082785 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:07:55.082801 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:07:55.082810 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:07:55.082812 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:07:55.082833 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:07:55.082843 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:07:55.082851 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:07:55.082852 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:07:55.082859 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:07:55.082865 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 20:07:55.082871 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:07:55.083225 <LONG> opened
Dec 17 20:07:55.083230 Read persistent Address Reservations
Dec 17 20:07:55.083249 Startup: ISSU State is IDLE
Dec 17 20:07:55.083369 <LONG>: 0 server names garbage collected
Dec 17 20:07:55.083662 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:07:55.114680 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:07:55.114706 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:07:55.123962 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 20:07:55.124055 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:07:55.124063 <LONG>:6198: JSRC connect()
Dec 17 20:07:55.124067 gx-plus: recovery: process restart
Dec 17 20:07:55.124073 gx-plus: sync-event: warm-boot: activated
Dec 17 20:07:55.124088 <LONG>: restore-complete
Dec 17 20:07:55.124120 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 20:07:55.124130 NASREQ connect()
Dec 17 20:07:55.124133 S6a: recovery complete
Dec 17 20:07:55.124145 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 20:07:55.124150 Enter <LONG>
Dec 17 20:07:55.124186 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 20:07:55.124217 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:07:55.124236 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:07:55.124254 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:07:55.124270 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:07:55.124285 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:07:55.124300 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:07:55.124319 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:07:55.124334 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:07:55.124350 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:07:55.124365 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:07:55.124380 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 20:07:55.124395 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:07:55.124414 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:07:55.124429 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:07:55.124443 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:07:55.124480 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:07:55.124499 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 20:07:55.134639 ### GRES: done:
Dec 17 20:07:56.969847 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:07:58.970991 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:08:00.972172 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:08:02.973686 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:08:04.974903 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:07:53  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:07:54  srx1 authd[21099]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:07:55  srx1 authd[21099]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:07:55  srx1 authd[21099]: Startup: ISSU State is IDLE
Dec 17 20:07:55  srx1 authd[21099]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:07:55  srx1 authd[21099]: LIBDFCD client registered.
Dec 17 20:07:58  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:08:03  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:08:05  srx1 mgd[20616]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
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
Dec 17 20:08:48 srx1 clear-log[23123]: logfile cleared
Dec 17 20:08:51.196796 authd process starting, pid 23606 mode 2
Dec 17 20:08:51.196851 <LONG>
Dec 17 20:08:51.196857 enter <LONG>
Dec 17 20:08:51.196859 radius-server-name config init successful
Dec 17 20:08:51.196861 <LONG>: result=SUCCESS
Dec 17 20:08:51.196863 created authd_radius_module
Dec 17 20:08:51.211266 gx-plus: diameter-app initial config: success
Dec 17 20:08:51.211288 gx-plus: engine created
Dec 17 20:08:51.211293 LDAP:AUTH: create LDAP module
Dec 17 20:08:51.211297 LDAP:CONFIG: result=SUCCESS
Dec 17 20:08:51.211299 Local : enter <LONG>
Dec 17 20:08:51.211301 Local : start <LONG>
Dec 17 20:08:51.211304 Local : created authd local module
Dec 17 20:08:51.211316 clearStats nas5g clear nas5g stats
Dec 17 20:08:51.211322 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 20:08:51.211324 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 20:08:51.211337 createPeriodTimer nas5g timer period 1 sec
Dec 17 20:08:51.211342 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 20:08:51.211344 SECURID:AUTH: create ACE module
Dec 17 20:08:51.211357 Entering AceInitializeEx()
Dec 17 20:08:56.313943 authd process starting, pid 23614 mode 2
Dec 17 20:08:56.313993 <LONG>
Dec 17 20:08:56.313999 enter <LONG>
Dec 17 20:08:56.314001 radius-server-name config init successful
Dec 17 20:08:56.314003 <LONG>: result=SUCCESS
Dec 17 20:08:56.314006 created authd_radius_module
Dec 17 20:08:56.328603 gx-plus: diameter-app initial config: success
Dec 17 20:08:56.328625 gx-plus: engine created
Dec 17 20:08:56.328630 LDAP:AUTH: create LDAP module
Dec 17 20:08:56.328633 LDAP:CONFIG: result=SUCCESS
Dec 17 20:08:56.328636 Local : enter <LONG>
Dec 17 20:08:56.328639 Local : start <LONG>
Dec 17 20:08:56.328641 Local : created authd local module
Dec 17 20:08:56.328660 clearStats nas5g clear nas5g stats
Dec 17 20:08:56.328666 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 20:08:56.328669 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 20:08:56.328672 createPeriodTimer nas5g timer period 1 sec
Dec 17 20:08:56.328676 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 20:08:56.328678 SECURID:AUTH: create ACE module
Dec 17 20:08:56.328693 Entering AceInitializeEx()
Dec 17 20:08:56.413198 Leaving AceInitializeEx()
Dec 17 20:08:56.413362 Framework : enter authd_state_timer_init
Dec 17 20:08:56.414282 authd_config_read: old seq 0 and new one 40
Dec 17 20:08:56.414352  Termintate-code: no configuration
Dec 17 20:08:56.414371 host-name changed in system config
Dec 17 20:08:56.414384 Extensible Services mode turned OFF
Dec 17 20:08:56.414396 DTCP Only CLI is OFF
Dec 17 20:08:56.414400 Radius flow-tap policy name is cleared
Dec 17 20:08:56.414403  <LONG>: no configuration
Dec 17 20:08:56.414409 <LONG>: action 0
Dec 17 20:08:56.414412 AaaService::configRead
Dec 17 20:08:56.414414 readChassisApmConfig: aggregated mode, check = 0
Dec 17 20:08:56.414432 AaaService::configReadAccess
Dec 17 20:08:56.414479 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:08:56.414481 AaaService::RoutingContextConfig::ctor
Dec 17 20:08:56.414485 AaaService::RoutingContextConfig::ctor
Dec 17 20:08:56.414487 AaaService::RoutingContextConfig::ctor
Dec 17 20:08:56.414491 AaaService::RoutingContextConfig::ctor
Dec 17 20:08:56.414493 AaaService::RoutingContextConfig::ctor
Dec 17 20:08:56.414497 <LONG>: no tunnel-switch profiles configured
Dec 17 20:08:56.414500 configReadAaaOptions: no aaa options configured
Dec 17 20:08:56.414502 clearAllAaaOptionEntry
Dec 17 20:08:56.414504 AaaService::configReadAaaAttachment
Dec 17 20:08:56.414510 AaaService::configReadAaaAttachment: check 0
Dec 17 20:08:56.414514 <LONG>:6675: deleting vrf table
Dec 17 20:08:56.414520 RoutingContextConfig::ctor
Dec 17 20:08:56.414523 RoutingContextConfig::ctor
Dec 17 20:08:56.414537 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:08:56.414540 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:08:56.414646 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 20:08:56.414650 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 20:08:56.414653 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:08:56.414657  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:08:56.414659  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:08:56.414663 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:08:56.414837 Next routing instance index is 3
Dec 17 20:08:56.414842 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 20:08:56.414851 RoutingContextConfig::ctor
Dec 17 20:08:56.414855 RoutingContextConfig::ctor
Dec 17 20:08:56.414877 <LONG>:6605 Added VRF to table default; 0
Dec 17 20:08:56.414881 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 20:08:56.414883 <LONG>::<LONG>: check 0
Dec 17 20:08:56.414886  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:08:56.414889 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:08:56.414891 Reusing already assigned index 1 for routing instance default
Dec 17 20:08:56.414899 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:08:56.414901 <LONG>: action 0
Dec 17 20:08:56.414908 <LONG>: empty auth_profile_tree
Dec 17 20:08:56.414911 <LONG>: no access profiles, clean up
Dec 17 20:08:56.414913 <LONG>
Dec 17 20:08:56.414919 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:08:56.414927 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:08:56.414930 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:08:56.414932 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:08:56.414934 <LONG>: check 0, retVal 1
Dec 17 20:08:56.414995 configDone not initializing APM
Dec 17 20:08:56.415155 === Configuration load succeeded ===
Dec 17 20:08:56.422542 Framework : : SNMP Mib Tables init
Dec 17 20:08:56.424622 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:08:56.424637 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:08:56.424649 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:08:56.424651 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:08:56.424656 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:08:56.424664 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:08:56.424671 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:08:56.424673 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:08:56.424680 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:08:56.424685 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 20:08:56.424692 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:08:56.425088 <LONG> opened
Dec 17 20:08:56.425093 Read persistent Address Reservations
Dec 17 20:08:56.425112 Startup: ISSU State is IDLE
Dec 17 20:08:56.425300 <LONG>: 0 server names garbage collected
Dec 17 20:08:56.425935 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:08:56.455903 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:08:56.455922 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:08:56.459727 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 20:08:56.459847 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:08:56.459860 <LONG>:6198: JSRC connect()
Dec 17 20:08:56.459862 gx-plus: recovery: cold-boot
Dec 17 20:08:56.459865 gx-plus: sync-event: cold-boot: activated
Dec 17 20:08:56.459871 <LONG>: restore-complete
Dec 17 20:08:56.459891 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 20:08:56.459905 NASREQ connect()
Dec 17 20:08:56.459907 S6a: recovery complete
Dec 17 20:08:56.459909 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 20:08:56.459914 Enter <LONG>
Dec 17 20:08:56.459937 authd_unix_ipc_setup: ipc done sockfd is 65
Dec 17 20:08:56.459966 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:08:56.459984 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:08:56.459994 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:08:56.460005 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:08:56.460016 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:08:56.460025 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:08:56.460034 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:08:56.460043 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:08:56.460053 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:08:56.460062 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:08:56.460071 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 20:08:56.460080 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:08:56.460095 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:08:56.460103 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:08:56.460112 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:08:56.460142 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:08:56.460156 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 67
Dec 17 20:08:56.470559 ### GRES: done:
Dec 17 20:08:58.315505 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:09:00.316772 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:09:02.317005 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:09:04.317325 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:09:06.317714 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:08:53  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:08:56  srx1 authd[23614]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:08:56  srx1 authd[23614]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:08:56  srx1 authd[23614]: Startup: ISSU State is IDLE
Dec 17 20:08:56  srx1 authd[23614]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:08:56  srx1 authd[23614]: LIBDFCD client registered.
Dec 17 20:08:58  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:09:03  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:09:07  srx1 mgd[23122]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
Dec 17 20:09:08  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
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
Dec 17 20:09:15 srx1 clear-log[24150]: logfile cleared
Dec 17 20:09:22.584607 authd process starting, pid 24632 mode 2
Dec 17 20:09:22.584663 <LONG>
Dec 17 20:09:22.584669 enter <LONG>
Dec 17 20:09:22.584672 radius-server-name config init successful
Dec 17 20:09:22.584674 <LONG>: result=SUCCESS
Dec 17 20:09:22.584676 created authd_radius_module
Dec 17 20:09:22.600094 gx-plus: diameter-app initial config: success
Dec 17 20:09:22.600118 gx-plus: engine created
Dec 17 20:09:22.600123 LDAP:AUTH: create LDAP module
Dec 17 20:09:22.600126 LDAP:CONFIG: result=SUCCESS
Dec 17 20:09:22.600129 Local : enter <LONG>
Dec 17 20:09:22.600131 Local : start <LONG>
Dec 17 20:09:22.600133 Local : created authd local module
Dec 17 20:09:22.600147 clearStats nas5g clear nas5g stats
Dec 17 20:09:22.600152 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 20:09:22.600155 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 20:09:22.600168 createPeriodTimer nas5g timer period 1 sec
Dec 17 20:09:22.600172 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 20:09:22.600174 SECURID:AUTH: create ACE module
Dec 17 20:09:22.600188 Entering AceInitializeEx()
Dec 17 20:09:22.684165 Leaving AceInitializeEx()
Dec 17 20:09:22.684272 Framework : enter authd_state_timer_init
Dec 17 20:09:22.684680 authd_config_read: old seq 0 and new one 42
Dec 17 20:09:22.684792  Termintate-code: no configuration
Dec 17 20:09:22.684830 host-name changed in system config
Dec 17 20:09:22.684844 Extensible Services mode turned OFF
Dec 17 20:09:22.684856 DTCP Only CLI is OFF
Dec 17 20:09:22.684860 Radius flow-tap policy name is cleared
Dec 17 20:09:22.684863  <LONG>: no configuration
Dec 17 20:09:22.684865 <LONG>: action 0
Dec 17 20:09:22.684868 AaaService::configRead
Dec 17 20:09:22.684869 readChassisApmConfig: aggregated mode, check = 0
Dec 17 20:09:22.684889 AaaService::configReadAccess
Dec 17 20:09:22.684941 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:09:22.684944 AaaService::RoutingContextConfig::ctor
Dec 17 20:09:22.684948 AaaService::RoutingContextConfig::ctor
Dec 17 20:09:22.684950 AaaService::RoutingContextConfig::ctor
Dec 17 20:09:22.684954 AaaService::RoutingContextConfig::ctor
Dec 17 20:09:22.684957 AaaService::RoutingContextConfig::ctor
Dec 17 20:09:22.684960 <LONG>: no tunnel-switch profiles configured
Dec 17 20:09:22.684963 configReadAaaOptions: no aaa options configured
Dec 17 20:09:22.684965 clearAllAaaOptionEntry
Dec 17 20:09:22.684967 AaaService::configReadAaaAttachment
Dec 17 20:09:22.684973 AaaService::configReadAaaAttachment: check 0
Dec 17 20:09:22.684976 <LONG>:6675: deleting vrf table
Dec 17 20:09:22.684982 RoutingContextConfig::ctor
Dec 17 20:09:22.684985 RoutingContextConfig::ctor
Dec 17 20:09:22.684999 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:09:22.685003 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:09:22.685121 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 20:09:22.685124 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 20:09:22.685127 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:09:22.685131  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:09:22.685133  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:09:22.685136 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:09:22.685262 Next routing instance index is 3
Dec 17 20:09:22.685265 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 20:09:22.685276 RoutingContextConfig::ctor
Dec 17 20:09:22.685280 RoutingContextConfig::ctor
Dec 17 20:09:22.685307 <LONG>:6605 Added VRF to table default; 0
Dec 17 20:09:22.685311 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 20:09:22.685313 <LONG>::<LONG>: check 0
Dec 17 20:09:22.685316  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:09:22.685319 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:09:22.685321 Reusing already assigned index 1 for routing instance default
Dec 17 20:09:22.685327 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:09:22.685329 <LONG>: action 0
Dec 17 20:09:22.685337 <LONG>: empty auth_profile_tree
Dec 17 20:09:22.685339 <LONG>: no access profiles, clean up
Dec 17 20:09:22.685343 <LONG>
Dec 17 20:09:22.685350 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:09:22.685356 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:09:22.685358 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:09:22.685360 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:09:22.685362 <LONG>: check 0, retVal 1
Dec 17 20:09:22.685430 configDone not initializing APM
Dec 17 20:09:22.685611 === Configuration load succeeded ===
Dec 17 20:09:22.692592 Framework : : SNMP Mib Tables init
Dec 17 20:09:22.694962 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:09:22.694979 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:09:22.694988 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:09:22.694990 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:09:22.694995 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:09:22.695007 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:09:22.695014 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:09:22.695016 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:09:22.695022 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:09:22.695028 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 20:09:22.695034 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:09:22.695391 <LONG> opened
Dec 17 20:09:22.695395 Read persistent Address Reservations
Dec 17 20:09:22.695414 Startup: ISSU State is IDLE
Dec 17 20:09:22.695566 <LONG>: 0 server names garbage collected
Dec 17 20:09:22.695908 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:09:22.726617 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:09:22.726649 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:09:22.733539 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 20:09:22.733598 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:09:22.733604 <LONG>:6198: JSRC connect()
Dec 17 20:09:22.733606 gx-plus: recovery: process restart
Dec 17 20:09:22.733611 gx-plus: sync-event: warm-boot: activated
Dec 17 20:09:22.733639 <LONG>: restore-complete
Dec 17 20:09:22.733659 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 20:09:22.733667 NASREQ connect()
Dec 17 20:09:22.733669 S6a: recovery complete
Dec 17 20:09:22.733672 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 20:09:22.733675 Enter <LONG>
Dec 17 20:09:22.733697 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 20:09:22.733717 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:09:22.733765 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:09:22.733778 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:09:22.733788 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:09:22.733799 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:09:22.733809 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:09:22.733837 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:09:22.733847 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:09:22.733858 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:09:22.733867 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:09:22.733877 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 20:09:22.733887 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:09:22.733900 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:09:22.733910 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:09:22.733920 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:09:22.733949 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:09:22.733965 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 20:09:22.744848 ### GRES: done:
Dec 17 20:09:24.586123 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:09:26.587179 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:09:28.587558 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:09:30.588043 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:09:32.588380 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:09:18  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:09:22  srx1 authd[24632]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:09:22  srx1 authd[24632]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:09:22  srx1 authd[24632]: Startup: ISSU State is IDLE
Dec 17 20:09:22  srx1 authd[24632]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:09:23  srx1 authd[24632]: LIBDFCD client registered.
Dec 17 20:09:23  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:09:28  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:09:33  srx1 mgd[24149]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
Dec 17 20:09:33  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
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
Dec 17 20:12:12 srx1 clear-log[27590]: logfile cleared
Dec 17 20:12:14.568123 authd process starting, pid 28072 mode 2
Dec 17 20:12:14.568165 <LONG>
Dec 17 20:12:14.568170 enter <LONG>
Dec 17 20:12:14.568173 radius-server-name config init successful
Dec 17 20:12:14.568175 <LONG>: result=SUCCESS
Dec 17 20:12:14.568177 created authd_radius_module
Dec 17 20:12:14.582560 gx-plus: diameter-app initial config: success
Dec 17 20:12:14.582583 gx-plus: engine created
Dec 17 20:12:14.582587 LDAP:AUTH: create LDAP module
Dec 17 20:12:14.582591 LDAP:CONFIG: result=SUCCESS
Dec 17 20:12:14.582594 Local : enter <LONG>
Dec 17 20:12:14.582597 Local : start <LONG>
Dec 17 20:12:14.582599 Local : created authd local module
Dec 17 20:12:14.582613 clearStats nas5g clear nas5g stats
Dec 17 20:12:14.582618 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 20:12:14.582621 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 20:12:14.582636 createPeriodTimer nas5g timer period 1 sec
Dec 17 20:12:14.582640 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 20:12:14.582642 SECURID:AUTH: create ACE module
Dec 17 20:12:14.582656 Entering AceInitializeEx()
Dec 17 20:12:19.681678 authd process starting, pid 28080 mode 2
Dec 17 20:12:19.681755 <LONG>
Dec 17 20:12:19.681761 enter <LONG>
Dec 17 20:12:19.681764 radius-server-name config init successful
Dec 17 20:12:19.681766 <LONG>: result=SUCCESS
Dec 17 20:12:19.681769 created authd_radius_module
Dec 17 20:12:19.696323 gx-plus: diameter-app initial config: success
Dec 17 20:12:19.696345 gx-plus: engine created
Dec 17 20:12:19.696350 LDAP:AUTH: create LDAP module
Dec 17 20:12:19.696353 LDAP:CONFIG: result=SUCCESS
Dec 17 20:12:19.696356 Local : enter <LONG>
Dec 17 20:12:19.696358 Local : start <LONG>
Dec 17 20:12:19.696360 Local : created authd local module
Dec 17 20:12:19.696380 clearStats nas5g clear nas5g stats
Dec 17 20:12:19.696386 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 20:12:19.696388 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 20:12:19.696392 createPeriodTimer nas5g timer period 1 sec
Dec 17 20:12:19.696396 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 20:12:19.696398 SECURID:AUTH: create ACE module
Dec 17 20:12:19.696412 Entering AceInitializeEx()
Dec 17 20:12:19.776471 Leaving AceInitializeEx()
Dec 17 20:12:19.776553 Framework : enter authd_state_timer_init
Dec 17 20:12:19.776996 authd_config_read: old seq 0 and new one 44
Dec 17 20:12:19.777061  Termintate-code: no configuration
Dec 17 20:12:19.777080 host-name changed in system config
Dec 17 20:12:19.777093 Extensible Services mode turned OFF
Dec 17 20:12:19.777104 DTCP Only CLI is OFF
Dec 17 20:12:19.777108 Radius flow-tap policy name is cleared
Dec 17 20:12:19.777111  <LONG>: no configuration
Dec 17 20:12:19.777118 <LONG>: action 0
Dec 17 20:12:19.777120 AaaService::configRead
Dec 17 20:12:19.777122 readChassisApmConfig: aggregated mode, check = 0
Dec 17 20:12:19.777139 AaaService::configReadAccess
Dec 17 20:12:19.777186 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:12:19.777189 AaaService::RoutingContextConfig::ctor
Dec 17 20:12:19.777192 AaaService::RoutingContextConfig::ctor
Dec 17 20:12:19.777195 AaaService::RoutingContextConfig::ctor
Dec 17 20:12:19.777198 AaaService::RoutingContextConfig::ctor
Dec 17 20:12:19.777201 AaaService::RoutingContextConfig::ctor
Dec 17 20:12:19.777205 <LONG>: no tunnel-switch profiles configured
Dec 17 20:12:19.777207 configReadAaaOptions: no aaa options configured
Dec 17 20:12:19.777210 clearAllAaaOptionEntry
Dec 17 20:12:19.777212 AaaService::configReadAaaAttachment
Dec 17 20:12:19.777218 AaaService::configReadAaaAttachment: check 0
Dec 17 20:12:19.777222 <LONG>:6675: deleting vrf table
Dec 17 20:12:19.777229 RoutingContextConfig::ctor
Dec 17 20:12:19.777231 RoutingContextConfig::ctor
Dec 17 20:12:19.777246 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:12:19.777248 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:12:19.777366 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 20:12:19.777372 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 20:12:19.777375 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:12:19.777379  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:12:19.777381  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:12:19.777386 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:12:19.777506 Next routing instance index is 3
Dec 17 20:12:19.777509 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 20:12:19.777518 RoutingContextConfig::ctor
Dec 17 20:12:19.777522 RoutingContextConfig::ctor
Dec 17 20:12:19.777544 <LONG>:6605 Added VRF to table default; 0
Dec 17 20:12:19.777547 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 20:12:19.777550 <LONG>::<LONG>: check 0
Dec 17 20:12:19.777553  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:12:19.777556 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:12:19.777558 Reusing already assigned index 1 for routing instance default
Dec 17 20:12:19.777565 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:12:19.777567 <LONG>: action 0
Dec 17 20:12:19.777575 <LONG>: empty auth_profile_tree
Dec 17 20:12:19.777577 <LONG>: no access profiles, clean up
Dec 17 20:12:19.777580 <LONG>
Dec 17 20:12:19.777586 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:12:19.777592 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:12:19.777594 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:12:19.777596 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:12:19.777598 <LONG>: check 0, retVal 1
Dec 17 20:12:19.777666 configDone not initializing APM
Dec 17 20:12:19.777890 === Configuration load succeeded ===
Dec 17 20:12:19.783605 Framework : : SNMP Mib Tables init
Dec 17 20:12:19.785694 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:12:19.785708 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:12:19.785718 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:12:19.785756 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:12:19.785762 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:12:19.785769 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:12:19.785777 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:12:19.785779 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:12:19.785784 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:12:19.785790 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 20:12:19.785796 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:12:19.786155 <LONG> opened
Dec 17 20:12:19.786161 Read persistent Address Reservations
Dec 17 20:12:19.786184 Startup: ISSU State is IDLE
Dec 17 20:12:19.786318 <LONG>: 0 server names garbage collected
Dec 17 20:12:19.786601 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:12:19.817335 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:12:19.817346 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:12:19.822477 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 20:12:19.822559 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:19.822572 <LONG>:6198: JSRC connect()
Dec 17 20:12:19.822576 gx-plus: recovery: cold-boot
Dec 17 20:12:19.822581 gx-plus: sync-event: cold-boot: activated
Dec 17 20:12:19.822590 <LONG>: restore-complete
Dec 17 20:12:19.822630 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 20:12:19.822648 NASREQ connect()
Dec 17 20:12:19.822651 S6a: recovery complete
Dec 17 20:12:19.822655 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 20:12:19.822662 Enter <LONG>
Dec 17 20:12:19.822695 authd_unix_ipc_setup: ipc done sockfd is 65
Dec 17 20:12:19.822787 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:12:19.822837 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:12:19.822855 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:12:19.822870 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:12:19.822887 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:12:19.822903 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:12:19.822918 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:12:19.822933 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:12:19.822950 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:12:19.822965 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:12:19.822980 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 20:12:19.822995 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:12:19.823018 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:12:19.823033 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:12:19.823049 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:12:19.823094 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:12:19.823112 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 67
Dec 17 20:12:19.833635 ### GRES: done:
Dec 17 20:12:21.682891 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:23.684096 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:25.685222 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:27.686507 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:29.687021 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:19  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:12:19  srx1 authd[28080]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:12:19  srx1 authd[28080]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:12:19  srx1 authd[28080]: Startup: ISSU State is IDLE
Dec 17 20:12:19  srx1 authd[28080]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:12:20  srx1 authd[28080]: LIBDFCD client registered.
Dec 17 20:12:24  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:12:29  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:12:31  srx1 mgd[27589]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
Dec 17 20:12:34  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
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
Dec 17 20:12:40 srx1 clear-log[28616]: logfile cleared
Dec 17 20:12:48.125137 authd process starting, pid 29098 mode 2
Dec 17 20:12:48.125180 <LONG>
Dec 17 20:12:48.125185 enter <LONG>
Dec 17 20:12:48.125188 radius-server-name config init successful
Dec 17 20:12:48.125190 <LONG>: result=SUCCESS
Dec 17 20:12:48.125192 created authd_radius_module
Dec 17 20:12:48.139803 gx-plus: diameter-app initial config: success
Dec 17 20:12:48.139839 gx-plus: engine created
Dec 17 20:12:48.139844 LDAP:AUTH: create LDAP module
Dec 17 20:12:48.139848 LDAP:CONFIG: result=SUCCESS
Dec 17 20:12:48.139850 Local : enter <LONG>
Dec 17 20:12:48.139853 Local : start <LONG>
Dec 17 20:12:48.139855 Local : created authd local module
Dec 17 20:12:48.139869 clearStats nas5g clear nas5g stats
Dec 17 20:12:48.139875 Nas5gEngine Nas5gEngine instantiated nas5g total sessions 0
Dec 17 20:12:48.139878 Nas5gModulenas5g Nas5gModule instantiated
Dec 17 20:12:48.139890 createPeriodTimer nas5g timer period 1 sec
Dec 17 20:12:48.139895 <LONG>: nas5g module created 0x4f1dbf0 nas5g instance 0x4c34608 authd running mode 2
Dec 17 20:12:48.139897 SECURID:AUTH: create ACE module
Dec 17 20:12:48.139913 Entering AceInitializeEx()
Dec 17 20:12:48.220658 Leaving AceInitializeEx()
Dec 17 20:12:48.220780 Framework : enter authd_state_timer_init
Dec 17 20:12:48.221240 authd_config_read: old seq 0 and new one 46
Dec 17 20:12:48.221344  Termintate-code: no configuration
Dec 17 20:12:48.221375 host-name changed in system config
Dec 17 20:12:48.221398 Extensible Services mode turned OFF
Dec 17 20:12:48.221419 DTCP Only CLI is OFF
Dec 17 20:12:48.221426 Radius flow-tap policy name is cleared
Dec 17 20:12:48.221433  <LONG>: no configuration
Dec 17 20:12:48.221437 <LONG>: action 0
Dec 17 20:12:48.221441 AaaService::configRead
Dec 17 20:12:48.221445 readChassisApmConfig: aggregated mode, check = 0
Dec 17 20:12:48.221474 AaaService::configReadAccess
Dec 17 20:12:48.221554 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:12:48.221560 AaaService::RoutingContextConfig::ctor
Dec 17 20:12:48.221566 AaaService::RoutingContextConfig::ctor
Dec 17 20:12:48.221572 AaaService::RoutingContextConfig::ctor
Dec 17 20:12:48.221579 AaaService::RoutingContextConfig::ctor
Dec 17 20:12:48.221584 AaaService::RoutingContextConfig::ctor
Dec 17 20:12:48.221591 <LONG>: no tunnel-switch profiles configured
Dec 17 20:12:48.221597 configReadAaaOptions: no aaa options configured
Dec 17 20:12:48.221601 clearAllAaaOptionEntry
Dec 17 20:12:48.221606 AaaService::configReadAaaAttachment
Dec 17 20:12:48.221614 AaaService::configReadAaaAttachment: check 0
Dec 17 20:12:48.221619 <LONG>:6675: deleting vrf table
Dec 17 20:12:48.221630 RoutingContextConfig::ctor
Dec 17 20:12:48.221636 RoutingContextConfig::ctor
Dec 17 20:12:48.221659 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:12:48.221666 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:12:48.221944 <LONG>:6605 Added VRF to table mgmt_junos; 36738
Dec 17 20:12:48.221954 <LONG>:6615 Added VRF to index table 36738; 36738
Dec 17 20:12:48.221959 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:12:48.221967  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:12:48.221972  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:12:48.221978 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:12:48.222204 Next routing instance index is 3
Dec 17 20:12:48.222210 Reusing already assigned index 2 for routing instance mgmt_junos
Dec 17 20:12:48.222231 RoutingContextConfig::ctor
Dec 17 20:12:48.222239 RoutingContextConfig::ctor
Dec 17 20:12:48.222282 <LONG>:6605 Added VRF to table default; 0
Dec 17 20:12:48.222289 <LONG>:6615 Added VRF to index table 0; 0
Dec 17 20:12:48.222294 <LONG>::<LONG>: check 0
Dec 17 20:12:48.222299  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:12:48.222305 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:12:48.222310 Reusing already assigned index 1 for routing instance default
Dec 17 20:12:48.222322 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:12:48.222326 <LONG>: action 0
Dec 17 20:12:48.222338 <LONG>: empty auth_profile_tree
Dec 17 20:12:48.222342 <LONG>: no access profiles, clean up
Dec 17 20:12:48.222348 <LONG>
Dec 17 20:12:48.222361 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:12:48.222370 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:12:48.222375 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:12:48.222379 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:12:48.222383 <LONG>: check 0, retVal 1
Dec 17 20:12:48.222479 configDone not initializing APM
Dec 17 20:12:48.222780 === Configuration load succeeded ===
Dec 17 20:12:48.228480 Framework : : SNMP Mib Tables init
Dec 17 20:12:48.230561 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:12:48.230576 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:12:48.230584 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:12:48.230586 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:12:48.230592 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:12:48.230601 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:12:48.230608 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:12:48.230610 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:12:48.230616 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:12:48.230621 client quota authdTester-client 8192 32768 32768 16384 16384
Dec 17 20:12:48.230628 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:12:48.231029 <LONG> opened
Dec 17 20:12:48.231033 Read persistent Address Reservations
Dec 17 20:12:48.231053 Startup: ISSU State is IDLE
Dec 17 20:12:48.231186 <LONG>: 0 server names garbage collected
Dec 17 20:12:48.231448 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:12:48.262927 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:12:48.262952 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:12:48.272524 AaaService::RoutingContext::ctor/default, ls default, ri default, tn null
Dec 17 20:12:48.272593 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:48.272601 <LONG>:6198: JSRC connect()
Dec 17 20:12:48.272605 gx-plus: recovery: process restart
Dec 17 20:12:48.272611 gx-plus: sync-event: warm-boot: activated
Dec 17 20:12:48.272622 <LONG>: restore-complete
Dec 17 20:12:48.272652 NasreqRw:connectFailCb CONNECT FAIL CALLBACK
Dec 17 20:12:48.272662 NASREQ connect()
Dec 17 20:12:48.272665 S6a: recovery complete
Dec 17 20:12:48.272669 nas5gRestoreComplete nas5g: restore complete: connection state is disabled
Dec 17 20:12:48.272674 Enter <LONG>
Dec 17 20:12:48.272705 authd_unix_ipc_setup: ipc done sockfd is 66
Dec 17 20:12:48.272784 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:12:48.272805 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:12:48.272843 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:12:48.272859 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:12:48.272875 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:12:48.272890 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:12:48.272909 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:12:48.272923 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:12:48.272939 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:12:48.272953 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:12:48.272968 <LONG>:Authd forcely add jipc-conn authdTester-client
Dec 17 20:12:48.272983 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:12:48.273002 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:12:48.273017 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:12:48.273031 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:12:48.273069 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:12:48.273088 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 68
Dec 17 20:12:48.283480 ### GRES: done:
Dec 17 20:12:50.125800 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:52.126370 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:54.127406 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:56.128362 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:58.129347 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:13:00.130381 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:13:02.132169 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:13:04.132906 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:13:06.133098 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:13:08.133595 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:13:10.134062 <LONG>:398: CONNECT FAIL CALLBACK
Dec 17 20:12:44  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:12:48  srx1 authd[29098]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:12:48  srx1 authd[29098]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:12:48  srx1 authd[29098]: Startup: ISSU State is IDLE
Dec 17 20:12:48  srx1 authd[29098]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:12:48  srx1 authd[29098]: LIBDFCD client registered.
Dec 17 20:12:59  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:13:04  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:13:09  srx1 auditd[14316]: AUDITD_TACPLUS_MSG_SENT: suceessfully sent tacacs+ Accounting-Request message
Dec 17 20:13:10  srx1 mgd[28615]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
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

