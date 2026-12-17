# L59 — juniper_vsrx

- **Date measured:** 2026-12-17
- **Platform:** juniper_vsrx (containerlab node `vsrx1`, 172.100.100.22)
- **Image version:** vSRX3 21.4R3.15 (`vrnetlab/juniper_vsrx:21.4R3.15`)
- **Topology:** `tests/lab/topologies/vsrx.clab.yml`
- **Capture:** `tests/lab/evidence/L59-juniper_vsrx.pcap` — 18636 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L59-juniper_vsrx.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `7dda049f459160cf95db5275889177f1ce9eced4`, `PORT49_LAB_PLATFORMS=vsrx`, `-run ^TestL59RPCServices$`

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
- listeners: 128.0.0.1:6158, *:33124, *:3000, *:58020, *:58029, *:58028, *:58027, *:58026, *:58025, *:58024, *:58023, *:58022, *:58021, *:33112, *:33203, *:33184, *:33181, *:33065, *:33066, *:33192, *:33150, *:32032, *:33039, *:33182, 128.0.0.1:6038, 128.0.0.1:33019, 128.0.0.1:7016, 128.0.0.1:6041, 128.0.0.1:6023, 128.0.0.1:6022, 128.0.0.1:14360, *:32780, *:6804, *:51627, *:6156, *:33151, *:6995, *:6171, *:6994, *:6159, *:7300, 128.0.0.1:51051, 128.0.0.1:51051, *:6161, *:8258, *:6042, *:58010, *:33196, *:33191, *:33180, *:9500, *:6996, *:6034, *:6033, *:51883, *:21883, *:6029, *:65531, *:666, *:33005, *:6036, *:37010, 128.0.0.1:6666, *:33110, *:33073, *:33204, *:33068, *:33111, *:33183, *:33152, *:33067, *:33210, *:33040, *:7019, *:6030, 128.0.0.1:2049, *:33300, *:6027, *:6988, *:9000, *:6985, *:6011, 128.0.0.1:33002, *:6012, *:987, *:6021, *:2606, *:38, *:33081, *:830, *:22, *:514, *:514, *:514, *:513, *:513, *:705, *:7209, *:6234
- note: rest variant 1 (set system services rest http port 3000): up
- note: rest after W: break-glass probe answered; boot check: true (System booted 2026-12-17 20:44:30 UTC, then 2026-12-17 20:44:30 UTC); alive true
- note: rest daemon (web-api, lighttpd.crypto) before C map[lighttpd.crypto:[30001] web-api:[29997]], between C and W map[lighttpd.crypto:[30001] web-api:[31096]], after W map[lighttpd.crypto:[30001] web-api:[31096]], after the break-glass probe map[lighttpd.crypto:[30001] web-api:[31096]]; W's grade: same process
- note: web-api changed (29997 -> 31096) across C's request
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
- listeners: *:3221, 128.0.0.1:6158, *:33124, *:3000, *:58020, *:58029, *:58028, *:58027, *:58026, *:58025, *:58024, *:58023, *:58022, *:58021, *:33112, *:33203, *:33184, *:33181, *:33065, *:33066, *:33192, *:33150, *:32032, *:33039, *:33182, 128.0.0.1:6038, 128.0.0.1:33019, 128.0.0.1:7016, 128.0.0.1:6041, 128.0.0.1:6023, 128.0.0.1:6022, 128.0.0.1:14360, *:32780, *:6804, *:51627, *:6156, *:33151, *:6995, *:6171, *:6994, *:6159, *:7300, 128.0.0.1:51051, 128.0.0.1:51051, *:6161, *:8258, *:6042, *:58010, *:33196, *:33191, *:33180, *:9500, *:6996, *:6034, *:6033, *:51883, *:21883, *:6029, *:65531, *:666, *:33005, *:6036, *:37010, 128.0.0.1:6666, *:33110, *:33073, *:33204, *:33068, *:33111, *:33183, *:33152, *:33067, *:33210, *:33040, *:7019, *:6030, 128.0.0.1:2049, *:33300, *:6027, *:6988, *:9000, *:6985, *:6011, 128.0.0.1:33002, *:6012, *:987, *:6021, *:2606, *:38, *:33081, *:830, *:22, *:514, *:514, *:514, *:513, *:513, *:705, *:7209, *:6234
- note: xnm-clear-text after W: break-glass probe answered; boot check: true (System booted 2026-12-17 20:44:30 UTC, then 2026-12-17 20:44:30 UTC); alive true

### Service `xnm-ssl`

- commit: commit complete
- target: `127.0.0.1:3220`
- targets tried:
  - `127.0.0.1:3220: answered`
- listeners: 128.0.0.1:6158, *:3220, *:33124, *:3000, *:58020, *:58029, *:58028, *:58027, *:58026, *:58025, *:58024, *:58023, *:58022, *:58021, *:33112, *:33203, *:33184, *:33181, *:33065, *:33066, *:33192, *:33150, *:32032, *:33039, *:33182, 128.0.0.1:6038, 128.0.0.1:33019, 128.0.0.1:7016, 128.0.0.1:6041, 128.0.0.1:6023, 128.0.0.1:6022, 128.0.0.1:14360, *:32780, *:6804, *:51627, *:6156, *:33151, *:6995, *:6171, *:6994, *:6159, *:7300, 128.0.0.1:51051, 128.0.0.1:51051, *:6161, *:8258, *:6042, *:58010, *:33196, *:33191, *:33180, *:9500, *:6996, *:6034, *:6033, *:51883, *:21883, *:6029, *:65531, *:666, *:33005, *:6036, *:37010, 128.0.0.1:6666, *:33110, *:33073, *:33204, *:33068, *:33111, *:33183, *:33152, *:33067, *:33210, *:33040, *:7019, *:6030, 128.0.0.1:2049, *:33300, *:6027, *:6988, *:9000, *:6985, *:6011, 128.0.0.1:33002, *:6012, *:987, *:6021, *:2606, *:38, *:33081, *:830, *:22, *:514, *:514, *:514, *:513, *:513, *:705, *:7209, *:6234
- note: xnm-ssl after W: break-glass probe answered; boot check: true (System booted 2026-12-17 20:44:30 UTC, then 2026-12-17 20:44:30 UTC); alive true

### Service `xnm-ssh`

- absent: the device's line: `syntax error.`

### Service `outbound-ssh`

- commit: commit complete
- target: `the device connects to 172.100.100.1:36879 (stanza variant 2)`
- note: outbound-ssh trace not configured: applying [set system services outbound-ssh traceoptions file p49-l59-ossh flag all]: "set system services outbound-ssh traceoptions file p49-l59-ossh flag all" was refused by the device (the device named an error): set system services outbound-ssh traceoptions file p49-l59-ossh flag ^ syntax error. breakglass@srx1# set system services outbound-ssh traceoptions file p49-l59-ossh flag all ^ syntax error. [edit] breakglass@srx1# set system services outbound-ssh traceoptions file p49-l59-ossh flag ^ syntax error. breakglass@srx1# set system services outbound-ssh traceoptions file p49-l59-ossh flag all ^ syntax error. [edit] breakglass@srx1#
- note: variant 1: no connection from 172.100.100.22 within 2m0s: accept tcp 172.100.100.1:36879: i/o timeout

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
<junoscript xmlns="http://xml.juniper.net/xnm/1.1/xnm" xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos" schemaLocation="http://xml.juniper.net/junos/21.4R0/junos junos/21.4R0/junos.xsd" os="JUNOS" release="21.4R3.15" hostname="srx1" version="1.0" userConfigured="false">
<!-- session start at 2026-12-17 20:48:09 UTC -->

```

`xnm-clear-text: get-configuration`:

```
after login: 36 bytes; channel closed: true; waited 0s; elements: none



error: unknown command: xml-mode

```

`xnm-clear-text: login`:

```
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos">

<authentication-response>
<status>success</status>
<message>remote</message>
<login-name>alice04</login-name>
… (3 more lines)
```

`xnm-ssl`:

```
<?xml version="1.0" encoding="us-ascii"?>
<junoscript xmlns="http://xml.juniper.net/xnm/1.1/xnm" xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos" schemaLocation="http://xml.juniper.net/junos/21.4R0/junos junos/21.4R0/junos.xsd" os="JUNOS" release="21.4R3.15" hostname="srx1" version="1.0" userConfigured="false">
<!-- session start at 2026-12-17 20:49:40 UTC -->

```

`xnm-ssl: get-configuration`:

```
after login: 36 bytes; channel closed: true; waited 0s; elements: none



error: unknown command: xml-mode

```

`xnm-ssl: login`:

```
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos">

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
… (15 more lines)
```

`outbound-ssh: get-configuration`:

```
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1">
<configuration xmlns="http://xml.juniper.net/xnm/1.1/xnm" junos:changed-seconds="1797540758" junos:changed-localtime="2026-12-17 20:52:38 UTC">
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
<junoscript xmlns="http://xml.juniper.net/xnm/1.1/xnm" xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos" schemaLocation="http://xml.juniper.net/junos/21.4R0/junos junos/21.4R0/junos.xsd" os="JUNOS" release="21.4R3.15" hostname="srx1" version="1.0" userConfigured="false">
<!-- session start at 2026-12-17 20:47:45 UTC -->

```

`xnm-clear-text: get-configuration`:

```
after login: 380 bytes; channel closed: false; waited 0s; elements: rpc-reply, configuration, system, host-name


<!-- No zombies were killed during the creation of this user interface -->
<!-- user remote, class j-p49-remote -->
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos">
<configuration junos:changed-seconds="1797540464" junos:changed-localtime="2026-12-17 20:47:44 UTC">
    <system>
        <host-name>srx1</host-name>
    </system>
</configuration>
… (2 more lines)
```

`xnm-clear-text: login`:

```
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos">

<authentication-response>
<status>success</status>
<message>remote</message>
<login-name>alice03</login-name>
… (3 more lines)
```

`xnm-ssl`:

```
<?xml version="1.0" encoding="us-ascii"?>
<junoscript xmlns="http://xml.juniper.net/xnm/1.1/xnm" xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos" schemaLocation="http://xml.juniper.net/junos/21.4R0/junos junos/21.4R0/junos.xsd" os="JUNOS" release="21.4R3.15" hostname="srx1" version="1.0" userConfigured="false">
<!-- session start at 2026-12-17 20:49:13 UTC -->

```

`xnm-ssl: get-configuration`:

```
after login: 380 bytes; channel closed: false; waited 0s; elements: rpc-reply, configuration, system, host-name


<!-- No zombies were killed during the creation of this user interface -->
<!-- user remote, class j-p49-remote -->
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos">
<configuration junos:changed-seconds="1797540552" junos:changed-localtime="2026-12-17 20:49:12 UTC">
    <system>
        <host-name>srx1</host-name>
    </system>
</configuration>
… (2 more lines)
```

`xnm-ssl: login`:

```
<rpc-reply xmlns:junos="http://xml.juniper.net/junos/21.4R0/junos">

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
Dec 17 20:46:16.626242 authd process starting, pid 30571 mode 2
Dec 17 20:46:16.626281 <LONG>
Dec 17 20:46:16.626287 enter <LONG>
Dec 17 20:46:16.626291 radius-server-name config init successful
Dec 17 20:46:16.626572 <LONG>: result=SUCCESS
Dec 17 20:46:16.626575 created authd_radius_module
Dec 17 20:46:16.626579 LDAP:AUTH: create LDAP module
Dec 17 20:46:16.626581 LDAP:CONFIG: result=SUCCESS
Dec 17 20:46:16.626583 Local : enter <LONG>
Dec 17 20:46:16.626585 Local : start <LONG>
Dec 17 20:46:16.626587 Local : created authd local module
Dec 17 20:46:16.626589 SECURID:AUTH: create ACE module
Dec 17 20:46:16.626602 Entering AceInitializeEx()
Dec 17 20:46:16.765950 Leaving AceInitializeEx()
Dec 17 20:46:16.766070 Framework : enter authd_state_timer_init
Dec 17 20:46:16.766420 authd_config_read: old seq 0 and new one 33
Dec 17 20:46:16.767270  Termintate-code: no configuration
Dec 17 20:46:16.767295 host-name changed in system config
Dec 17 20:46:16.767316 Extensible Services mode turned OFF
Dec 17 20:46:16.767338 DTCP Only CLI is OFF
Dec 17 20:46:16.767342 Radius flow-tap policy name is cleared
Dec 17 20:46:16.767623  <LONG>: no configuration
Dec 17 20:46:16.767627 <LONG>: action 0
Dec 17 20:46:16.767886 AaaService::configRead
Dec 17 20:46:16.767896 AaaService::configReadAccess
Dec 17 20:46:16.767952 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:46:16.767955 AaaService::RoutingContextConfig::ctor
Dec 17 20:46:16.767958 AaaService::RoutingContextConfig::ctor
Dec 17 20:46:16.767961 AaaService::RoutingContextConfig::ctor
Dec 17 20:46:16.767964 AaaService::RoutingContextConfig::ctor
Dec 17 20:46:16.767966 AaaService::RoutingContextConfig::ctor
Dec 17 20:46:16.767970 <LONG>: no tunnel-switch profiles configured
Dec 17 20:46:16.767973 configReadAaaOptions: no aaa options configured
Dec 17 20:46:16.767975 clearAllAaaOptionEntry
Dec 17 20:46:16.767979 AaaService::configReadAaaAttachment
Dec 17 20:46:16.767984 AaaService::configReadAaaAttachment: check 0
Dec 17 20:46:16.767987 <LONG>:5760: deleting vrf table
Dec 17 20:46:16.767994 RoutingContextConfig::ctor
Dec 17 20:46:16.767996 RoutingContextConfig::ctor
Dec 17 20:46:16.768012 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:46:16.768014 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:46:16.768122 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 20:46:16.768126 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 20:46:16.768129 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:46:16.768132  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:46:16.768135  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:46:16.768139 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:46:16.768146 RoutingContextConfig::ctor
Dec 17 20:46:16.768149 RoutingContextConfig::ctor
Dec 17 20:46:16.768165 <LONG>:5690 Added VRF to table default; 0
Dec 17 20:46:16.768171 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 20:46:16.768174 <LONG>::<LONG>: check 0
Dec 17 20:46:16.768176  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:46:16.768179 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:46:16.768185 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:46:16.768187 <LONG>: action 0
Dec 17 20:46:16.768194 <LONG>: empty auth_profile_tree
Dec 17 20:46:16.768196 <LONG>: no access profiles, clean up
Dec 17 20:46:16.768199 <LONG>
Dec 17 20:46:16.768205 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:46:16.768469 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:46:16.768472 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:46:16.768474 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:46:16.768476 <LONG>: check 0, retVal 1
Dec 17 20:46:16.768701 === Configuration load succeeded ===
Dec 17 20:46:16.775795 Framework : : SNMP Mib Tables init
Dec 17 20:46:16.780516 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:46:16.780533 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:46:16.780538 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:46:16.780541 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:46:16.780548 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:46:16.780558 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:46:16.780564 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:46:16.780566 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:46:16.780570 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:46:16.780576 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:46:16.780842 <LONG> opened
Dec 17 20:46:16.780844 Read persistent Address Reservations
Dec 17 20:46:16.780861 Startup: ISSU State is IDLE
Dec 17 20:46:16.780971 <LONG>: 0 server names garbage collected
Dec 17 20:46:16.783204 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:46:16.812124 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:46:16.812135 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:46:16.828427 S6a: recovery complete
Dec 17 20:46:16.828437 Enter <LONG>
Dec 17 20:46:16.828472 authd_unix_ipc_setup: ipc done sockfd is 57
Dec 17 20:46:16.828494 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:46:16.828520 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:46:16.828534 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:46:16.828545 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:46:16.828559 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:46:16.828572 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:46:16.828582 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:46:16.828594 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:46:16.828613 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:46:16.828625 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:46:16.828635 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:46:16.828648 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:46:16.828659 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:46:16.828671 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:46:16.828699 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:46:16.828715 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 59
Dec 17 20:46:16.839156 ### GRES: done:
Dec 17 20:46:18.141602 authd_serv_listen: Got a new client tcp = no
Dec 17 20:46:18.141637 authd_serv_conn_new: accepted a new connection
Dec 17 20:46:18.142466 fresh message conn=0x0x73e2000
Dec 17 20:46:18.142469 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 20:46:18.142486 Process/Dispatch Client Message
Dec 17 20:46:18.142488 New Process/Dispatch Client Message
Dec 17 20:46:18.142501 <LONG>: num_of_tlvs:1
Dec 17 20:46:18.142504 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 20:46:18.142515 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 62, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 20:46:18.142527 <LONG> tunnel support false
Dec 17 20:46:18.142529 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 20:46:18.142802 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 20:46:18.142805 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 20:46:18.142816 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 20:46:11  srx1 kernel: ifstate client : authd closing down  Total dead ifstate clients : 1
Dec 17 20:46:11  srx1 kernel: Cleanup of dead ifstate client: authd done  Total dead ifstate client : 0
Dec 17 20:46:16  srx1 authd[30571]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:46:16  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 20:46:16  srx1 authd[30571]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:46:16  srx1 authd[30571]: Startup: ISSU State is IDLE
Dec 17 20:46:16  srx1 authd[30571]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:46:25  srx1 mgd[30121]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=27 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match rest:

filter drops: facility=5 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice01 (syslog tag and login name only):
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_DBASE_LOGOUT_EVENT (harness)
mgd: UI_LOAD_EVENT (harness)

```

#### rest W

```
Dec 17 20:46:37 srx1 clear-log[31127]: logfile cleared
Dec 17 20:46:44.570290 authd process starting, pid 31567 mode 2
Dec 17 20:46:44.570326 <LONG>
Dec 17 20:46:44.570331 enter <LONG>
Dec 17 20:46:44.570335 radius-server-name config init successful
Dec 17 20:46:44.570337 <LONG>: result=SUCCESS
Dec 17 20:46:44.570339 created authd_radius_module
Dec 17 20:46:44.570343 LDAP:AUTH: create LDAP module
Dec 17 20:46:44.570345 LDAP:CONFIG: result=SUCCESS
Dec 17 20:46:44.570347 Local : enter <LONG>
Dec 17 20:46:44.570349 Local : start <LONG>
Dec 17 20:46:44.570351 Local : created authd local module
Dec 17 20:46:44.570353 SECURID:AUTH: create ACE module
Dec 17 20:46:44.570360 Entering AceInitializeEx()
Dec 17 20:46:44.780827 Leaving AceInitializeEx()
Dec 17 20:46:44.780924 Framework : enter authd_state_timer_init
Dec 17 20:46:44.781564 authd_config_read: old seq 0 and new one 35
Dec 17 20:46:44.781708  Termintate-code: no configuration
Dec 17 20:46:44.781752 host-name changed in system config
Dec 17 20:46:44.781776 Extensible Services mode turned OFF
Dec 17 20:46:44.781815 DTCP Only CLI is OFF
Dec 17 20:46:44.781824 Radius flow-tap policy name is cleared
Dec 17 20:46:44.781832  <LONG>: no configuration
Dec 17 20:46:44.781837 <LONG>: action 0
Dec 17 20:46:44.781842 AaaService::configRead
Dec 17 20:46:44.781855 AaaService::configReadAccess
Dec 17 20:46:44.781938 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:46:44.781945 AaaService::RoutingContextConfig::ctor
Dec 17 20:46:44.781952 AaaService::RoutingContextConfig::ctor
Dec 17 20:46:44.781959 AaaService::RoutingContextConfig::ctor
Dec 17 20:46:44.782087 AaaService::RoutingContextConfig::ctor
Dec 17 20:46:44.782095 AaaService::RoutingContextConfig::ctor
Dec 17 20:46:44.782103 <LONG>: no tunnel-switch profiles configured
Dec 17 20:46:44.782110 configReadAaaOptions: no aaa options configured
Dec 17 20:46:44.782118 clearAllAaaOptionEntry
Dec 17 20:46:44.782123 AaaService::configReadAaaAttachment
Dec 17 20:46:44.782133 AaaService::configReadAaaAttachment: check 0
Dec 17 20:46:44.782139 <LONG>:5760: deleting vrf table
Dec 17 20:46:44.782152 RoutingContextConfig::ctor
Dec 17 20:46:44.782159 RoutingContextConfig::ctor
Dec 17 20:46:44.782186 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:46:44.782189 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:46:44.782288 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 20:46:44.782292 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 20:46:44.782294 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:46:44.782298  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:46:44.782301  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:46:44.782304 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:46:44.782310 RoutingContextConfig::ctor
Dec 17 20:46:44.782313 RoutingContextConfig::ctor
Dec 17 20:46:44.782329 <LONG>:5690 Added VRF to table default; 0
Dec 17 20:46:44.782335 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 20:46:44.782338 <LONG>::<LONG>: check 0
Dec 17 20:46:44.782340  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:46:44.782343 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:46:44.782349 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:46:44.782352 <LONG>: action 0
Dec 17 20:46:44.782359 <LONG>: empty auth_profile_tree
Dec 17 20:46:44.782360 <LONG>: no access profiles, clean up
Dec 17 20:46:44.782363 <LONG>
Dec 17 20:46:44.782368 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:46:44.782375 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:46:44.782377 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:46:44.782379 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:46:44.782381 <LONG>: check 0, retVal 1
Dec 17 20:46:44.782587 === Configuration load succeeded ===
Dec 17 20:46:44.787596 Framework : : SNMP Mib Tables init
Dec 17 20:46:44.789360 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:46:44.789376 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:46:44.789381 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:46:44.789384 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:46:44.789390 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:46:44.789401 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:46:44.789407 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:46:44.789409 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:46:44.789413 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:46:44.789419 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:46:44.789652 <LONG> opened
Dec 17 20:46:44.789654 Read persistent Address Reservations
Dec 17 20:46:44.789670 Startup: ISSU State is IDLE
Dec 17 20:46:44.789757 <LONG>: 0 server names garbage collected
Dec 17 20:46:44.789988 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:46:44.821748 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:46:44.821756 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:46:44.828196 S6a: recovery complete
Dec 17 20:46:44.828206 Enter <LONG>
Dec 17 20:46:44.828242 authd_unix_ipc_setup: ipc done sockfd is 58
Dec 17 20:46:44.828261 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:46:44.828276 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:46:44.828288 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:46:44.828299 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:46:44.828310 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:46:44.828323 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:46:44.828333 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:46:44.828343 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:46:44.828354 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:46:44.828365 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:46:44.828375 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:46:44.828386 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:46:44.828396 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:46:44.828406 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:46:44.828444 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:46:44.828460 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 60
Dec 17 20:46:44.839058 ### GRES: done:
Dec 17 20:46:48.920356 authd_serv_listen: Got a new client tcp = no
Dec 17 20:46:48.920413 authd_serv_conn_new: accepted a new connection
Dec 17 20:46:48.920491 fresh message conn=0x0x73e2000
Dec 17 20:46:48.920497 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 20:46:48.920617 Process/Dispatch Client Message
Dec 17 20:46:48.920624 New Process/Dispatch Client Message
Dec 17 20:46:48.920644 <LONG>: num_of_tlvs:1
Dec 17 20:46:48.920650 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 20:46:48.920663 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 63, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 20:46:48.920675 <LONG> tunnel support false
Dec 17 20:46:48.920680 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 20:46:48.920705 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 20:46:48.920710 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 20:46:48.920734 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 20:46:44  srx1 authd[31567]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:46:44  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 20:46:44  srx1 authd[31567]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:46:44  srx1 authd[31567]: Startup: ISSU State is IDLE
Dec 17 20:46:44  srx1 authd[31567]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:46:53  srx1 mgd[31122]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=24 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match rest:

filter drops: facility=5 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice02 (syslog tag and login name only):
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_DBASE_LOGOUT_EVENT (harness)
mgd: UI_LOAD_EVENT (harness)

```

#### xnm-clear-text C

```
Dec 17 20:47:42 srx1 clear-log[33525]: logfile cleared
Dec 17 20:47:44.705286 authd process starting, pid 33965 mode 2
Dec 17 20:47:44.705321 <LONG>
Dec 17 20:47:44.705326 enter <LONG>
Dec 17 20:47:44.705329 radius-server-name config init successful
Dec 17 20:47:44.705332 <LONG>: result=SUCCESS
Dec 17 20:47:44.705334 created authd_radius_module
Dec 17 20:47:44.705336 LDAP:AUTH: create LDAP module
Dec 17 20:47:44.705339 LDAP:CONFIG: result=SUCCESS
Dec 17 20:47:44.705341 Local : enter <LONG>
Dec 17 20:47:44.705343 Local : start <LONG>
Dec 17 20:47:44.705345 Local : created authd local module
Dec 17 20:47:44.705347 SECURID:AUTH: create ACE module
Dec 17 20:47:44.705353 Entering AceInitializeEx()
Dec 17 20:47:49.780316 authd process starting, pid 33976 mode 2
Dec 17 20:47:49.780355 <LONG>
Dec 17 20:47:49.780361 enter <LONG>
Dec 17 20:47:49.780365 radius-server-name config init successful
Dec 17 20:47:49.780371 <LONG>: result=SUCCESS
Dec 17 20:47:49.780374 created authd_radius_module
Dec 17 20:47:49.780377 LDAP:AUTH: create LDAP module
Dec 17 20:47:49.780379 LDAP:CONFIG: result=SUCCESS
Dec 17 20:47:49.780381 Local : enter <LONG>
Dec 17 20:47:49.780383 Local : start <LONG>
Dec 17 20:47:49.780385 Local : created authd local module
Dec 17 20:47:49.780387 SECURID:AUTH: create ACE module
Dec 17 20:47:49.780394 Entering AceInitializeEx()
Dec 17 20:47:49.947471 Leaving AceInitializeEx()
Dec 17 20:47:49.947671 Framework : enter authd_state_timer_init
Dec 17 20:47:49.948421 authd_config_read: old seq 0 and new one 37
Dec 17 20:47:49.948578  Termintate-code: no configuration
Dec 17 20:47:49.948613 host-name changed in system config
Dec 17 20:47:49.948637 Extensible Services mode turned OFF
Dec 17 20:47:49.948674 DTCP Only CLI is OFF
Dec 17 20:47:49.948682 Radius flow-tap policy name is cleared
Dec 17 20:47:49.948690  <LONG>: no configuration
Dec 17 20:47:49.948699 <LONG>: action 0
Dec 17 20:47:49.948704 AaaService::configRead
Dec 17 20:47:49.948716 AaaService::configReadAccess
Dec 17 20:47:49.948800 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:47:49.948806 AaaService::RoutingContextConfig::ctor
Dec 17 20:47:49.948813 AaaService::RoutingContextConfig::ctor
Dec 17 20:47:49.948820 AaaService::RoutingContextConfig::ctor
Dec 17 20:47:49.948828 AaaService::RoutingContextConfig::ctor
Dec 17 20:47:49.948834 AaaService::RoutingContextConfig::ctor
Dec 17 20:47:49.948839 <LONG>: no tunnel-switch profiles configured
Dec 17 20:47:49.948841 configReadAaaOptions: no aaa options configured
Dec 17 20:47:49.948844 clearAllAaaOptionEntry
Dec 17 20:47:49.948846 AaaService::configReadAaaAttachment
Dec 17 20:47:49.948850 AaaService::configReadAaaAttachment: check 0
Dec 17 20:47:49.948853 <LONG>:5760: deleting vrf table
Dec 17 20:47:49.948860 RoutingContextConfig::ctor
Dec 17 20:47:49.948863 RoutingContextConfig::ctor
Dec 17 20:47:49.948877 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:47:49.948879 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:47:49.948979 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 20:47:49.948983 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 20:47:49.948986 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:47:49.948989  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:47:49.948992  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:47:49.948995 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:47:49.949003 RoutingContextConfig::ctor
Dec 17 20:47:49.949006 RoutingContextConfig::ctor
Dec 17 20:47:49.949021 <LONG>:5690 Added VRF to table default; 0
Dec 17 20:47:49.949027 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 20:47:49.949030 <LONG>::<LONG>: check 0
Dec 17 20:47:49.949032  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:47:49.949035 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:47:49.949041 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:47:49.949043 <LONG>: action 0
Dec 17 20:47:49.949049 <LONG>: empty auth_profile_tree
Dec 17 20:47:49.949051 <LONG>: no access profiles, clean up
Dec 17 20:47:49.949054 <LONG>
Dec 17 20:47:49.949060 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:47:49.949067 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:47:49.949069 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:47:49.949071 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:47:49.949073 <LONG>: check 0, retVal 1
Dec 17 20:47:49.949278 === Configuration load succeeded ===
Dec 17 20:47:49.956216 Framework : : SNMP Mib Tables init
Dec 17 20:47:49.958846 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:47:49.958864 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:47:49.958869 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:47:49.958871 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:47:49.958878 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:47:49.958891 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:47:49.958897 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:47:49.958899 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:47:49.958903 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:47:49.958910 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:47:49.959126 <LONG> opened
Dec 17 20:47:49.959129 Read persistent Address Reservations
Dec 17 20:47:49.959145 Startup: ISSU State is IDLE
Dec 17 20:47:49.959243 <LONG>: 0 server names garbage collected
Dec 17 20:47:49.959477 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:47:49.990073 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:47:49.990094 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:47:49.997675 S6a: recovery complete
Dec 17 20:47:49.997688 Enter <LONG>
Dec 17 20:47:49.997742 authd_unix_ipc_setup: ipc done sockfd is 57
Dec 17 20:47:49.997765 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:47:49.997781 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:47:49.997792 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:47:49.997803 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:47:49.997813 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:47:49.997828 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:47:49.997841 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:47:49.997852 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:47:49.997862 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:47:49.997873 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:47:49.997883 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:47:49.997894 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:47:49.997904 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:47:49.997914 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:47:49.997942 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:47:49.997957 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 59
Dec 17 20:47:50.009043 ### GRES: done:
Dec 17 20:47:51.873727 authd_serv_listen: Got a new client tcp = no
Dec 17 20:47:51.873784 authd_serv_conn_new: accepted a new connection
Dec 17 20:47:51.873854 fresh message conn=0x0x73e2000
Dec 17 20:47:51.873861 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 20:47:51.873889 Process/Dispatch Client Message
Dec 17 20:47:51.873895 New Process/Dispatch Client Message
Dec 17 20:47:51.873915 <LONG>: num_of_tlvs:1
Dec 17 20:47:51.873921 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 20:47:51.873926 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 62, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 20:47:51.873938 <LONG> tunnel support false
Dec 17 20:47:51.873945 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 20:47:51.873967 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 20:47:51.873972 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 20:47:51.873979 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 20:47:49  srx1 authd[33976]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:47:49  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 20:47:49  srx1 authd[33976]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:47:49  srx1 authd[33976]: Startup: ISSU State is IDLE
Dec 17 20:47:49  srx1 authd[33976]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:48:00  srx1 mgd[33523]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=31 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match xnm:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice03 (syslog tag and login name only):
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_DBASE_LOGOUT_EVENT (harness)
mgd: UI_LOAD_EVENT (harness)

```

#### xnm-clear-text W

```
Dec 17 20:48:06 srx1 clear-log[34489]: logfile cleared
Dec 17 20:48:13.975727 authd process starting, pid 34929 mode 2
Dec 17 20:48:13.975761 <LONG>
Dec 17 20:48:13.975766 enter <LONG>
Dec 17 20:48:13.975770 radius-server-name config init successful
Dec 17 20:48:13.975772 <LONG>: result=SUCCESS
Dec 17 20:48:13.975774 created authd_radius_module
Dec 17 20:48:13.975777 LDAP:AUTH: create LDAP module
Dec 17 20:48:13.975779 LDAP:CONFIG: result=SUCCESS
Dec 17 20:48:13.975781 Local : enter <LONG>
Dec 17 20:48:13.975784 Local : start <LONG>
Dec 17 20:48:13.975786 Local : created authd local module
Dec 17 20:48:13.975787 SECURID:AUTH: create ACE module
Dec 17 20:48:13.975794 Entering AceInitializeEx()
Dec 17 20:48:14.073826 Leaving AceInitializeEx()
Dec 17 20:48:14.073925 Framework : enter authd_state_timer_init
Dec 17 20:48:14.074259 authd_config_read: old seq 0 and new one 39
Dec 17 20:48:14.074498  Termintate-code: no configuration
Dec 17 20:48:14.074560 host-name changed in system config
Dec 17 20:48:14.074591 Extensible Services mode turned OFF
Dec 17 20:48:14.074625 DTCP Only CLI is OFF
Dec 17 20:48:14.074634 Radius flow-tap policy name is cleared
Dec 17 20:48:14.074643  <LONG>: no configuration
Dec 17 20:48:14.074647 <LONG>: action 0
Dec 17 20:48:14.074651 AaaService::configRead
Dec 17 20:48:14.074662 AaaService::configReadAccess
Dec 17 20:48:14.074742 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:48:14.074748 AaaService::RoutingContextConfig::ctor
Dec 17 20:48:14.074754 AaaService::RoutingContextConfig::ctor
Dec 17 20:48:14.074760 AaaService::RoutingContextConfig::ctor
Dec 17 20:48:14.074767 AaaService::RoutingContextConfig::ctor
Dec 17 20:48:14.074773 AaaService::RoutingContextConfig::ctor
Dec 17 20:48:14.074780 <LONG>: no tunnel-switch profiles configured
Dec 17 20:48:14.074785 configReadAaaOptions: no aaa options configured
Dec 17 20:48:14.074791 clearAllAaaOptionEntry
Dec 17 20:48:14.074796 AaaService::configReadAaaAttachment
Dec 17 20:48:14.074805 AaaService::configReadAaaAttachment: check 0
Dec 17 20:48:14.074811 <LONG>:5760: deleting vrf table
Dec 17 20:48:14.074822 RoutingContextConfig::ctor
Dec 17 20:48:14.074828 RoutingContextConfig::ctor
Dec 17 20:48:14.074853 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:48:14.074858 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:48:14.075019 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 20:48:14.075027 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 20:48:14.075033 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:48:14.075040  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:48:14.075046  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:48:14.075052 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:48:14.075066 RoutingContextConfig::ctor
Dec 17 20:48:14.075072 RoutingContextConfig::ctor
Dec 17 20:48:14.075106 <LONG>:5690 Added VRF to table default; 0
Dec 17 20:48:14.075117 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 20:48:14.075123 <LONG>::<LONG>: check 0
Dec 17 20:48:14.075128  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:48:14.075133 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:48:14.075145 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:48:14.075151 <LONG>: action 0
Dec 17 20:48:14.075163 <LONG>: empty auth_profile_tree
Dec 17 20:48:14.075167 <LONG>: no access profiles, clean up
Dec 17 20:48:14.075172 <LONG>
Dec 17 20:48:14.075183 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:48:14.075195 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:48:14.075200 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:48:14.075204 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:48:14.075208 <LONG>: check 0, retVal 1
Dec 17 20:48:14.075558 === Configuration load succeeded ===
Dec 17 20:48:14.080583 Framework : : SNMP Mib Tables init
Dec 17 20:48:14.082427 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:48:14.082444 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:48:14.082450 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:48:14.082453 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:48:14.082460 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:48:14.082470 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:48:14.082476 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:48:14.082478 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:48:14.082481 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:48:14.082488 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:48:14.082731 <LONG> opened
Dec 17 20:48:14.082734 Read persistent Address Reservations
Dec 17 20:48:14.082750 Startup: ISSU State is IDLE
Dec 17 20:48:14.082851 <LONG>: 0 server names garbage collected
Dec 17 20:48:14.083100 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:48:14.114580 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:48:14.114597 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:48:14.121493 S6a: recovery complete
Dec 17 20:48:14.121514 Enter <LONG>
Dec 17 20:48:14.121550 authd_unix_ipc_setup: ipc done sockfd is 58
Dec 17 20:48:14.121574 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:48:14.121588 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:48:14.121600 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:48:14.121612 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:48:14.121622 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:48:14.121639 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:48:14.121649 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:48:14.121660 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:48:14.121671 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:48:14.121682 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:48:14.121692 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:48:14.121703 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:48:14.121713 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:48:14.121723 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:48:14.121751 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:48:14.121765 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 60
Dec 17 20:48:14.132343 ### GRES: done:
Dec 17 20:48:14.411077 authd_serv_listen: Got a new client tcp = no
Dec 17 20:48:14.411125 authd_serv_conn_new: accepted a new connection
Dec 17 20:48:14.411193 fresh message conn=0x0x73e2000
Dec 17 20:48:14.411200 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 20:48:14.411225 Process/Dispatch Client Message
Dec 17 20:48:14.411233 New Process/Dispatch Client Message
Dec 17 20:48:14.411250 <LONG>: num_of_tlvs:1
Dec 17 20:48:14.411256 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 20:48:14.411268 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 62, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 20:48:14.411277 <LONG> tunnel support false
Dec 17 20:48:14.411282 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 20:48:14.411302 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 20:48:14.411307 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 20:48:14.411313 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 20:48:13  srx1 authd[34929]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:48:13  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 20:48:14  srx1 authd[34929]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:48:14  srx1 authd[34929]: Startup: ISSU State is IDLE
Dec 17 20:48:14  srx1 authd[34929]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:48:24  srx1 mgd[34484]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=28 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match xnm:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice04 (syslog tag and login name only):
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_DBASE_LOGOUT_EVENT (harness)
mgd: UI_LOAD_EVENT (harness)

```

#### xnm-ssl C

```
Dec 17 20:49:09 srx1 clear-log[36835]: logfile cleared
Dec 17 20:49:12.467026 authd process starting, pid 37278 mode 2
Dec 17 20:49:12.467061 <LONG>
Dec 17 20:49:12.467065 enter <LONG>
Dec 17 20:49:12.467069 radius-server-name config init successful
Dec 17 20:49:12.467072 <LONG>: result=SUCCESS
Dec 17 20:49:12.467074 created authd_radius_module
Dec 17 20:49:12.467077 LDAP:AUTH: create LDAP module
Dec 17 20:49:12.467079 LDAP:CONFIG: result=SUCCESS
Dec 17 20:49:12.467081 Local : enter <LONG>
Dec 17 20:49:12.467083 Local : start <LONG>
Dec 17 20:49:12.467085 Local : created authd local module
Dec 17 20:49:12.467088 SECURID:AUTH: create ACE module
Dec 17 20:49:12.467094 Entering AceInitializeEx()
Dec 17 20:49:17.597703 authd process starting, pid 37289 mode 2
Dec 17 20:49:17.597744 <LONG>
Dec 17 20:49:17.597750 enter <LONG>
Dec 17 20:49:17.597754 radius-server-name config init successful
Dec 17 20:49:17.597761 <LONG>: result=SUCCESS
Dec 17 20:49:17.597763 created authd_radius_module
Dec 17 20:49:17.597767 LDAP:AUTH: create LDAP module
Dec 17 20:49:17.597769 LDAP:CONFIG: result=SUCCESS
Dec 17 20:49:17.597772 Local : enter <LONG>
Dec 17 20:49:17.597774 Local : start <LONG>
Dec 17 20:49:17.597776 Local : created authd local module
Dec 17 20:49:17.597778 SECURID:AUTH: create ACE module
Dec 17 20:49:17.597785 Entering AceInitializeEx()
Dec 17 20:49:17.691442 Leaving AceInitializeEx()
Dec 17 20:49:17.691572 Framework : enter authd_state_timer_init
Dec 17 20:49:17.692084 authd_config_read: old seq 0 and new one 41
Dec 17 20:49:17.692214  Termintate-code: no configuration
Dec 17 20:49:17.692249 host-name changed in system config
Dec 17 20:49:17.692272 Extensible Services mode turned OFF
Dec 17 20:49:17.692308 DTCP Only CLI is OFF
Dec 17 20:49:17.692316 Radius flow-tap policy name is cleared
Dec 17 20:49:17.692324  <LONG>: no configuration
Dec 17 20:49:17.692332 <LONG>: action 0
Dec 17 20:49:17.692337 AaaService::configRead
Dec 17 20:49:17.692349 AaaService::configReadAccess
Dec 17 20:49:17.692428 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:49:17.692434 AaaService::RoutingContextConfig::ctor
Dec 17 20:49:17.692441 AaaService::RoutingContextConfig::ctor
Dec 17 20:49:17.692447 AaaService::RoutingContextConfig::ctor
Dec 17 20:49:17.692454 AaaService::RoutingContextConfig::ctor
Dec 17 20:49:17.692460 AaaService::RoutingContextConfig::ctor
Dec 17 20:49:17.692468 <LONG>: no tunnel-switch profiles configured
Dec 17 20:49:17.692474 configReadAaaOptions: no aaa options configured
Dec 17 20:49:17.692479 clearAllAaaOptionEntry
Dec 17 20:49:17.692484 AaaService::configReadAaaAttachment
Dec 17 20:49:17.692521 AaaService::configReadAaaAttachment: check 0
Dec 17 20:49:17.692527 <LONG>:5760: deleting vrf table
Dec 17 20:49:17.692542 RoutingContextConfig::ctor
Dec 17 20:49:17.692548 RoutingContextConfig::ctor
Dec 17 20:49:17.692574 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:49:17.692580 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:49:17.692756 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 20:49:17.692765 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 20:49:17.692771 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:49:17.692779  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:49:17.692784  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:49:17.692791 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:49:17.692807 RoutingContextConfig::ctor
Dec 17 20:49:17.692814 RoutingContextConfig::ctor
Dec 17 20:49:17.692849 <LONG>:5690 Added VRF to table default; 0
Dec 17 20:49:17.692861 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 20:49:17.692867 <LONG>::<LONG>: check 0
Dec 17 20:49:17.692872  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:49:17.692877 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:49:17.692890 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:49:17.692895 <LONG>: action 0
Dec 17 20:49:17.692907 <LONG>: empty auth_profile_tree
Dec 17 20:49:17.692912 <LONG>: no access profiles, clean up
Dec 17 20:49:17.692918 <LONG>
Dec 17 20:49:17.692928 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:49:17.692935 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:49:17.692938 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:49:17.692940 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:49:17.692942 <LONG>: check 0, retVal 1
Dec 17 20:49:17.693151 === Configuration load succeeded ===
Dec 17 20:49:17.698138 Framework : : SNMP Mib Tables init
Dec 17 20:49:17.700106 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:49:17.700126 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:49:17.700131 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:49:17.700134 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:49:17.700140 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:49:17.700153 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:49:17.700159 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:49:17.700161 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:49:17.700165 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:49:17.700174 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:49:17.700410 <LONG> opened
Dec 17 20:49:17.700413 Read persistent Address Reservations
Dec 17 20:49:17.700431 Startup: ISSU State is IDLE
Dec 17 20:49:17.700551 <LONG>: 0 server names garbage collected
Dec 17 20:49:17.700845 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:49:17.731163 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:49:17.731172 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:49:17.738763 S6a: recovery complete
Dec 17 20:49:17.738773 Enter <LONG>
Dec 17 20:49:17.738813 authd_unix_ipc_setup: ipc done sockfd is 57
Dec 17 20:49:17.738833 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:49:17.738848 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:49:17.738859 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:49:17.738869 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:49:17.738880 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:49:17.738894 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:49:17.738907 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:49:17.738917 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:49:17.738928 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:49:17.738939 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:49:17.738949 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:49:17.738961 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:49:17.738971 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:49:17.738981 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:49:17.739007 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:49:17.739021 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 59
Dec 17 20:49:17.749688 ### GRES: done:
Dec 17 20:49:18.654304 authd_serv_listen: Got a new client tcp = no
Dec 17 20:49:18.654367 authd_serv_conn_new: accepted a new connection
Dec 17 20:49:18.654446 fresh message conn=0x0x73e2000
Dec 17 20:49:18.654454 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 20:49:18.654482 Process/Dispatch Client Message
Dec 17 20:49:18.654488 New Process/Dispatch Client Message
Dec 17 20:49:18.654527 <LONG>: num_of_tlvs:1
Dec 17 20:49:18.654534 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 20:49:18.654541 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 62, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 20:49:18.654553 <LONG> tunnel support false
Dec 17 20:49:18.654560 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 20:49:18.654582 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 20:49:18.654588 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 20:49:18.654594 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 20:49:17  srx1 authd[37289]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:49:17  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 20:49:17  srx1 authd[37289]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:49:17  srx1 authd[37289]: Startup: ISSU State is IDLE
Dec 17 20:49:17  srx1 authd[37289]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:49:29  srx1 mgd[36833]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=31 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match xnm:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice05 (syslog tag and login name only):
mgd: UI_DBASE_LOGOUT_EVENT (harness)
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_LOAD_EVENT (harness)

```

#### xnm-ssl W

```
Dec 17 20:49:36 srx1 clear-log[37807]: logfile cleared
Dec 17 20:49:44.076334 authd process starting, pid 38247 mode 2
Dec 17 20:49:44.076384 <LONG>
Dec 17 20:49:44.076390 enter <LONG>
Dec 17 20:49:44.076394 radius-server-name config init successful
Dec 17 20:49:44.076397 <LONG>: result=SUCCESS
Dec 17 20:49:44.076399 created authd_radius_module
Dec 17 20:49:44.076403 LDAP:AUTH: create LDAP module
Dec 17 20:49:44.076406 LDAP:CONFIG: result=SUCCESS
Dec 17 20:49:44.076408 Local : enter <LONG>
Dec 17 20:49:44.076410 Local : start <LONG>
Dec 17 20:49:44.076412 Local : created authd local module
Dec 17 20:49:44.076414 SECURID:AUTH: create ACE module
Dec 17 20:49:44.076423 Entering AceInitializeEx()
Dec 17 20:49:44.170729 Leaving AceInitializeEx()
Dec 17 20:49:44.170924 Framework : enter authd_state_timer_init
Dec 17 20:49:44.171459 authd_config_read: old seq 0 and new one 43
Dec 17 20:49:44.171557  Termintate-code: no configuration
Dec 17 20:49:44.171585 host-name changed in system config
Dec 17 20:49:44.171598 Extensible Services mode turned OFF
Dec 17 20:49:44.171619 DTCP Only CLI is OFF
Dec 17 20:49:44.171623 Radius flow-tap policy name is cleared
Dec 17 20:49:44.171626  <LONG>: no configuration
Dec 17 20:49:44.171628 <LONG>: action 0
Dec 17 20:49:44.171630 AaaService::configRead
Dec 17 20:49:44.171636 AaaService::configReadAccess
Dec 17 20:49:44.171685 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:49:44.171689 AaaService::RoutingContextConfig::ctor
Dec 17 20:49:44.171692 AaaService::RoutingContextConfig::ctor
Dec 17 20:49:44.171697 AaaService::RoutingContextConfig::ctor
Dec 17 20:49:44.171705 AaaService::RoutingContextConfig::ctor
Dec 17 20:49:44.171716 AaaService::RoutingContextConfig::ctor
Dec 17 20:49:44.171724 <LONG>: no tunnel-switch profiles configured
Dec 17 20:49:44.171730 configReadAaaOptions: no aaa options configured
Dec 17 20:49:44.171736 clearAllAaaOptionEntry
Dec 17 20:49:44.171741 AaaService::configReadAaaAttachment
Dec 17 20:49:44.171751 AaaService::configReadAaaAttachment: check 0
Dec 17 20:49:44.171757 <LONG>:5760: deleting vrf table
Dec 17 20:49:44.171770 RoutingContextConfig::ctor
Dec 17 20:49:44.171777 RoutingContextConfig::ctor
Dec 17 20:49:44.171804 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:49:44.171810 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:49:44.171988 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 20:49:44.171997 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 20:49:44.172003 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:49:44.172011  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:49:44.172018  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:49:44.172025 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:49:44.172039 RoutingContextConfig::ctor
Dec 17 20:49:44.172047 RoutingContextConfig::ctor
Dec 17 20:49:44.172098 <LONG>:5690 Added VRF to table default; 0
Dec 17 20:49:44.172111 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 20:49:44.172118 <LONG>::<LONG>: check 0
Dec 17 20:49:44.172123  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:49:44.172130 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:49:44.172144 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:49:44.172150 <LONG>: action 0
Dec 17 20:49:44.172164 <LONG>: empty auth_profile_tree
Dec 17 20:49:44.172169 <LONG>: no access profiles, clean up
Dec 17 20:49:44.172174 <LONG>
Dec 17 20:49:44.172186 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:49:44.172199 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:49:44.172206 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:49:44.172210 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:49:44.172215 <LONG>: check 0, retVal 1
Dec 17 20:49:44.172745 === Configuration load succeeded ===
Dec 17 20:49:44.177749 Framework : : SNMP Mib Tables init
Dec 17 20:49:44.179636 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:49:44.179652 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:49:44.179658 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:49:44.179661 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:49:44.179667 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:49:44.179677 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:49:44.179683 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:49:44.179685 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:49:44.179689 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:49:44.179695 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:49:44.179918 <LONG> opened
Dec 17 20:49:44.179921 Read persistent Address Reservations
Dec 17 20:49:44.179940 Startup: ISSU State is IDLE
Dec 17 20:49:44.180029 <LONG>: 0 server names garbage collected
Dec 17 20:49:44.180333 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:49:44.211154 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:49:44.211175 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:49:44.218601 S6a: recovery complete
Dec 17 20:49:44.218613 Enter <LONG>
Dec 17 20:49:44.218655 authd_unix_ipc_setup: ipc done sockfd is 58
Dec 17 20:49:44.218676 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:49:44.218692 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:49:44.218704 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:49:44.218716 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:49:44.218727 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:49:44.218741 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:49:44.218753 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:49:44.218764 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:49:44.218775 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:49:44.218786 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:49:44.218797 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:49:44.218808 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:49:44.218819 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:49:44.218829 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:49:44.218857 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:49:44.218872 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 60
Dec 17 20:49:44.229472 ### GRES: done:
Dec 17 20:49:44.528574 authd_serv_listen: Got a new client tcp = no
Dec 17 20:49:44.528600 authd_serv_conn_new: accepted a new connection
Dec 17 20:49:44.528845 fresh message conn=0x0x73e2000
Dec 17 20:49:44.528848 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 20:49:44.528864 Process/Dispatch Client Message
Dec 17 20:49:44.528867 New Process/Dispatch Client Message
Dec 17 20:49:44.528879 <LONG>: num_of_tlvs:1
Dec 17 20:49:44.528882 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 20:49:44.528890 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 62, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 20:49:44.528895 <LONG> tunnel support false
Dec 17 20:49:44.528897 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 20:49:44.528907 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 20:49:44.528910 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 20:49:44.528912 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 20:49:44  srx1 authd[38247]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:49:44  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 20:49:44  srx1 authd[38247]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:49:44  srx1 authd[38247]: Startup: ISSU State is IDLE
Dec 17 20:49:44  srx1 authd[38247]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:49:55  srx1 mgd[37802]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=28 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match xnm:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0

device tags for alice06 (syslog tag and login name only):
mgd: UI_DBASE_LOGOUT_EVENT (harness)
mgd: UI_DBASE_LOGIN_EVENT (harness)
mgd: UI_COMMIT (harness)
mgd: UI_LOAD_EVENT (harness)

```

#### outbound-ssh C

```
Dec 17 20:52:35 srx1 clear-log[41045]: logfile cleared
Dec 17 20:52:38.002719 authd process starting, pid 41488 mode 2
Dec 17 20:52:38.002753 <LONG>
Dec 17 20:52:38.002758 enter <LONG>
Dec 17 20:52:38.002762 radius-server-name config init successful
Dec 17 20:52:38.002764 <LONG>: result=SUCCESS
Dec 17 20:52:38.002766 created authd_radius_module
Dec 17 20:52:38.002770 LDAP:AUTH: create LDAP module
Dec 17 20:52:38.002772 LDAP:CONFIG: result=SUCCESS
Dec 17 20:52:38.002774 Local : enter <LONG>
Dec 17 20:52:38.002776 Local : start <LONG>
Dec 17 20:52:38.002778 Local : created authd local module
Dec 17 20:52:38.002780 SECURID:AUTH: create ACE module
Dec 17 20:52:38.002787 Entering AceInitializeEx()
Dec 17 20:52:43.139542 authd process starting, pid 41500 mode 2
Dec 17 20:52:43.139576 <LONG>
Dec 17 20:52:43.139581 enter <LONG>
Dec 17 20:52:43.139585 radius-server-name config init successful
Dec 17 20:52:43.139592 <LONG>: result=SUCCESS
Dec 17 20:52:43.139594 created authd_radius_module
Dec 17 20:52:43.139597 LDAP:AUTH: create LDAP module
Dec 17 20:52:43.139600 LDAP:CONFIG: result=SUCCESS
Dec 17 20:52:43.139602 Local : enter <LONG>
Dec 17 20:52:43.139604 Local : start <LONG>
Dec 17 20:52:43.139605 Local : created authd local module
Dec 17 20:52:43.139607 SECURID:AUTH: create ACE module
Dec 17 20:52:43.139614 Entering AceInitializeEx()
Dec 17 20:52:43.231118 Leaving AceInitializeEx()
Dec 17 20:52:43.231228 Framework : enter authd_state_timer_init
Dec 17 20:52:43.231568 authd_config_read: old seq 0 and new one 45
Dec 17 20:52:43.231649  Termintate-code: no configuration
Dec 17 20:52:43.231670 host-name changed in system config
Dec 17 20:52:43.231683 Extensible Services mode turned OFF
Dec 17 20:52:43.231704 DTCP Only CLI is OFF
Dec 17 20:52:43.231708 Radius flow-tap policy name is cleared
Dec 17 20:52:43.231712  <LONG>: no configuration
Dec 17 20:52:43.231717 <LONG>: action 0
Dec 17 20:52:43.231719 AaaService::configRead
Dec 17 20:52:43.231724 AaaService::configReadAccess
Dec 17 20:52:43.231772 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:52:43.231776 AaaService::RoutingContextConfig::ctor
Dec 17 20:52:43.231779 AaaService::RoutingContextConfig::ctor
Dec 17 20:52:43.231781 AaaService::RoutingContextConfig::ctor
Dec 17 20:52:43.231784 AaaService::RoutingContextConfig::ctor
Dec 17 20:52:43.231787 AaaService::RoutingContextConfig::ctor
Dec 17 20:52:43.231790 <LONG>: no tunnel-switch profiles configured
Dec 17 20:52:43.231793 configReadAaaOptions: no aaa options configured
Dec 17 20:52:43.231795 clearAllAaaOptionEntry
Dec 17 20:52:43.231797 AaaService::configReadAaaAttachment
Dec 17 20:52:43.231803 AaaService::configReadAaaAttachment: check 0
Dec 17 20:52:43.231805 <LONG>:5760: deleting vrf table
Dec 17 20:52:43.231812 RoutingContextConfig::ctor
Dec 17 20:52:43.231815 RoutingContextConfig::ctor
Dec 17 20:52:43.231829 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:52:43.231831 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:52:43.231930 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 20:52:43.231934 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 20:52:43.231937 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:52:43.231941  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:52:43.231943  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:52:43.231946 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:52:43.231954 RoutingContextConfig::ctor
Dec 17 20:52:43.231957 RoutingContextConfig::ctor
Dec 17 20:52:43.231973 <LONG>:5690 Added VRF to table default; 0
Dec 17 20:52:43.231979 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 20:52:43.231982 <LONG>::<LONG>: check 0
Dec 17 20:52:43.231984  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:52:43.231987 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:52:43.231993 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:52:43.231995 <LONG>: action 0
Dec 17 20:52:43.232002 <LONG>: empty auth_profile_tree
Dec 17 20:52:43.232003 <LONG>: no access profiles, clean up
Dec 17 20:52:43.232006 <LONG>
Dec 17 20:52:43.232013 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:52:43.232019 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:52:43.232022 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:52:43.232024 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:52:43.232026 <LONG>: check 0, retVal 1
Dec 17 20:52:43.232230 === Configuration load succeeded ===
Dec 17 20:52:43.237226 Framework : : SNMP Mib Tables init
Dec 17 20:52:43.239139 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:52:43.239155 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:52:43.239160 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:52:43.239209 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:52:43.239216 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:52:43.239228 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:52:43.239234 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:52:43.239236 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:52:43.239240 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:52:43.239246 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:52:43.239470 <LONG> opened
Dec 17 20:52:43.239472 Read persistent Address Reservations
Dec 17 20:52:43.239522 Startup: ISSU State is IDLE
Dec 17 20:52:43.239631 <LONG>: 0 server names garbage collected
Dec 17 20:52:43.239872 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:52:43.270259 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:52:43.270275 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:52:43.278011 S6a: recovery complete
Dec 17 20:52:43.278021 Enter <LONG>
Dec 17 20:52:43.278056 authd_unix_ipc_setup: ipc done sockfd is 57
Dec 17 20:52:43.278075 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:52:43.278095 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:52:43.278105 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:52:43.278115 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:52:43.278124 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:52:43.278138 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:52:43.278150 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:52:43.278161 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:52:43.278171 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:52:43.278182 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:52:43.278192 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:52:43.278203 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:52:43.278213 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:52:43.278223 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:52:43.278248 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:52:43.278261 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 59
Dec 17 20:52:43.288507 ### GRES: done:
Dec 17 20:52:46.037757 authd_serv_listen: Got a new client tcp = no
Dec 17 20:52:46.037815 authd_serv_conn_new: accepted a new connection
Dec 17 20:52:46.037993 fresh message conn=0x0x73e2000
Dec 17 20:52:46.037998 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 20:52:46.038022 Process/Dispatch Client Message
Dec 17 20:52:46.038026 New Process/Dispatch Client Message
Dec 17 20:52:46.038044 <LONG>: num_of_tlvs:1
Dec 17 20:52:46.038048 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 20:52:46.038053 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 62, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 20:52:46.038062 <LONG> tunnel support false
Dec 17 20:52:46.038067 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 20:52:46.038084 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 20:52:46.038087 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 20:52:46.038092 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 20:52:43  srx1 authd[41500]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:52:43  srx1 authd[41500]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:52:43  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 20:52:43  srx1 authd[41500]: Startup: ISSU State is IDLE
Dec 17 20:52:43  srx1 authd[41500]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:52:55  srx1 mgd[41043]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=27 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match outbound:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match sshd:

filter drops: facility=9 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0


```

#### outbound-ssh W

```
Dec 17 20:53:05 srx1 clear-log[42014]: logfile cleared
Dec 17 20:53:12.402565 authd process starting, pid 42457 mode 2
Dec 17 20:53:12.402603 <LONG>
Dec 17 20:53:12.402608 enter <LONG>
Dec 17 20:53:12.402612 radius-server-name config init successful
Dec 17 20:53:12.402614 <LONG>: result=SUCCESS
Dec 17 20:53:12.402616 created authd_radius_module
Dec 17 20:53:12.402620 LDAP:AUTH: create LDAP module
Dec 17 20:53:12.402622 LDAP:CONFIG: result=SUCCESS
Dec 17 20:53:12.402624 Local : enter <LONG>
Dec 17 20:53:12.402626 Local : start <LONG>
Dec 17 20:53:12.402628 Local : created authd local module
Dec 17 20:53:12.402630 SECURID:AUTH: create ACE module
Dec 17 20:53:12.402637 Entering AceInitializeEx()
Dec 17 20:53:12.494232 Leaving AceInitializeEx()
Dec 17 20:53:12.494338 Framework : enter authd_state_timer_init
Dec 17 20:53:12.494687 authd_config_read: old seq 0 and new one 47
Dec 17 20:53:12.494768  Termintate-code: no configuration
Dec 17 20:53:12.494795 host-name changed in system config
Dec 17 20:53:12.494808 Extensible Services mode turned OFF
Dec 17 20:53:12.494829 DTCP Only CLI is OFF
Dec 17 20:53:12.494833 Radius flow-tap policy name is cleared
Dec 17 20:53:12.494837  <LONG>: no configuration
Dec 17 20:53:12.494839 <LONG>: action 0
Dec 17 20:53:12.494841 AaaService::configRead
Dec 17 20:53:12.494847 AaaService::configReadAccess
Dec 17 20:53:12.494894 sendAcctOffRequests: Dont send ACCT-OFF as Gres recovery is not complete.
Dec 17 20:53:12.494897 AaaService::RoutingContextConfig::ctor
Dec 17 20:53:12.494900 AaaService::RoutingContextConfig::ctor
Dec 17 20:53:12.494902 AaaService::RoutingContextConfig::ctor
Dec 17 20:53:12.494906 AaaService::RoutingContextConfig::ctor
Dec 17 20:53:12.494908 AaaService::RoutingContextConfig::ctor
Dec 17 20:53:12.494912 <LONG>: no tunnel-switch profiles configured
Dec 17 20:53:12.494914 configReadAaaOptions: no aaa options configured
Dec 17 20:53:12.494917 clearAllAaaOptionEntry
Dec 17 20:53:12.494920 AaaService::configReadAaaAttachment
Dec 17 20:53:12.494925 AaaService::configReadAaaAttachment: check 0
Dec 17 20:53:12.494928 <LONG>:5760: deleting vrf table
Dec 17 20:53:12.494934 RoutingContextConfig::ctor
Dec 17 20:53:12.494937 RoutingContextConfig::ctor
Dec 17 20:53:12.494951 AaaService::RoutingContext::ctor/dax, ls null, ri mgmt_junos, tn null
Dec 17 20:53:12.494953 RoutingContextConfig::itemChanged: lr default, ri mgmt_junos
Dec 17 20:53:12.495053 <LONG>:5690 Added VRF to table mgmt_junos; 36738
Dec 17 20:53:12.495057 <LONG>:5700 Added VRF to index table 36738; 36738
Dec 17 20:53:12.495060 <LONG>::configChanged: Config changed for AAA routing context default:mgmt_junos
Dec 17 20:53:12.495063  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:53:12.495066  <LONG>::routingContextCreate: Creating routing context default:mgmt_junos
Dec 17 20:53:12.495069 AaaService::RoutingContext::ctor/ls-ri, ls default, ri mgmt_junos, tn null
Dec 17 20:53:12.495076 RoutingContextConfig::ctor
Dec 17 20:53:12.495079 RoutingContextConfig::ctor
Dec 17 20:53:12.495095 <LONG>:5690 Added VRF to table default; 0
Dec 17 20:53:12.495101 <LONG>:5700 Added VRF to index table 0; 0
Dec 17 20:53:12.495104 <LONG>::<LONG>: check 0
Dec 17 20:53:12.495107  <LONG>::routingContextCreate: Creating routing context default:default
Dec 17 20:53:12.495109 AaaService::RoutingContext::ctor/ls-ri, ls default, ri default, tn null
Dec 17 20:53:12.495115 <LONG>: dax_get_object_by_path returned FALSE
Dec 17 20:53:12.495118 <LONG>: action 0
Dec 17 20:53:12.495124 <LONG>: empty auth_profile_tree
Dec 17 20:53:12.495126 <LONG>: no access profiles, clean up
Dec 17 20:53:12.495129 <LONG>
Dec 17 20:53:12.495135 authd_cfg_interfaces_cb: Interface  not interested
Dec 17 20:53:12.495142 authd_cfg_interfaces_cb: Interface fxp0 not interested
Dec 17 20:53:12.495145 authd_cfg_interfaces_cb: Interface lo0 not interested
Dec 17 20:53:12.495147 <LONG>: Radius-Options dax_query (interface) ret 0
Dec 17 20:53:12.495148 <LONG>: check 0, retVal 1
Dec 17 20:53:12.495352 === Configuration load succeeded ===
Dec 17 20:53:12.500315 Framework : : SNMP Mib Tables init
Dec 17 20:53:12.502176 client quota jdhcpd-client 8192 32768 32768 16384 16384
Dec 17 20:53:12.502194 client quota autoconfd-client 8192 16384 0 16384 16384
Dec 17 20:53:12.502200 client quota dvlan-client 8192 16384 0 16384 16384
Dec 17 20:53:12.502204 client quota jpppd-client 8192 32768 32768 16384 16384
Dec 17 20:53:12.502210 client quota essmd-client 8192 16384 0 16384 16384
Dec 17 20:53:12.502221 client quota rpd-client 8192 32768 32768 16384 16384
Dec 17 20:53:12.502227 client quota hag-client 8192 32768 32768 16384 16384
Dec 17 20:53:12.502229 client quota rdmd-client 8192 16384 0 16384 16384
Dec 17 20:53:12.502233 client quota bbe-fwsd-client 8192 32768 32768 16384 16384
Dec 17 20:53:12.502240 client quota cpcdd-client 8192 32768 32768 16384 16384
Dec 17 20:53:12.502464 <LONG> opened
Dec 17 20:53:12.502466 Read persistent Address Reservations
Dec 17 20:53:12.502495 Startup: ISSU State is IDLE
Dec 17 20:53:12.502606 <LONG>: 0 server names garbage collected
Dec 17 20:53:12.502864 Framework : : SNMP trap (jnxAccessAuthServiceUp) result: <<LONG> xmlns="http:<LONG>">
<<LONG>>trap sent successfully<<LONG>>
<<LONG>>
Dec 17 20:53:12.533669 ### GRES: recovery-done: prev-run-mode:other-backup run-mode:legacy-proto-master
Dec 17 20:53:12.533685 <LONG> prev_mode=other-backup <LONG>
Dec 17 20:53:12.541436 S6a: recovery complete
Dec 17 20:53:12.541449 Enter <LONG>
Dec 17 20:53:12.541502 authd_unix_ipc_setup: ipc done sockfd is 58
Dec 17 20:53:12.541523 <LONG>:Authd forcely add jipc-conn jdhcpd-client
Dec 17 20:53:12.541538 <LONG>:Authd forcely add jipc-conn autoconfd-client
Dec 17 20:53:12.541549 <LONG>:Authd forcely add jipc-conn dvlan-client
Dec 17 20:53:12.541561 <LONG>:Authd forcely add jipc-conn jpppd-client
Dec 17 20:53:12.541576 <LONG>:Authd forcely add jipc-conn essmd-client
Dec 17 20:53:12.541590 <LONG>:Authd forcely add jipc-conn jsscd-client
Dec 17 20:53:12.541601 <LONG>:Authd forcely add jipc-conn rpd-client
Dec 17 20:53:12.541611 <LONG>:Authd forcely add jipc-conn hag-client
Dec 17 20:53:12.541622 <LONG>:Authd forcely add jipc-conn rdmd-client
Dec 17 20:53:12.541633 <LONG>:Authd forcely add jipc-conn bbe-fwsd-client
Dec 17 20:53:12.541644 <LONG>:Authd forcely add jipc-conn cpcdd-client
Dec 17 20:53:12.541656 <LONG>:Authd forcely add jipc-conn jdhcpd-test-client
Dec 17 20:53:12.541666 <LONG>:Authd forcely add jipc-conn jpppd-test-client
Dec 17 20:53:12.541677 <LONG>:Authd forcely add jipc-conn jl2tp-test-client
Dec 17 20:53:12.541705 authd_unix_ipc_setup: jipc-enable-client-io done
Dec 17 20:53:12.541718 authd_tcp_ipc_setup: TCP ipc init is done, sockfd is 60
Dec 17 20:53:12.552382 ### GRES: done:
Dec 17 20:53:12.812740 authd_serv_listen: Got a new client tcp = no
Dec 17 20:53:12.812794 authd_serv_conn_new: accepted a new connection
Dec 17 20:53:12.812858 fresh message conn=0x0x73e2000
Dec 17 20:53:12.812864 read fresh message conn=0x0x73e2000 hdr_remnant=0 hdr_read=32
Dec 17 20:53:12.812889 Process/Dispatch Client Message
Dec 17 20:53:12.812897 New Process/Dispatch Client Message
Dec 17 20:53:12.812914 <LONG>: num_of_tlvs:1
Dec 17 20:53:12.812920 <LONG> Register conn-id kmdiked-0-0-0
Dec 17 20:53:12.812932 <LONG>:Authd forcely add conn 0x0x73e2000, conn->fd is 62, conn->need_byteswap is no, conn->recon_support is 0
Dec 17 20:53:12.812941 <LONG> tunnel support false
Dec 17 20:53:12.812945 SEQ SendClientMsg: session-id:0 reply-code=1 (OK), result-subopcode=23 (CLIENT_REGISTER_ACK), cookie=0 ex_cookie=0x0 rply_len=28, num_tlv_blocks=0
Dec 17 20:53:12.812963 <LONG> auth_aaa_msg: 0x48a306c
Dec 17 20:53:12.812968 authd_write_conn: response is 0x0x73e2060, total len is 28 and sent is 0
Dec 17 20:53:12.812974 authd_write_conn: response is 0x0x73e2060, wrote 28 bytes
Dec 17 20:53:12  srx1 authd[42457]: shmlog_supported file logging disabled. Cleaning up all shmlog files.
Dec 17 20:53:12  srx1 kernel: setsockopt(RTS_ASYNC_NEED_RESYNC) ignored (authd): client already active
Dec 17 20:53:12  srx1 authd[42457]: <LONG>: <LONG>: registering 11 rows
Dec 17 20:53:12  srx1 authd[42457]: Startup: ISSU State is IDLE
Dec 17 20:53:12  srx1 authd[42457]: LIBJSNMP_NS_LOG_INFO: INFO: <LONG>: NET-SNMP version 5.3.1 AgentX subagent Open-Sent!
Dec 17 20:53:35  srx1 mgd[42012]: UI_CMDLINE_READ_LINE: User 'breakglass', command 'show log tacacs-traceoptions '
--- match mgd:

filter drops: facility=28 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match jsd:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match outbound:

filter drops: facility=4 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0
--- match sshd:

filter drops: facility=9 body_word=0 hex_view=0 hex_message=0 evidence_marker=0 known_value_hex=0


```

Closable: yes

