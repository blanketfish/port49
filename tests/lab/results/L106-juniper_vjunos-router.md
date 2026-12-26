# L106 — juniper_vjunos-router

- **Date measured:** 2026-12-26
- **Platform:** juniper_vjunos-router (containerlab node `srx1`, 172.100.100.21)
- **Image version:** vJunos-router 23.4R2-S2.1 (`vrnetlab/juniper_vjunos-router:23.4R2-S2.1`)
- **Topology:** `tests/lab/topologies/vjunos.clab.yml`
- **Capture:** `tests/lab/evidence/L106-juniper_vjunos-router.pcap` — 1674 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L106-juniper_vjunos-router.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `ae95aff4f924ea0fe8b58ef092ea864bda0926d2`, `PORT49_LAB_PLATFORMS=vjunos`, `-run ^TestL106$`

## Claim

How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's survive, and which of a user's two sessions the command closes (spec §15 L106).

## Observation

**Measured:** `request system logout user slice01` closed A's session (its channel ended 100ms after Enter); with two of A's sessions open that command did not work as typed and `request system logout terminal pts/2` closed one, and `request system logout user slice01 all` the other; the unrelated user's session stayed.

lab scaffolding: `set system login user remote class super-user` for the run (the template is p49-readonly otherwise), put back after

sessions before the revocation, as B sees them:

```
show system users 
10:38PM  up 1 min, 3 users, load averages: 2.16, 0.80, 0.31
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    10:38PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    10:38PM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    10:38PM     - -cli (cli)    

slice02@srx1>
```

(a) `port49 revoke --principal user:alice@slice.port49.test` exit 0:

```
target: user:alice@slice.port49.test (subject slice_operator)
lift it with `port49 revoke --lift` and the same principal or certificate (it needs api: lift_revocations and a press of your security key)
not reached, on a platform that never asks port49 about a command (close these on the device): srx1 (slice01)
```

(a) A's open session after the revocation runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

Junos help, B typed `request system logout ?`:

```
request system logout ?
Possible completions:
  <[Enter]>            Execute this command
  all                  Logout all sessions owned by user
  pid                  Management process ID for user
  terminal             Terminal user is logged in to
  user                 Name of user
  |                    Pipe through a command
slice02@srx1> request system logout    
```

(b): `request system logout user slice01` typed: back after 100ms (the closing session ended false, err <nil>):

```
request system logout user slice01 
logout-user: done

slice02@srx1>
```

(b) the sessions after:

```
show system users 
10:38PM  up 1 min, 2 users, load averages: 1.75, 0.78, 0.31
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    10:38PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    10:38PM     - -cli (cli)    

slice02@srx1>
```

(b) after the close: B's session runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...); C's: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(c) A's agent ended: false; a mint for A after the close: port49 tk: the session is over: this principal was revoked at 2026-12-26T22:38:12Z; nothing is minted for it until an operator lifts the revocation (port49 revoke --lift) (exit: exit status 1)

(d) lift: ok true: lifted the revocation of user:alice@slice.port49.test (in force since 2026-12-26T22:38:12Z); mints are made for it again unless another revocation stands (port49 revoke --list). Contexts it marked stay revoked until a login with a tk minted from now joins them

(d) sessions with A's two and C's one:

```
show system users 
10:38PM  up 2 mins, 4 users, load averages: 1.36, 0.74, 0.31
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    10:38PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    10:38PM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    10:38PM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    10:38PM     - -cli (cli)    

slice02@srx1>
```

(d) Junos help, B typed `request system logout user slice01 ?`:

```
request system logout user slice01 ?
Possible completions:
  <[Enter]>            Execute this command
  all                  Logout all sessions owned by user
  pid                  Management process ID for user
  terminal             Terminal user is logged in to
  |                    Pipe through a command
slice02@srx1> request system logout user slice01    
```

(d): `request system logout user slice01` typed: back after 100ms (the closing session ended false, err <nil>):

```
request system logout user slice01 
error: logout-user: need to qualify slice01 with terminal or use 'all' flag

slice02@srx1>
```

(d): the session did not end within 30s of `request system logout user slice01`

(d): sessions after:

```
show system users 
10:39PM  up 2 mins, 4 users, load averages: 0.88, 0.68, 0.30
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    10:38PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    10:38PM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    10:38PM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    10:38PM     - -cli (cli)    

slice02@srx1>
```

(d): `show log messages | last 40`:

```
show log messages | last 40 | no-more 
Dec 26 22:38:04  srx1 mosquitto[14225]: New client connected from 128.0.0.4 as <LONG> (c1, k0).
Dec 26 22:38:04  srx1 mgd[14347]: UI_EPHEMERAL_COMMIT: User 'root' has requested commit on 'junos-analytics' ephemeral database
Dec 26 22:38:04  srx1 mgd[14347]: <LONG>: commit complete on 'junos-analytics' ephemeral database
Dec 26 22:38:04  srx1 mosquitto[14225]: New connection from 128.0.0.4 on port 51883.
Dec 26 22:38:04  srx1 mosquitto[14225]: New client connected from 128.0.0.4 as <LONG> (c1, k6000).
Dec 26 22:38:05  srx1 jlaunchd[14086]: commit-batch (PID 14327) exited with status=0 Normal Exit
Dec 26 22:38:05  srx1 pfed: <LONG>: <LONG>: registering 2 rows
Dec 26 22:38:05  srx1 sshd: <LONG>: Failed in sending authentication with error connect: Connection refused.
Dec 26 22:38:05  srx1 mgd[14368]: UI_EPHEMERAL_COMMIT: User 'root' has requested commit on 'junos-analytics' ephemeral database
Dec 26 22:38:06  srx1 mosquitto[14225]: New connection from 128.0.0.4 on port 51883.
Dec 26 22:38:06  srx1 mosquitto[14225]: New client connected from 128.0.0.4 as <LONG> (c1, k6000).
Dec 26 22:38:06  srx1 mgd[14368]: <LONG>: commit complete on 'junos-analytics' ephemeral database
Dec 26 22:38:06  srx1 mgd[14383]: UI_DBASE_LOGIN_EVENT: User 'breakglass' entering configuration mode
Dec 26 22:38:06  srx1 transportd[14343]: <LONG>: <LONG>: registering 42 rows
Dec 26 22:38:06  srx1 mgd[14383]: UI_COMMIT: User 'breakglass' requested 'commit' operation (comment: none)
Dec 26 22:38:06  srx1 ffp: "dynamic-profiles": No change to profiles
Dec 26 22:38:07  srx1 jlaunchd[14086]: Registered PID 14875(datapath-trace-service): exec_command
Dec 26 22:38:07  srx1 jlaunchd[14086]: datapath-trace-service (PID 14875) started
Dec 26 22:38:07  srx1 jlaunchd[14086]: Registered PID 14875(datapath-trace-service): new process
Dec 26 22:38:07  srx1 jlaunchd[14086]: Registered PID 14876(commit-batch): exec_command
Dec 26 22:38:07  srx1 jlaunchd[14086]: commit-batch (PID 14876) started
Dec 26 22:38:07  srx1 jlaunchd[14086]: Registered PID 14876(commit-batch): new process
Dec 26 22:38:07  srx1 mgd[14383]: UI_COMMIT_COMPLETED:  : commit complete
Dec 26 22:38:07  srx1 mgd[14383]: UI_DBASE_LOGOUT_EVENT: User 'breakglass' exiting configuration mode
Dec 26 22:38:09  srx1 chassisd[14094]: CHASSISD_SNMP_TRAP7: SNMP trap generated: FRU insertion (jnxFruContentsIndex 7, jnxFruL1Index 1, jnxFruL2Index 0, jnxFruL3Index 0, jnxFruName FPC: Virtual FPC @ 0/*/*, jnxFruType 3, jnxFruSlot 0)
Dec 26 22:38:09  srx1 chassisd[14094]: CHASSISD_SNMP_TRAP10: SNMP trap generated: FRU power on (jnxFruContentsIndex 7, jnxFruL1Index 1, jnxFruL2Index 0, jnxFruL3Index 0, jnxFruName FPC: Virtual FPC @ 0/*/*, jnxFruType 3, jnxFruSlot 0, jnxFruOfflineReason 2, jnxFruLastPowerOff 0, jnxFruLastPowerOn 6929)
Dec 26 22:38:12  srx1 jlaunchd[14086]: commit-batch (PID 14876) exited with status=0 Normal Exit
Dec 26 22:38:30  srx1 rpd[14296]: RPD_RT_HWM_NOTICE: New RIB highwatermark for unique destinations: 16 [2026-12-26 22:38:01]
Dec 26 22:38:30  srx1 rpd[14296]: RPD_RT_HWM_NOTICE: New RIB highwatermark for routes: 17 [2026-12-26 22:38:01]
Dec 26 22:38:31  srx1 rpd[14296]: RPD_RT_HWM_NOTICE: New FIB highwatermark for routes: 2 [2026-12-26 22:38:01]
---(more 100%)---                                        Dec 26 22:38:41  srx1 mgd[14888]: UI_CHILD_EXITED: Child exited: PID 15675, status 1, command '<LONG>'

slice02@srx1>
```

(d): `request system logout terminal pts/2` typed: back after 100ms (the closing session ended false, err <nil>):

```
request system logout terminal pts/2 
logout-user: done

slice02@srx1>
```

(d) `request system logout user slice01 all` typed: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(d) after `request system logout user slice01 all`: A's other session ended true after 100ms; C's still there: true

(d) after: A's first session {Ended:true TransportDown:false After:100.201737ms TransportAfter:0s}, A's second {Ended:true TransportDown:false After:101.067079ms TransportAfter:0s}, C's ended false and runs `show version` true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(d) sessions after:

```
show system users 
10:39PM  up 3 mins, 2 users, load averages: 0.69, 0.66, 0.30
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    10:38PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    10:38PM     - -cli (cli)    

slice02@srx1>
```

(e): `request system logout user slice01` typed: back after 100ms (the closing session ended false, err <nil>):

```
request system logout user slice01 
logout-user: done

breakglass@srx1>
```

(e) A's session: {Ended:true TransportDown:false After:101.023137ms TransportAfter:0s}; the break-glass session still runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

