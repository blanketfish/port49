# L106 — juniper_vjunos-router

- **Date measured:** 2026-12-27
- **Platform:** juniper_vjunos-router (containerlab node `srx1`, 172.100.100.21)
- **Image version:** vJunos-router 23.4R2-S2.1 (`vrnetlab/juniper_vjunos-router:23.4R2-S2.1`)
- **Topology:** `tests/lab/topologies/vjunos.clab.yml`
- **Capture:** `tests/lab/evidence/L106-juniper_vjunos-router.pcap` — 5230 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L106-juniper_vjunos-router.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `00242b53ed4c80f0eb7fe3474c5b3a522891b70e-dirty`, `PORT49_LAB_PLATFORMS=vjunos`, `-run ^TestL106$`

## Claim

How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's survive, and which of a user's two sessions the command closes (spec §15 L106).

## Observation

**Measured:** `request system logout user slice01` closed A's session (its channel ended 100ms after Enter); with two of A's sessions open that command did not work as typed and `request system logout terminal pts/3` closed one, and `request system logout user slice01 all` the other; the unrelated user's session stayed; that left A's SSH connection up and a new channel on it ran commands, so `request system process terminate <pid of `sshd: <name> [priv]`>` ends the connection too.

lab scaffolding: `set system login user remote class super-user` for the run (the template is p49-readonly otherwise), put back after

sessions before the revocation, as B sees them:

```
show system users 
 2:15AM  up 1 min, 4 users, load averages: 2.20, 0.82, 0.32
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:15AM      - -cli (cli)    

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
 2:15AM  up 1 min, 3 users, load averages: 1.78, 0.80, 0.32
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      - -cli (cli)    

slice02@srx1>
```

(b) after the close: B's session runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...); C's: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(c) A's agent ended: false; a mint for A after the close: port49 tk: the session is over: this principal was revoked at 2026-12-27T02:15:21Z; nothing is minted for it until an operator lifts the revocation (port49 revoke --lift) (exit: exit status 1)

(d) lift: ok true: lifted the revocation of user:alice@slice.port49.test (in force since 2026-12-27T02:15:21Z); mints are made for it again unless another revocation stands (port49 revoke --list). Contexts it marked stay revoked until a login with a tk minted from now joins them

(d) sessions with A's two and C's one:

```
show system users 
 2:15AM  up 2 mins, 5 users, load averages: 1.51, 0.77, 0.32
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:15AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:15AM      - -cli (cli)    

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
 2:16AM  up 2 mins, 5 users, load averages: 0.90, 0.70, 0.31
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      1 -cli (cli)    
slice01  pts/3    172.100.100.1                    2:15AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:15AM      - -cli (cli)    

slice02@srx1>
```

(d): `show log messages | last 40`:

```
show log messages | last 40 | no-more 
Dec 27 02:15:12  srx1 transportd[14340]: <LONG>: <LONG>: registering 42 rows
Dec 27 02:15:12  srx1 jlaunchd[14086]: commit-batch (PID 14329) exited with status=0 Normal Exit
Dec 27 02:15:12  srx1 mgd[14348]: UI_EPHEMERAL_COMMIT: User 'root' has requested commit on 'junos-analytics' ephemeral database
Dec 27 02:15:12  srx1 mosquitto[14219]: New connection from 128.0.0.4 on port 51883.
Dec 27 02:15:12  srx1 mosquitto[14219]: New client connected from 128.0.0.4 as <LONG> (c1, k6000).
Dec 27 02:15:12  srx1 mgd[14348]: <LONG>: commit complete on 'junos-analytics' ephemeral database
Dec 27 02:15:13  srx1 mgd[14379]: UI_EPHEMERAL_COMMIT: User 'root' has requested commit on 'junos-analytics' ephemeral database
Dec 27 02:15:13  srx1 mosquitto[14219]: New connection from 128.0.0.4 on port 51883.
Dec 27 02:15:13  srx1 mosquitto[14219]: New client connected from 128.0.0.4 as <LONG> (c1, k6000).
Dec 27 02:15:13  srx1 mgd[14379]: <LONG>: commit complete on 'junos-analytics' ephemeral database
Dec 27 02:15:14  srx1 sshd: <LONG>: Failed in sending authentication with error connect: Connection refused.
Dec 27 02:15:15  srx1 mgd[14407]: UI_DBASE_LOGIN_EVENT: User 'breakglass' entering configuration mode
Dec 27 02:15:15  srx1 mgd[14407]: UI_COMMIT: User 'breakglass' requested 'commit' operation (comment: none)
Dec 27 02:15:15  srx1 ffp: "dynamic-profiles": No change to profiles
Dec 27 02:15:15  srx1 chassisd[14095]: CHASSISD_SNMP_TRAP7: SNMP trap generated: FRU insertion (jnxFruContentsIndex 7, jnxFruL1Index 1, jnxFruL2Index 0, jnxFruL3Index 0, jnxFruName FPC: Virtual FPC @ 0/*/*, jnxFruType 3, jnxFruSlot 0)
Dec 27 02:15:15  srx1 chassisd[14095]: CHASSISD_SNMP_TRAP10: SNMP trap generated: FRU power on (jnxFruContentsIndex 7, jnxFruL1Index 1, jnxFruL2Index 0, jnxFruL3Index 0, jnxFruName FPC: Virtual FPC @ 0/*/*, jnxFruType 3, jnxFruSlot 0, jnxFruOfflineReason 2, jnxFruLastPowerOff 0, jnxFruLastPowerOn 6741)
Dec 27 02:15:16  srx1 jlaunchd[14086]: Registered PID 14882(datapath-trace-service): exec_command
Dec 27 02:15:16  srx1 jlaunchd[14086]: datapath-trace-service (PID 14882) started
Dec 27 02:15:16  srx1 jlaunchd[14086]: Registered PID 14882(datapath-trace-service): new process
Dec 27 02:15:16  srx1 jlaunchd[14086]: Registered PID 14883(commit-batch): exec_command
Dec 27 02:15:16  srx1 jlaunchd[14086]: commit-batch (PID 14883) started
Dec 27 02:15:16  srx1 jlaunchd[14086]: Registered PID 14883(commit-batch): new process
Dec 27 02:15:16  srx1 mgd[14407]: UI_COMMIT_COMPLETED:  : commit complete
Dec 27 02:15:16  srx1 mgd[14407]: UI_DBASE_LOGOUT_EVENT: User 'breakglass' exiting configuration mode
Dec 27 02:15:16  srx1 auditd[14318]: AUDITD_TACPLUS_FAIL: TACACS+ failure: TACACS+ server returned status as 'error' in the accounting reply
Dec 27 02:15:21  srx1 jlaunchd[14086]: commit-batch (PID 14883) exited with status=0 Normal Exit
Dec 27 02:15:36  srx1 rpd[14294]: RPD_RT_HWM_NOTICE: New RIB highwatermark for unique destinations: 16 [2026-12-27 02:15:06]
Dec 27 02:15:36  srx1 rpd[14294]: RPD_RT_HWM_NOTICE: New RIB highwatermark for routes: 17 [2026-12-27 02:15:06]
Dec 27 02:15:36  srx1 rpd[14294]: RPD_RT_HWM_NOTICE: New FIB highwatermark for routes: 2 [2026-12-27 02:15:06]
---(more 100%)---                                        Dec 27 02:15:51  srx1 mgd[14934]: UI_CHILD_EXITED: Child exited: PID 15692, status 1, command '<LONG>'

slice02@srx1>
```

(d): `request system logout terminal pts/3` typed: back after 100ms (the closing session ended false, err <nil>):

```
request system logout terminal pts/3 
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

(d) after: A's first session {Ended:true TransportDown:false After:101.053247ms TransportAfter:0s}, A's second {Ended:true TransportDown:false After:101.03273ms TransportAfter:0s}, C's ended false and runs `show version` true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(d) sessions after:

```
show system users 
 2:16AM  up 3 mins, 3 users, load averages: 0.79, 0.69, 0.31
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      1 -cli (cli)    

slice02@srx1>
```

(f): `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f): `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f): `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
14930  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14932  -  S        0:00.03 sshd: remote@0 (sshd)
14939  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14941  -  S        0:00.01 sshd: remote@1 (sshd)
14944  -  Is       0:00.02 sshd: slice012 [priv] (sshd)
14946  -  I        0:00.00 sshd: remote@2 (sshd)
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15661  -  S        0:00.00 sshd: remote@notty (sshd)
15665  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
15667  -  S        0:00.00 sshd: remote@notty (sshd)
16019  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
16021  -  S        0:00.00 sshd: remote@3 (sshd)
16025  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
16028  -  S        0:00.00 sshd: remote@4 (sshd)

slice02@srx1>
```

(f): the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f): sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:16AM  up 3 mins, 5 users, load averages: 0.72, 0.68, 0.31
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      1 -cli (cli)    
slice01  pts/3    172.100.100.1                    2:16AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:16AM      - -cli (cli)    

slice02@srx1>
```

(f): Junos help, B typed `request system process ?`:

```
request system process ?
Possible completions:
  terminate            Terminate the process
slice02@srx1> request system process    
```

(f): Junos help, B typed `request system process terminate ?`:

```
request system process terminate ?
Possible completions:
  <process-id>         Process ID (1..99999)
slice02@srx1> request system process terminate                          
```

(f): Junos help, B typed `show system processes ?`:

```
show system processes ?
Possible completions:
  <[Enter]>            Execute this command
  brief                Display brief output
  detail               Display detailed output
  extensive            Display extensive output
  health               Show process health information
  resource-limits      Show process resource limits
  summary              Display summary output
  wide                 Display information even if wider than 80 columns
  |                    Pipe through a command
slice02@srx1> show system processes                                    
```

(f): Junos help, B typed `start shell ?`:

```
start shell ?
Possible completions:
  <[Enter]>            Execute this command
  audit-sh             Start Bourne-style shell (ash - with syslogging)
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f): `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14930 14107 root   sshd: slice02 [priv] (sshd)
14932 14930 remote sshd: remote@0 (sshd)
14939 14107 root   sshd: slice03 [priv] (sshd)
14941 14939 remote sshd: remote@1 (sshd)
14944 14107 root   sshd: slice012 [priv] (sshd)
14946 14944 remote sshd: remote@2 (sshd)
15659 14107 root   sshd: slice01 [priv] (sshd)
15661 15659 remote sshd: remote@notty (sshd)
15665 14107 root   sshd: slice01 [priv] (sshd)
15667 15665 remote sshd: remote@notty (sshd)
16019 14107 root   sshd: slice01 [priv] (sshd)
16021 16019 remote sshd: remote@3 (sshd)
16025 14107 root   sshd: slice01 [priv] (sshd)
16028 16025 remote sshd: remote@4 (sshd)

slice02@srx1>
```

(f): `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57860                           ESTABLISHED
tcp4       0      0  10.0.0.15.52860                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57848                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52850                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52836                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41420                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41412                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41396                           ESTABLISHED

slice02@srx1>
```

(f): B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f): B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f): the listing again (`show system processes | match "sshd: slice01 \[priv"`) holds 4 lines of slice01's:

```
show system processes | match "sshd: slice01 \[priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f): this client's session ended true after 100ms; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3665796))

(f): pty shell on the new channel: opened, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>", ran show version: true

(f): exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>"

(f): port49d recorded for slice01 while the new channels were tried: 

(f): B's view after:

```
show system users 
 2:17AM  up 3 mins, 3 users, load averages: 0.77, 0.69, 0.33
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      2 -cli (cli)    

slice02@srx1>
```

(f): 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3665796))

(f): the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(f): afterwards B's own session runs `show version`: true; the unrelated user's: true

(f): pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
14930  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14932  -  S        0:00.05 sshd: remote@0 (sshd)
14939  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14941  -  S        0:00.02 sshd: remote@1 (sshd)
14944  -  Is       0:00.02 sshd: slice012 [priv] (sshd)
14946  -  S        0:00.01 sshd: remote@2 (sshd)
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15661  -  I        0:00.00 sshd: remote@notty (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15667  -  I        0:00.00 sshd: remote@notty (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16021  -  S        0:00.02 sshd: remote@notty (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16028  -  I        0:00.01 sshd: remote@notty (sshd)
17530  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
17532  -  S        0:00.00 sshd: remote@3 (sshd)
17536  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
17539  -  S        0:00.00 sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:18AM  up 4 mins, 5 users, load averages: 0.52, 0.64, 0.33
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:18AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:18AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: Junos help, B typed `request system process ?`:

```
request system process ?
Possible completions:
  terminate            Terminate the process
slice02@srx1> request system process    
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: Junos help, B typed `request system process terminate ?`:

```
request system process terminate ?
Possible completions:
  <process-id>         Process ID (1..99999)
slice02@srx1> request system process terminate                          
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: Junos help, B typed `show system processes ?`:

```
show system processes ?
Possible completions:
  <[Enter]>            Execute this command
  brief                Display brief output
  detail               Display detailed output
  extensive            Display extensive output
  health               Show process health information
  resource-limits      Show process resource limits
  summary              Display summary output
  wide                 Display information even if wider than 80 columns
  |                    Pipe through a command
slice02@srx1> show system processes                                    
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: Junos help, B typed `start shell ?`:

```
start shell ?
Possible completions:
  <[Enter]>            Execute this command
  audit-sh             Start Bourne-style shell (ash - with syslogging)
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14930 14107 root   sshd: slice02 [priv] (sshd)
14932 14930 remote sshd: remote@0 (sshd)
14939 14107 root   sshd: slice03 [priv] (sshd)
14941 14939 remote sshd: remote@1 (sshd)
14944 14107 root   sshd: slice012 [priv] (sshd)
14946 14944 remote sshd: remote@2 (sshd)
15659 14107 root   sshd: slice01 [priv] (sshd)
15661 15659 remote sshd: remote@notty (sshd)
15665 14107 root   sshd: slice01 [priv] (sshd)
15667 15665 remote sshd: remote@notty (sshd)
16019 14107 root   sshd: slice01 [priv] (sshd)
16021 16019 remote sshd: remote@notty (sshd)
16025 14107 root   sshd: slice01 [priv] (sshd)
16028 16025 remote sshd: remote@notty (sshd)
17530 14107 root   sshd: slice01 [priv] (sshd)
17532 17530 remote sshd: remote@3 (sshd)
17536 14107 root   sshd: slice01 [priv] (sshd)
17539 17536 remote sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.58613                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44536                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44534                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57860                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57848                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52850                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52836                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41420                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41412                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41396                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 15659`: back after 100ms (err <nil>):

```
request system logout pid 15659 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 15665`: back after 100ms (err <nil>):

```
request system logout pid 15665 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 16019`: back after 100ms (err <nil>):

```
request system logout pid 16019 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 16025`: back after 100ms (err <nil>):

```
request system logout pid 16025 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 17530`: back after 100ms (err <nil>):

```
request system logout pid 17530 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 17536`: back after 100ms (err <nil>):

```
request system logout pid 17536 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: the listing again (`show system processes | match "sshd: slice01 \[priv"`) holds 6 lines of slice01's:

```
show system processes | match "sshd: slice01 \[priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: this client's session ended false after 0s; OpenSSH's session ended false; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3666327))

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: pty shell on the new channel: opened, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>", ran show version: true

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B's view after:

```
show system users 
 2:19AM  up 6 mins, 5 users, load averages: 0.65, 0.64, 0.36
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      1 -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      1 -cli (cli)    
slice01  pts/3    172.100.100.1                    2:18AM      1 -cli (cli)    
slice01  pts/4    172.100.100.1                    2:18AM      1 -cli (cli)    

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3666327))

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18995  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
19000  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18995  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
19000  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
14930  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14932  -  S        0:00.09 sshd: remote@0 (sshd)
14939  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14941  -  S        0:00.02 sshd: remote@1 (sshd)
14944  -  Is       0:00.02 sshd: slice012 [priv] (sshd)
14946  -  S        0:00.01 sshd: remote@2 (sshd)
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15661  -  I        0:00.00 sshd: remote@notty (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15667  -  I        0:00.00 sshd: remote@notty (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16021  -  I        0:00.02 sshd: remote@notty (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16028  -  I        0:00.01 sshd: remote@notty (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17532  -  S        0:00.01 sshd: remote@3 (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17539  -  I        0:00.01 sshd: remote@4 (sshd)
18995  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
18997  -  S        0:00.00 sshd: remote@5 (sshd)
19000  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
19003  -  S        0:00.00 sshd: remote@6 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f) with request system logout pid <pid of the `sshd: remote@N` child>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:20AM  up 7 mins, 7 users, load averages: 0.76, 0.66, 0.38
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:18AM      2 -cli (cli)    
slice01  pts/4    172.100.100.1                    2:18AM      2 -cli (cli)    
slice01  pts/5    172.100.100.1                    2:20AM      - -cli (cli)    
slice01  pts/6    172.100.100.1                    2:20AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: Junos help, B typed `request system process ?`:

```
request system process ?
Possible completions:
  terminate            Terminate the process
slice02@srx1> request system process    
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: Junos help, B typed `request system process terminate ?`:

```
request system process terminate ?
Possible completions:
  <process-id>         Process ID (1..99999)
slice02@srx1> request system process terminate                          
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: Junos help, B typed `show system processes ?`:

```
show system processes ?
Possible completions:
  <[Enter]>            Execute this command
  brief                Display brief output
  detail               Display detailed output
  extensive            Display extensive output
  health               Show process health information
  resource-limits      Show process resource limits
  summary              Display summary output
  wide                 Display information even if wider than 80 columns
  |                    Pipe through a command
slice02@srx1> show system processes                                    
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: Junos help, B typed `start shell ?`:

```
start shell ?
Possible completions:
  <[Enter]>            Execute this command
  audit-sh             Start Bourne-style shell (ash - with syslogging)
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14930 14107 root   sshd: slice02 [priv] (sshd)
14932 14930 remote sshd: remote@0 (sshd)
14939 14107 root   sshd: slice03 [priv] (sshd)
14941 14939 remote sshd: remote@1 (sshd)
14944 14107 root   sshd: slice012 [priv] (sshd)
14946 14944 remote sshd: remote@2 (sshd)
15659 14107 root   sshd: slice01 [priv] (sshd)
15661 15659 remote sshd: remote@notty (sshd)
15665 14107 root   sshd: slice01 [priv] (sshd)
15667 15665 remote sshd: remote@notty (sshd)
16019 14107 root   sshd: slice01 [priv] (sshd)
16021 16019 remote sshd: remote@notty (sshd)
16025 14107 root   sshd: slice01 [priv] (sshd)
16028 16025 remote sshd: remote@notty (sshd)
17530 14107 root   sshd: slice01 [priv] (sshd)
17532 17530 remote sshd: remote@3 (sshd)
17536 14107 root   sshd: slice01 [priv] (sshd)
17539 17536 remote sshd: remote@4 (sshd)
18995 14107 root   sshd: slice01 [priv] (sshd)
18997 18995 remote sshd: remote@5 (sshd)
19000 14107 root   sshd: slice01 [priv] (sshd)
19003 19000 remote sshd: remote@6 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46276                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46272                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44536                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44534                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57860                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57848                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52850                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52836                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41420                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41412                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41396                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout pid <pid of the `sshd: remote@N` child>: the listing again (`show system processes | match "sshd: slice01 \[priv"`) holds 8 lines of slice01's:

```
show system processes | match "sshd: slice01 \[priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18995  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: this client's session ended false after 0s; OpenSSH's session ended false; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3666958))

(f) with request system logout pid <pid of the `sshd: remote@N` child>: pty shell on the new channel: opened, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>", ran show version: true

(f) with request system logout pid <pid of the `sshd: remote@N` child>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B's view after:

```
show system users 
 2:22AM  up 8 mins, 7 users, load averages: 0.87, 0.72, 0.43
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      1 -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      1 -cli (cli)    
slice01  pts/3    172.100.100.1                    2:18AM      3 -cli (cli)    
slice01  pts/4    172.100.100.1                    2:18AM      3 -cli (cli)    
slice01  pts/5    172.100.100.1                    2:20AM      1 -cli (cli)    
slice01  pts/6    172.100.100.1                    2:20AM      1 -cli (cli)    

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3666958))

(f) with request system logout pid <pid of the `sshd: remote@N` child>: the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(f) with request system logout pid <pid of the `sshd: remote@N` child>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout pid <pid of the `sshd: remote@N` child>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18995  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20450  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
20455  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18995  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20450  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
20455  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
14930  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14932  -  S        0:00.11 sshd: remote@0 (sshd)
14939  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14941  -  S        0:00.03 sshd: remote@1 (sshd)
14944  -  Is       0:00.02 sshd: slice012 [priv] (sshd)
14946  -  S        0:00.02 sshd: remote@2 (sshd)
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15661  -  I        0:00.00 sshd: remote@notty (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15667  -  I        0:00.00 sshd: remote@notty (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16021  -  I        0:00.02 sshd: remote@notty (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16028  -  I        0:00.01 sshd: remote@notty (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17532  -  I        0:00.01 sshd: remote@3 (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17539  -  I        0:00.01 sshd: remote@4 (sshd)
18995  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18997  -  S        0:00.02 sshd: remote@5 (sshd)
19000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19003  -  I        0:00.01 sshd: remote@6 (sshd)
20450  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
20452  -  S        0:00.00 sshd: remote@7 (sshd)
20455  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
20458  -  S        0:00.00 sshd: remote@8 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:23AM  up 9 mins, 9 users, load averages: 0.59, 0.67, 0.43
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:18AM      4 -cli (cli)    
slice01  pts/4    172.100.100.1                    2:18AM      4 -cli (cli)    
slice01  pts/5    172.100.100.1                    2:20AM      2 -cli (cli)    
slice01  pts/6    172.100.100.1                    2:20AM      2 -cli (cli)    
slice01  pts/7    172.100.100.1                    2:23AM      - -cli (cli)    
slice01  pts/8    172.100.100.1                    2:23AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: Junos help, B typed `request system process ?`:

```
request system process ?
Possible completions:
  terminate            Terminate the process
slice02@srx1> request system process    
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: Junos help, B typed `request system process terminate ?`:

```
request system process terminate ?
Possible completions:
  <process-id>         Process ID (1..99999)
slice02@srx1> request system process terminate                          
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: Junos help, B typed `show system processes ?`:

```
show system processes ?
Possible completions:
  <[Enter]>            Execute this command
  brief                Display brief output
  detail               Display detailed output
  extensive            Display extensive output
  health               Show process health information
  resource-limits      Show process resource limits
  summary              Display summary output
  wide                 Display information even if wider than 80 columns
  |                    Pipe through a command
slice02@srx1> show system processes                                    
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: Junos help, B typed `start shell ?`:

```
start shell ?
Possible completions:
  <[Enter]>            Execute this command
  audit-sh             Start Bourne-style shell (ash - with syslogging)
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14930 14107 root   sshd: slice02 [priv] (sshd)
14932 14930 remote sshd: remote@0 (sshd)
14939 14107 root   sshd: slice03 [priv] (sshd)
14941 14939 remote sshd: remote@1 (sshd)
14944 14107 root   sshd: slice012 [priv] (sshd)
14946 14944 remote sshd: remote@2 (sshd)
15659 14107 root   sshd: slice01 [priv] (sshd)
15661 15659 remote sshd: remote@notty (sshd)
15665 14107 root   sshd: slice01 [priv] (sshd)
15667 15665 remote sshd: remote@notty (sshd)
16019 14107 root   sshd: slice01 [priv] (sshd)
16021 16019 remote sshd: remote@notty (sshd)
16025 14107 root   sshd: slice01 [priv] (sshd)
16028 16025 remote sshd: remote@notty (sshd)
17530 14107 root   sshd: slice01 [priv] (sshd)
17532 17530 remote sshd: remote@3 (sshd)
17536 14107 root   sshd: slice01 [priv] (sshd)
17539 17536 remote sshd: remote@4 (sshd)
18995 14107 root   sshd: slice01 [priv] (sshd)
18997 18995 remote sshd: remote@5 (sshd)
19000 14107 root   sshd: slice01 [priv] (sshd)
19003 19000 remote sshd: remote@6 (sshd)
20450 14107 root   sshd: slice01 [priv] (sshd)
20452 20450 remote sshd: remote@7 (sshd)
20455 14107 root   sshd: slice01 [priv] (sshd)
20458 20455 remote sshd: remote@8 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49136                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49126                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46276                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46272                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44536                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44534                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57860                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57848                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52850                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52836                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41420                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41412                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41396                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 15659`: back after 100ms (err <nil>):

```
request system logout pid 15659 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 15665`: back after 100ms (err <nil>):

```
request system logout pid 15665 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 16019`: back after 100ms (err <nil>):

```
request system logout pid 16019 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 16025`: back after 100ms (err <nil>):

```
request system logout pid 16025 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 17530`: back after 100ms (err <nil>):

```
request system logout pid 17530 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 17536`: back after 100ms (err <nil>):

```
request system logout pid 17536 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 18995`: back after 100ms (err <nil>):

```
request system logout pid 18995 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 19000`: back after 100ms (err <nil>):

```
request system logout pid 19000 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 20450`: back after 100ms (err <nil>):

```
request system logout pid 20450 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 20455`: back after 100ms (err <nil>):

```
request system logout pid 20455 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: the listing again (`show system processes | match "sshd: slice01 \[priv"`) holds 10 lines of slice01's:

```
show system processes | match "sshd: slice01 \[priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
18995  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
19000  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
20450  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
20455  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: this client's session ended true after 1.1s; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3667562))

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: pty shell on the new channel: opened, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>", ran show version: true

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B's view after:

```
show system users 
 2:23AM  up 10 mins, 3 users, load averages: 0.49, 0.64, 0.42
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3667562))

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18995  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20450  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20455  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
22007  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
22026  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18995  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20450  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20455  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
22007  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
22026  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
14930  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14932  -  S        0:00.16 sshd: remote@0 (sshd)
14939  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14941  -  S        0:00.03 sshd: remote@1 (sshd)
14944  -  Is       0:00.02 sshd: slice012 [priv] (sshd)
14946  -  S        0:00.02 sshd: remote@2 (sshd)
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15661  -  I        0:00.00 sshd: remote@notty (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15667  -  I        0:00.00 sshd: remote@notty (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16021  -  I        0:00.02 sshd: remote@notty (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16028  -  I        0:00.01 sshd: remote@notty (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17532  -  I        0:00.01 sshd: remote@notty (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17539  -  I        0:00.01 sshd: remote@notty (sshd)
18995  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18997  -  I        0:00.02 sshd: remote@notty (sshd)
19000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19003  -  I        0:00.01 sshd: remote@notty (sshd)
20450  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20452  -  S        0:00.01 sshd: remote@notty (sshd)
20455  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20458  -  I        0:00.02 sshd: remote@notty (sshd)
22007  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
22009  -  S        0:00.00 sshd: remote@3 (sshd)
22026  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
22029  -  S        0:00.00 sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:25AM  up 11 mins, 5 users, load averages: 0.69, 0.65, 0.44
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:24AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:25AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: Junos help, B typed `request system process ?`:

```
request system process ?
Possible completions:
  terminate            Terminate the process
slice02@srx1> request system process    
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: Junos help, B typed `request system process terminate ?`:

```
request system process terminate ?
Possible completions:
  <process-id>         Process ID (1..99999)
slice02@srx1> request system process terminate                          
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: Junos help, B typed `show system processes ?`:

```
show system processes ?
Possible completions:
  <[Enter]>            Execute this command
  brief                Display brief output
  detail               Display detailed output
  extensive            Display extensive output
  health               Show process health information
  resource-limits      Show process resource limits
  summary              Display summary output
  wide                 Display information even if wider than 80 columns
  |                    Pipe through a command
slice02@srx1> show system processes                                    
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: Junos help, B typed `start shell ?`:

```
start shell ?
Possible completions:
  <[Enter]>            Execute this command
  audit-sh             Start Bourne-style shell (ash - with syslogging)
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14930 14107 root   sshd: slice02 [priv] (sshd)
14932 14930 remote sshd: remote@0 (sshd)
14939 14107 root   sshd: slice03 [priv] (sshd)
14941 14939 remote sshd: remote@1 (sshd)
14944 14107 root   sshd: slice012 [priv] (sshd)
14946 14944 remote sshd: remote@2 (sshd)
15659 14107 root   sshd: slice01 [priv] (sshd)
15661 15659 remote sshd: remote@notty (sshd)
15665 14107 root   sshd: slice01 [priv] (sshd)
15667 15665 remote sshd: remote@notty (sshd)
16019 14107 root   sshd: slice01 [priv] (sshd)
16021 16019 remote sshd: remote@notty (sshd)
16025 14107 root   sshd: slice01 [priv] (sshd)
16028 16025 remote sshd: remote@notty (sshd)
17530 14107 root   sshd: slice01 [priv] (sshd)
17532 17530 remote sshd: remote@notty (sshd)
17536 14107 root   sshd: slice01 [priv] (sshd)
17539 17536 remote sshd: remote@notty (sshd)
18995 14107 root   sshd: slice01 [priv] (sshd)
18997 18995 remote sshd: remote@notty (sshd)
19000 14107 root   sshd: slice01 [priv] (sshd)
19003 19000 remote sshd: remote@notty (sshd)
20450 14107 root   sshd: slice01 [priv] (sshd)
20452 20450 remote sshd: remote@notty (sshd)
20455 14107 root   sshd: slice01 [priv] (sshd)
20458 20455 remote sshd: remote@notty (sshd)
22007 14107 root   sshd: slice01 [priv] (sshd)
22009 22007 remote sshd: remote@3 (sshd)
22026 14107 root   sshd: slice01 [priv] (sshd)
22029 22026 remote sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.42334                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.42332                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49136                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49126                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46276                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46272                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44536                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44534                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57860                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57848                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52850                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52836                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41420                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41412                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41396                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: the listing again (`show system processes | match "sshd: slice01 \[priv"`) holds 12 lines of slice01's:

```
show system processes | match "sshd: slice01 \[priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18995  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20450  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20455  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
22007  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
22026  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: this client's session ended true after 100ms; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3667956))

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: pty shell on the new channel: opened, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>", ran show version: true

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B's view after:

```
show system users 
 2:25AM  up 11 mins, 3 users, load averages: 0.65, 0.64, 0.44
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3667956))

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18995  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20450  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20455  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
22007  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
22026  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
23555  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
23560  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18995  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20450  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20455  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
22007  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
22026  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
23555  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
23560  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
14930  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14932  -  S        0:00.18 sshd: remote@0 (sshd)
14939  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14941  -  S        0:00.04 sshd: remote@1 (sshd)
14944  -  Is       0:00.02 sshd: slice012 [priv] (sshd)
14946  -  S        0:00.03 sshd: remote@2 (sshd)
15659  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15661  -  I        0:00.00 sshd: remote@notty (sshd)
15665  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15667  -  I        0:00.00 sshd: remote@notty (sshd)
16019  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16021  -  I        0:00.02 sshd: remote@notty (sshd)
16025  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16028  -  I        0:00.01 sshd: remote@notty (sshd)
17530  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17532  -  I        0:00.01 sshd: remote@notty (sshd)
17536  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17539  -  I        0:00.01 sshd: remote@notty (sshd)
18995  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18997  -  I        0:00.02 sshd: remote@notty (sshd)
19000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19003  -  I        0:00.01 sshd: remote@notty (sshd)
20450  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20452  -  I        0:00.01 sshd: remote@notty (sshd)
20455  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
20458  -  I        0:00.02 sshd: remote@notty (sshd)
22007  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
22009  -  S        0:00.02 sshd: remote@notty (sshd)
22026  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
22029  -  I        0:00.01 sshd: remote@notty (sshd)
23555  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
23557  -  S        0:00.00 sshd: remote@3 (sshd)
23560  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
23563  -  S        0:00.00 sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:26AM  up 12 mins, 5 users, load averages: 0.67, 0.63, 0.45
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:26AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:26AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: Junos help, B typed `request system process ?`:

```
request system process ?
Possible completions:
  terminate            Terminate the process
slice02@srx1> request system process    
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: Junos help, B typed `request system process terminate ?`:

```
request system process terminate ?
Possible completions:
  <process-id>         Process ID (1..99999)
slice02@srx1> request system process terminate                          
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: Junos help, B typed `show system processes ?`:

```
show system processes ?
Possible completions:
  <[Enter]>            Execute this command
  brief                Display brief output
  detail               Display detailed output
  extensive            Display extensive output
  health               Show process health information
  resource-limits      Show process resource limits
  summary              Display summary output
  wide                 Display information even if wider than 80 columns
  |                    Pipe through a command
slice02@srx1> show system processes                                    
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: Junos help, B typed `start shell ?`:

```
start shell ?
Possible completions:
  <[Enter]>            Execute this command
  audit-sh             Start Bourne-style shell (ash - with syslogging)
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14930 14107 root   sshd: slice02 [priv] (sshd)
14932 14930 remote sshd: remote@0 (sshd)
14939 14107 root   sshd: slice03 [priv] (sshd)
14941 14939 remote sshd: remote@1 (sshd)
14944 14107 root   sshd: slice012 [priv] (sshd)
14946 14944 remote sshd: remote@2 (sshd)
15659 14107 root   sshd: slice01 [priv] (sshd)
15661 15659 remote sshd: remote@notty (sshd)
15665 14107 root   sshd: slice01 [priv] (sshd)
15667 15665 remote sshd: remote@notty (sshd)
16019 14107 root   sshd: slice01 [priv] (sshd)
16021 16019 remote sshd: remote@notty (sshd)
16025 14107 root   sshd: slice01 [priv] (sshd)
16028 16025 remote sshd: remote@notty (sshd)
17530 14107 root   sshd: slice01 [priv] (sshd)
17532 17530 remote sshd: remote@notty (sshd)
17536 14107 root   sshd: slice01 [priv] (sshd)
17539 17536 remote sshd: remote@notty (sshd)
18995 14107 root   sshd: slice01 [priv] (sshd)
18997 18995 remote sshd: remote@notty (sshd)
19000 14107 root   sshd: slice01 [priv] (sshd)
19003 19000 remote sshd: remote@notty (sshd)
20450 14107 root   sshd: slice01 [priv] (sshd)
20452 20450 remote sshd: remote@notty (sshd)
20455 14107 root   sshd: slice01 [priv] (sshd)
20458 20455 remote sshd: remote@notty (sshd)
22007 14107 root   sshd: slice01 [priv] (sshd)
22009 22007 remote sshd: remote@notty (sshd)
22026 14107 root   sshd: slice01 [priv] (sshd)
22029 22026 remote sshd: remote@notty (sshd)
23555 14107 root   sshd: slice01 [priv] (sshd)
23557 23555 remote sshd: remote@3 (sshd)
23560 14107 root   sshd: slice01 [priv] (sshd)
23563 23560 remote sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.39928                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.39916                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.42334                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.42332                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49136                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49126                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46276                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46272                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44536                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44534                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57860                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57848                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52850                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.52836                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41420                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41412                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41396                           ESTABLISHED

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 15659`: back after 100ms (err <nil>):

```
request system process terminate 15659 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 15665`: back after 100ms (err <nil>):

```
request system process terminate 15665 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 16019`: back after 300ms (err <nil>):

```
request system process terminate 16019 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 16025`: back after 300ms (err <nil>):

```
request system process terminate 16025 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 17530`: back after 300ms (err <nil>):

```
request system process terminate 17530 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 17536`: back after 300ms (err <nil>):

```
request system process terminate 17536 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 18995`: back after 300ms (err <nil>):

```
request system process terminate 18995 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 19000`: back after 300ms (err <nil>):

```
request system process terminate 19000 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 20450`: back after 300ms (err <nil>):

```
request system process terminate 20450 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 20455`: back after 300ms (err <nil>):

```
request system process terminate 20455 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 22007`: back after 300ms (err <nil>):

```
request system process terminate 22007 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 22026`: back after 300ms (err <nil>):

```
request system process terminate 22026 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 23555`: back after 300ms (err <nil>):

```
request system process terminate 23555 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 23560`: back after 300ms (err <nil>):

```
request system process terminate 23560 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: the listing again (`show system processes | match "sshd: slice01 \[priv"`) holds 0 lines of slice01's:

```
show system processes | match "sshd: slice01 \[priv" 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: this client's session ended true after 3.8s; OpenSSH's session ended true; this client's connection still answers a keepalive: false; OpenSSH master: running false (Control socket connect(<LONG>): No such file or directory)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: a new session channel on the connection: refused: EOF

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: a second new session channel: refused: EOF

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B's view after:

```
show system users 
 2:27AM  up 13 mins, 3 users, load averages: 0.68, 0.64, 0.46
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:15AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:15AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:15AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: false; OpenSSH master running: false (Control socket connect(<LONG>): No such file or directory)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: pty shell refused; exec refused; ControlMaster channel refused

(e): break-glass typed `request system process terminate 24208`: back after 300ms (err <nil>):

```
request system process terminate 24208 

breakglass@srx1>
```

(e) after (request system process terminate <pid of `sshd: <name> [priv]`>): A's session ended true, the connection gone true

(e) A's session: {Ended:true TransportDown:true After:301.517643ms TransportAfter:301.561334ms}; the break-glass session still runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

