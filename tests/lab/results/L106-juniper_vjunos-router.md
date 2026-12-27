# L106 — juniper_vjunos-router

- **Date measured:** 2026-12-27
- **Platform:** juniper_vjunos-router (containerlab node `srx1`, 172.100.100.21)
- **Image version:** vJunos-router 23.4R2-S2.1 (`vrnetlab/juniper_vjunos-router:23.4R2-S2.1`)
- **Topology:** `tests/lab/topologies/vjunos.clab.yml`
- **Capture:** `tests/lab/evidence/L106-juniper_vjunos-router.pcap` — 4886 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L106-juniper_vjunos-router.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `4a0a4836cf4254f0e6854529a8e9242b6456854a-dirty`, `PORT49_LAB_PLATFORMS=vjunos`, `-run ^TestL106$`

## Claim

How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's survive, and which of a user's two sessions the command closes (spec §15 L106).

## Observation

**Measured:** `request system logout user slice01` closed A's session (its channel ended 100ms after Enter); with two of A's sessions open that command did not work as typed and `request system logout terminal pts/2` closed one, and `request system logout user slice01 all` the other; the unrelated user's session stayed; that left A's SSH connection up and a new channel on it ran commands, so `request system process terminate <pid of `sshd: <name> [priv]`>` ends the connection too.

lab scaffolding: `set system login user remote class super-user` for the run (the template is p49-readonly otherwise), put back after

sessions before the revocation, as B sees them:

```
show system users 
 1:28AM  up 1 min, 3 users, load averages: 2.21, 0.83, 0.32
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:28AM      - -cli (cli)    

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
 1:28AM  up 1 min, 2 users, load averages: 1.79, 0.80, 0.32
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    

slice02@srx1>
```

(b) after the close: B's session runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...); C's: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(c) A's agent ended: false; a mint for A after the close: port49 tk: the session is over: this principal was revoked at 2026-12-27T01:28:08Z; nothing is minted for it until an operator lifts the revocation (port49 revoke --lift) (exit: exit status 1)

(d) lift: ok true: lifted the revocation of user:alice@slice.port49.test (in force since 2026-12-27T01:28:08Z); mints are made for it again unless another revocation stands (port49 revoke --list). Contexts it marked stay revoked until a login with a tk minted from now joins them

(d) sessions with A's two and C's one:

```
show system users 
 1:28AM  up 2 mins, 4 users, load averages: 1.60, 0.79, 0.32
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:28AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:28AM      - -cli (cli)    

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
 1:29AM  up 2 mins, 4 users, load averages: 1.24, 0.78, 0.34
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:28AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:28AM      - -cli (cli)    

slice02@srx1>
```

(d): `show log messages | last 40`:

```
show log messages | last 40 | no-more 
Dec 27 01:27:53  srx1 mosquitto[14229]: New client connected from 128.0.0.4 as <LONG> (c1, k0).
Dec 27 01:27:53  srx1 mgd[14346]: UI_EPHEMERAL_COMMIT: User 'root' has requested commit on 'junos-analytics' ephemeral database
Dec 27 01:27:54  srx1 mgd[14346]: <LONG>: commit complete on 'junos-analytics' ephemeral database
Dec 27 01:27:54  srx1 mosquitto[14229]: New connection from 128.0.0.4 on port 51883.
Dec 27 01:27:54  srx1 mosquitto[14229]: New client connected from 128.0.0.4 as <LONG> (c1, k6000).
Dec 27 01:27:54  srx1 jlaunchd[14086]: commit-batch (PID 14327) exited with status=0 Normal Exit
Dec 27 01:27:54  srx1 pfed: <LONG>: <LONG>: registering 2 rows
Dec 27 01:27:54  srx1 transportd[14338]: <LONG>: <LONG>: registering 42 rows
Dec 27 01:27:54  srx1 mgd[14367]: UI_EPHEMERAL_COMMIT: User 'root' has requested commit on 'junos-analytics' ephemeral database
Dec 27 01:27:55  srx1 mosquitto[14229]: New connection from 128.0.0.4 on port 51883.
Dec 27 01:27:55  srx1 mosquitto[14229]: New client connected from 128.0.0.4 as <LONG> (c1, k6000).
Dec 27 01:27:55  srx1 mgd[14367]: <LONG>: commit complete on 'junos-analytics' ephemeral database
Dec 27 01:27:58  srx1 chassisd[14093]: CHASSISD_SNMP_TRAP7: SNMP trap generated: FRU insertion (jnxFruContentsIndex 7, jnxFruL1Index 1, jnxFruL2Index 0, jnxFruL3Index 0, jnxFruName FPC: Virtual FPC @ 0/*/*, jnxFruType 3, jnxFruSlot 0)
Dec 27 01:27:58  srx1 chassisd[14093]: CHASSISD_SNMP_TRAP10: SNMP trap generated: FRU power on (jnxFruContentsIndex 7, jnxFruL1Index 1, jnxFruL2Index 0, jnxFruL3Index 0, jnxFruName FPC: Virtual FPC @ 0/*/*, jnxFruType 3, jnxFruSlot 0, jnxFruOfflineReason 2, jnxFruLastPowerOff 0, jnxFruLastPowerOn 6666)
Dec 27 01:28:00  srx1 sshd: <LONG>: Failed in sending authentication with error connect: Connection refused.
Dec 27 01:28:00  srx1 mgd[14448]: UI_DBASE_LOGIN_EVENT: User 'breakglass' entering configuration mode
Dec 27 01:28:01  srx1 mgd[14448]: UI_COMMIT: User 'breakglass' requested 'commit' operation (comment: none)
Dec 27 01:28:01  srx1 ffp: "dynamic-profiles": No change to profiles
Dec 27 01:28:02  srx1 jlaunchd[14086]: Registered PID 14927(datapath-trace-service): exec_command
Dec 27 01:28:02  srx1 jlaunchd[14086]: datapath-trace-service (PID 14927) started
Dec 27 01:28:02  srx1 jlaunchd[14086]: Registered PID 14927(datapath-trace-service): new process
Dec 27 01:28:02  srx1 jlaunchd[14086]: Registered PID 14928(commit-batch): exec_command
Dec 27 01:28:02  srx1 jlaunchd[14086]: commit-batch (PID 14928) started
Dec 27 01:28:02  srx1 jlaunchd[14086]: Registered PID 14928(commit-batch): new process
Dec 27 01:28:03  srx1 mgd[14448]: UI_COMMIT_COMPLETED:  : commit complete
Dec 27 01:28:03  srx1 mgd[14448]: UI_DBASE_LOGOUT_EVENT: User 'breakglass' exiting configuration mode
Dec 27 01:28:08  srx1 jlaunchd[14086]: commit-batch (PID 14928) exited with status=0 Normal Exit
Dec 27 01:28:19  srx1 rpd[14297]: RPD_RT_HWM_NOTICE: New RIB highwatermark for unique destinations: 16 [2026-12-27 01:27:49]
Dec 27 01:28:19  srx1 rpd[14297]: RPD_RT_HWM_NOTICE: New RIB highwatermark for routes: 17 [2026-12-27 01:27:49]
Dec 27 01:28:19  srx1 rpd[14297]: RPD_RT_HWM_NOTICE: New FIB highwatermark for routes: 2 [2026-12-27 01:27:49]
---(more 100%)---                                        Dec 27 01:28:37  srx1 mgd[14963]: UI_CHILD_EXITED: Child exited: PID 15676, status 1, command '<LONG>'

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

(d) after: A's first session {Ended:true TransportDown:false After:100.166325ms TransportAfter:0s}, A's second {Ended:true TransportDown:false After:100.330007ms TransportAfter:0s}, C's ended false and runs `show version` true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(d) sessions after:

```
show system users 
 1:29AM  up 3 mins, 2 users, load averages: 1.37, 0.85, 0.38
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    

slice02@srx1>
```

(f): sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:29AM  up 3 mins, 4 users, load averages: 1.37, 0.85, 0.38
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:29AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:29AM      - -cli (cli)    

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

(f): `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
14959  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14961  -  S        0:00.02 sshd: remote@0 (sshd)
14964  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14966  -  S        0:00.02 sshd: remote@1 (sshd)
15643  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15645  -  I        0:00.00 sshd: remote@notty (sshd)
15649  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15651  -  S        0:00.00 sshd: remote@notty (sshd)
15994  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
15996  -  S        0:00.00 sshd: remote@2 (sshd)
16000  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
16003  -  S        0:00.00 sshd: remote@3 (sshd)

slice02@srx1>
```

(f): `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14959 14100 root   sshd: slice02 [priv] (sshd)
14961 14959 remote sshd: remote@0 (sshd)
14964 14100 root   sshd: slice03 [priv] (sshd)
14966 14964 remote sshd: remote@1 (sshd)
15643 14100 root   sshd: slice01 [priv] (sshd)
15645 15643 remote sshd: remote@notty (sshd)
15649 14100 root   sshd: slice01 [priv] (sshd)
15651 15649 remote sshd: remote@notty (sshd)
15994 14100 root   sshd: slice01 [priv] (sshd)
15996 15994 remote sshd: remote@2 (sshd)
16000 14100 root   sshd: slice01 [priv] (sshd)
16003 16000 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f): `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41640                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41626                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37132                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37116                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49084                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49082                           ESTABLISHED

slice02@srx1>
```

(f): B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f): B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f): this client's session ended true after 100ms; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3600605))

(f): pty shell on the new channel: opened, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>", ran show version: true

(f): exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>"

(f): port49d recorded for slice01 while the new channels were tried: 

(f): B's view after:

```
show system users 
 1:30AM  up 3 mins, 2 users, load averages: 1.06, 0.83, 0.39
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    

slice02@srx1>
```

(f): 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3600605))

(f): afterwards B's own session runs `show version`: true; the unrelated user's: true

(f): pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:31AM  up 4 mins, 4 users, load averages: 0.49, 0.71, 0.37
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:31AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:31AM      - -cli (cli)    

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

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
14959  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14961  -  S        0:00.04 sshd: remote@0 (sshd)
14964  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14966  -  S        0:00.02 sshd: remote@1 (sshd)
15643  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15645  -  I        0:00.00 sshd: remote@notty (sshd)
15649  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15651  -  I        0:00.00 sshd: remote@notty (sshd)
15994  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15996  -  S        0:00.02 sshd: remote@notty (sshd)
16000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16003  -  I        0:00.02 sshd: remote@notty (sshd)
17305  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
17307  -  S        0:00.00 sshd: remote@2 (sshd)
17310  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
17313  -  S        0:00.00 sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14959 14100 root   sshd: slice02 [priv] (sshd)
14961 14959 remote sshd: remote@0 (sshd)
14964 14100 root   sshd: slice03 [priv] (sshd)
14966 14964 remote sshd: remote@1 (sshd)
15643 14100 root   sshd: slice01 [priv] (sshd)
15645 15643 remote sshd: remote@notty (sshd)
15649 14100 root   sshd: slice01 [priv] (sshd)
15651 15649 remote sshd: remote@notty (sshd)
15994 14100 root   sshd: slice01 [priv] (sshd)
15996 15994 remote sshd: remote@notty (sshd)
16000 14100 root   sshd: slice01 [priv] (sshd)
16003 16000 remote sshd: remote@notty (sshd)
17305 14100 root   sshd: slice01 [priv] (sshd)
17307 17305 remote sshd: remote@2 (sshd)
17310 14100 root   sshd: slice01 [priv] (sshd)
17313 17310 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.57214                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49574                           ESTABLISHED
tcp4       0      0  10.0.0.15.51808                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49558                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41640                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41626                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37132                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37116                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49084                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49082                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 15643`: back after 100ms (err <nil>):

```
request system logout pid 15643 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 15649`: back after 100ms (err <nil>):

```
request system logout pid 15649 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 15994`: back after 100ms (err <nil>):

```
request system logout pid 15994 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 16000`: back after 100ms (err <nil>):

```
request system logout pid 16000 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 17305`: back after 100ms (err <nil>):

```
request system logout pid 17305 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 17310`: back after 100ms (err <nil>):

```
request system logout pid 17310 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: this client's session ended false after 0s; OpenSSH's session ended false; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3601260))

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: pty shell on the new channel: opened, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>", ran show version: true

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B's view after:

```
show system users 
 1:32AM  up 6 mins, 4 users, load averages: 0.69, 0.74, 0.42
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      1 -cli (cli)    
slice01  pts/2    172.100.100.1                    1:31AM      1 -cli (cli)    
slice01  pts/3    172.100.100.1                    1:31AM      1 -cli (cli)    

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3601260))

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout pid <pid of the `sshd: remote@N` child>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:33AM  up 7 mins, 6 users, load averages: 0.64, 0.71, 0.43
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:31AM      2 -cli (cli)    
slice01  pts/3    172.100.100.1                    1:31AM      2 -cli (cli)    
slice01  pts/4    172.100.100.1                    1:33AM      - -cli (cli)    
slice01  pts/5    172.100.100.1                    1:33AM      - -cli (cli)    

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

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
14959  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14961  -  S        0:00.07 sshd: remote@0 (sshd)
14964  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14966  -  S        0:00.03 sshd: remote@1 (sshd)
15643  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15645  -  I        0:00.00 sshd: remote@notty (sshd)
15649  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15651  -  I        0:00.00 sshd: remote@notty (sshd)
15994  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15996  -  I        0:00.02 sshd: remote@notty (sshd)
16000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16003  -  I        0:00.02 sshd: remote@notty (sshd)
17305  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17307  -  S        0:00.01 sshd: remote@2 (sshd)
17310  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17313  -  I        0:00.01 sshd: remote@3 (sshd)
18567  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
18569  -  S        0:00.00 sshd: remote@4 (sshd)
18572  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
18575  -  S        0:00.00 sshd: remote@5 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14959 14100 root   sshd: slice02 [priv] (sshd)
14961 14959 remote sshd: remote@0 (sshd)
14964 14100 root   sshd: slice03 [priv] (sshd)
14966 14964 remote sshd: remote@1 (sshd)
15643 14100 root   sshd: slice01 [priv] (sshd)
15645 15643 remote sshd: remote@notty (sshd)
15649 14100 root   sshd: slice01 [priv] (sshd)
15651 15649 remote sshd: remote@notty (sshd)
15994 14100 root   sshd: slice01 [priv] (sshd)
15996 15994 remote sshd: remote@notty (sshd)
16000 14100 root   sshd: slice01 [priv] (sshd)
16003 16000 remote sshd: remote@notty (sshd)
17305 14100 root   sshd: slice01 [priv] (sshd)
17307 17305 remote sshd: remote@2 (sshd)
17310 14100 root   sshd: slice01 [priv] (sshd)
17313 17310 remote sshd: remote@3 (sshd)
18567 14100 root   sshd: slice01 [priv] (sshd)
18569 18567 remote sshd: remote@4 (sshd)
18572 14100 root   sshd: slice01 [priv] (sshd)
18575 18572 remote sshd: remote@5 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.48810                           ESTABLISHED
tcp4       0      0  10.0.0.15.65199                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.48808                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49574                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49558                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41640                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41626                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37132                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37116                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49084                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49082                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 17307`: back after 100ms (err <nil>):

```
request system logout pid 17307 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 17313`: back after 100ms (err <nil>):

```
request system logout pid 17313 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 18569`: back after 100ms (err <nil>):

```
request system logout pid 18569 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 18575`: back after 100ms (err <nil>):

```
request system logout pid 18575 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: this client's session ended false after 0s; OpenSSH's session ended false; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3601915))

(f) with request system logout pid <pid of the `sshd: remote@N` child>: pty shell on the new channel: opened, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>", ran show version: true

(f) with request system logout pid <pid of the `sshd: remote@N` child>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B's view after:

```
show system users 
 1:35AM  up 8 mins, 6 users, load averages: 0.83, 0.74, 0.46
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      1 -cli (cli)    
slice01  pts/2    172.100.100.1                    1:31AM      3 -cli (cli)    
slice01  pts/3    172.100.100.1                    1:31AM      3 -cli (cli)    
slice01  pts/4    172.100.100.1                    1:33AM      1 -cli (cli)    
slice01  pts/5    172.100.100.1                    1:33AM      1 -cli (cli)    

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3601915))

(f) with request system logout pid <pid of the `sshd: remote@N` child>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout pid <pid of the `sshd: remote@N` child>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:36AM  up 9 mins, 8 users, load averages: 0.76, 0.74, 0.48
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:31AM      4 -cli (cli)    
slice01  pts/3    172.100.100.1                    1:31AM      4 -cli (cli)    
slice01  pts/4    172.100.100.1                    1:33AM      2 -cli (cli)    
slice01  pts/5    172.100.100.1                    1:33AM      2 -cli (cli)    
slice01  pts/6    172.100.100.1                    1:36AM      - -cli (cli)    
slice01  pts/7    172.100.100.1                    1:36AM      - -cli (cli)    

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

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
14959  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14961  -  S        0:00.10 sshd: remote@0 (sshd)
14964  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14966  -  S        0:00.03 sshd: remote@1 (sshd)
15643  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15645  -  I        0:00.00 sshd: remote@notty (sshd)
15649  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15651  -  I        0:00.00 sshd: remote@notty (sshd)
15994  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15996  -  I        0:00.02 sshd: remote@notty (sshd)
16000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16003  -  I        0:00.02 sshd: remote@notty (sshd)
17305  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17307  -  I        0:00.01 sshd: remote@2 (sshd)
17310  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17313  -  I        0:00.01 sshd: remote@3 (sshd)
18567  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18569  -  S        0:00.01 sshd: remote@4 (sshd)
18572  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18575  -  I        0:00.01 sshd: remote@5 (sshd)
19824  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
19826  -  S        0:00.00 sshd: remote@6 (sshd)
19829  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
19832  -  S        0:00.00 sshd: remote@7 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14959 14100 root   sshd: slice02 [priv] (sshd)
14961 14959 remote sshd: remote@0 (sshd)
14964 14100 root   sshd: slice03 [priv] (sshd)
14966 14964 remote sshd: remote@1 (sshd)
15643 14100 root   sshd: slice01 [priv] (sshd)
15645 15643 remote sshd: remote@notty (sshd)
15649 14100 root   sshd: slice01 [priv] (sshd)
15651 15649 remote sshd: remote@notty (sshd)
15994 14100 root   sshd: slice01 [priv] (sshd)
15996 15994 remote sshd: remote@notty (sshd)
16000 14100 root   sshd: slice01 [priv] (sshd)
16003 16000 remote sshd: remote@notty (sshd)
17305 14100 root   sshd: slice01 [priv] (sshd)
17307 17305 remote sshd: remote@2 (sshd)
17310 14100 root   sshd: slice01 [priv] (sshd)
17313 17310 remote sshd: remote@3 (sshd)
18567 14100 root   sshd: slice01 [priv] (sshd)
18569 18567 remote sshd: remote@4 (sshd)
18572 14100 root   sshd: slice01 [priv] (sshd)
18575 18572 remote sshd: remote@5 (sshd)
19824 14100 root   sshd: slice01 [priv] (sshd)
19826 19824 remote sshd: remote@6 (sshd)
19829 14100 root   sshd: slice01 [priv] (sshd)
19832 19829 remote sshd: remote@7 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54040                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54034                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.48810                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.48808                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49574                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49558                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41640                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41626                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37132                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37116                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49084                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49082                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 15643`: back after 100ms (err <nil>):

```
request system logout pid 15643 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 15649`: back after 100ms (err <nil>):

```
request system logout pid 15649 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 15994`: back after 100ms (err <nil>):

```
request system logout pid 15994 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 16000`: back after 100ms (err <nil>):

```
request system logout pid 16000 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 17305`: back after 100ms (err <nil>):

```
request system logout pid 17305 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 17310`: back after 100ms (err <nil>):

```
request system logout pid 17310 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 18567`: back after 100ms (err <nil>):

```
request system logout pid 18567 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 18572`: back after 100ms (err <nil>):

```
request system logout pid 18572 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 19824`: back after 100ms (err <nil>):

```
request system logout pid 19824 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 19829`: back after 100ms (err <nil>):

```
request system logout pid 19829 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: this client's session ended true after 1.1s; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3602584))

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: pty shell on the new channel: opened, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>", ran show version: true

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B's view after:

```
show system users 
 1:36AM  up 10 mins, 2 users, load averages: 0.69, 0.73, 0.48
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3602584))

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:37AM  up 11 mins, 4 users, load averages: 0.49, 0.67, 0.48
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:37AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:37AM      - -cli (cli)    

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

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
14959  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14961  -  S        0:00.15 sshd: remote@0 (sshd)
14964  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14966  -  S        0:00.04 sshd: remote@1 (sshd)
15643  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15645  -  I        0:00.00 sshd: remote@notty (sshd)
15649  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15651  -  I        0:00.00 sshd: remote@notty (sshd)
15994  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15996  -  I        0:00.02 sshd: remote@notty (sshd)
16000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16003  -  I        0:00.02 sshd: remote@notty (sshd)
17305  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17307  -  I        0:00.01 sshd: remote@notty (sshd)
17310  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17313  -  I        0:00.01 sshd: remote@notty (sshd)
18567  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18569  -  I        0:00.01 sshd: remote@notty (sshd)
18572  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18575  -  I        0:00.01 sshd: remote@notty (sshd)
19824  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19826  -  S        0:00.01 sshd: remote@notty (sshd)
19829  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19832  -  I        0:00.01 sshd: remote@notty (sshd)
21186  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
21188  -  S        0:00.00 sshd: remote@2 (sshd)
21191  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
21194  -  S        0:00.00 sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14959 14100 root   sshd: slice02 [priv] (sshd)
14961 14959 remote sshd: remote@0 (sshd)
14964 14100 root   sshd: slice03 [priv] (sshd)
14966 14964 remote sshd: remote@1 (sshd)
15643 14100 root   sshd: slice01 [priv] (sshd)
15645 15643 remote sshd: remote@notty (sshd)
15649 14100 root   sshd: slice01 [priv] (sshd)
15651 15649 remote sshd: remote@notty (sshd)
15994 14100 root   sshd: slice01 [priv] (sshd)
15996 15994 remote sshd: remote@notty (sshd)
16000 14100 root   sshd: slice01 [priv] (sshd)
16003 16000 remote sshd: remote@notty (sshd)
17305 14100 root   sshd: slice01 [priv] (sshd)
17307 17305 remote sshd: remote@notty (sshd)
17310 14100 root   sshd: slice01 [priv] (sshd)
17313 17310 remote sshd: remote@notty (sshd)
18567 14100 root   sshd: slice01 [priv] (sshd)
18569 18567 remote sshd: remote@notty (sshd)
18572 14100 root   sshd: slice01 [priv] (sshd)
18575 18572 remote sshd: remote@notty (sshd)
19824 14100 root   sshd: slice01 [priv] (sshd)
19826 19824 remote sshd: remote@notty (sshd)
19829 14100 root   sshd: slice01 [priv] (sshd)
19832 19829 remote sshd: remote@notty (sshd)
21186 14100 root   sshd: slice01 [priv] (sshd)
21188 21186 remote sshd: remote@2 (sshd)
21191 14100 root   sshd: slice01 [priv] (sshd)
21194 21191 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.49396                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.34728                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.34718                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54040                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54034                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.48810                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.48808                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49574                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49558                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41640                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41626                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37132                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37116                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49084                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49082                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 21188`: back after 100ms (err <nil>):

```
request system logout pid 21188 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 21194`: back after 100ms (err <nil>):

```
request system logout pid 21194 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: this client's session ended true after 300ms; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3603045))

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: pty shell on the new channel: opened, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>", ran show version: true

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B's view after:

```
show system users 
 1:38AM  up 11 mins, 2 users, load averages: 0.33, 0.61, 0.46
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3603045))

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:39AM  up 13 mins, 4 users, load averages: 0.27, 0.55, 0.45
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:39AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:39AM      - -cli (cli)    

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

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
14959  -  Is       0:00.02 sshd: slice02 [priv] (sshd)
14961  -  S        0:00.18 sshd: remote@0 (sshd)
14964  -  Is       0:00.02 sshd: slice03 [priv] (sshd)
14966  -  S        0:00.04 sshd: remote@1 (sshd)
15643  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15645  -  I        0:00.00 sshd: remote@notty (sshd)
15649  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15651  -  I        0:00.00 sshd: remote@notty (sshd)
15994  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
15996  -  I        0:00.02 sshd: remote@notty (sshd)
16000  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
16003  -  I        0:00.02 sshd: remote@notty (sshd)
17305  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17307  -  I        0:00.01 sshd: remote@notty (sshd)
17310  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
17313  -  I        0:00.01 sshd: remote@notty (sshd)
18567  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18569  -  I        0:00.01 sshd: remote@notty (sshd)
18572  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
18575  -  I        0:00.01 sshd: remote@notty (sshd)
19824  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19826  -  I        0:00.01 sshd: remote@notty (sshd)
19829  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
19832  -  I        0:00.01 sshd: remote@notty (sshd)
21186  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
21188  -  S        0:00.02 sshd: remote@notty (sshd)
21191  -  Is       0:00.02 sshd: slice01 [priv] (sshd)
21194  -  I        0:00.01 sshd: remote@notty (sshd)
22508  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
22510  -  S        0:00.00 sshd: remote@2 (sshd)
22513  -  Ss       0:00.02 sshd: slice01 [priv] (sshd)
22516  -  S        0:00.00 sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14959 14100 root   sshd: slice02 [priv] (sshd)
14961 14959 remote sshd: remote@0 (sshd)
14964 14100 root   sshd: slice03 [priv] (sshd)
14966 14964 remote sshd: remote@1 (sshd)
15643 14100 root   sshd: slice01 [priv] (sshd)
15645 15643 remote sshd: remote@notty (sshd)
15649 14100 root   sshd: slice01 [priv] (sshd)
15651 15649 remote sshd: remote@notty (sshd)
15994 14100 root   sshd: slice01 [priv] (sshd)
15996 15994 remote sshd: remote@notty (sshd)
16000 14100 root   sshd: slice01 [priv] (sshd)
16003 16000 remote sshd: remote@notty (sshd)
17305 14100 root   sshd: slice01 [priv] (sshd)
17307 17305 remote sshd: remote@notty (sshd)
17310 14100 root   sshd: slice01 [priv] (sshd)
17313 17310 remote sshd: remote@notty (sshd)
18567 14100 root   sshd: slice01 [priv] (sshd)
18569 18567 remote sshd: remote@notty (sshd)
18572 14100 root   sshd: slice01 [priv] (sshd)
18575 18572 remote sshd: remote@notty (sshd)
19824 14100 root   sshd: slice01 [priv] (sshd)
19826 19824 remote sshd: remote@notty (sshd)
19829 14100 root   sshd: slice01 [priv] (sshd)
19832 19829 remote sshd: remote@notty (sshd)
21186 14100 root   sshd: slice01 [priv] (sshd)
21188 21186 remote sshd: remote@notty (sshd)
21191 14100 root   sshd: slice01 [priv] (sshd)
21194 21191 remote sshd: remote@notty (sshd)
22508 14100 root   sshd: slice01 [priv] (sshd)
22510 22508 remote sshd: remote@2 (sshd)
22513 14100 root   sshd: slice01 [priv] (sshd)
22516 22513 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.35694                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.35688                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.34728                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.34718                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54040                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54034                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.48810                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.48808                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49574                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49558                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41640                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.41626                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37132                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37116                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49084                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.49082                           ESTABLISHED

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 15643`: back after 100ms (err <nil>):

```
request system process terminate 15643 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 15649`: back after 100ms (err <nil>):

```
request system process terminate 15649 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 15994`: back after 100ms (err <nil>):

```
request system process terminate 15994 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 16000`: back after 100ms (err <nil>):

```
request system process terminate 16000 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 17305`: back after 100ms (err <nil>):

```
request system process terminate 17305 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 17310`: back after 100ms (err <nil>):

```
request system process terminate 17310 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 18567`: back after 100ms (err <nil>):

```
request system process terminate 18567 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 18572`: back after 100ms (err <nil>):

```
request system process terminate 18572 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 19824`: back after 100ms (err <nil>):

```
request system process terminate 19824 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 19829`: back after 300ms (err <nil>):

```
request system process terminate 19829 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 21186`: back after 300ms (err <nil>):

```
request system process terminate 21186 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 21191`: back after 300ms (err <nil>):

```
request system process terminate 21191 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 22508`: back after 300ms (err <nil>):

```
request system process terminate 22508 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 22513`: back after 300ms (err <nil>):

```
request system process terminate 22513 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: this client's session ended true after 2.4s; OpenSSH's session ended true; this client's connection still answers a keepalive: false; OpenSSH master: running false (Control socket connect(<LONG>): No such file or directory)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: a new session channel on the connection: refused: EOF

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: a second new session channel: refused: EOF

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B's view after:

```
show system users 
 1:39AM  up 13 mins, 2 users, load averages: 0.19, 0.51, 0.44
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:28AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:28AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: false; OpenSSH master running: false (Control socket connect(<LONG>): No such file or directory)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: pty shell refused; exec refused; ControlMaster channel refused

(e): break-glass typed `request system process terminate 22964`: back after 300ms (err <nil>):

```
request system process terminate 22964 

breakglass@srx1>
```

(e) after (request system process terminate <pid of `sshd: <name> [priv]`>): A's session ended true, the connection gone true

(e) A's session: {Ended:true TransportDown:true After:302.144405ms TransportAfter:302.197503ms}; the break-glass session still runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

