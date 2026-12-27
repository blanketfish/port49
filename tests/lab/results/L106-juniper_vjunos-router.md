# L106 — juniper_vjunos-router

- **Date measured:** 2026-12-26
- **Platform:** juniper_vjunos-router (containerlab node `srx1`, 172.100.100.21)
- **Image version:** vJunos-router 23.4R2-S2.1 (`vrnetlab/juniper_vjunos-router:23.4R2-S2.1`)
- **Topology:** `tests/lab/topologies/vjunos.clab.yml`
- **Capture:** `tests/lab/evidence/L106-juniper_vjunos-router.pcap` — 1702 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L106-juniper_vjunos-router.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `041cc5795d8421a0f694b6037ddbdc0c286bb34d`, `PORT49_LAB_PLATFORMS=vjunos`, `-run ^TestL106$`

## Claim

How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's survive, and which of a user's two sessions the command closes (spec §15 L106).

## Observation

**Measured:** `request system logout user slice01` closed A's session (its channel ended 100ms after Enter); with two of A's sessions open that command did not work as typed and `request system logout terminal pts/2` closed one, and `request system logout user slice01 all` the other; the unrelated user's session stayed; that left A's SSH connection up and a new channel on it ran commands, so `start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done"` ends the connection too.

lab scaffolding: `set system login user remote class super-user` for the run (the template is p49-readonly otherwise), put back after

sessions before the revocation, as B sees them:

```
show system users 
11:49PM  up 1 min, 3 users, load averages: 2.66, 0.93, 0.36
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    11:49PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    11:49PM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    11:49PM     - -cli (cli)    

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
11:50PM  up 1 min, 2 users, load averages: 2.15, 0.90, 0.36
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    11:49PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    11:49PM     - -cli (cli)    

slice02@srx1>
```

(b) after the close: B's session runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...); C's: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(c) A's agent ended: false; a mint for A after the close: port49 tk: the session is over: this principal was revoked at 2026-12-26T23:49:53Z; nothing is minted for it until an operator lifts the revocation (port49 revoke --lift) (exit: exit status 1)

(d) lift: ok true: lifted the revocation of user:alice@slice.port49.test (in force since 2026-12-26T23:49:53Z); mints are made for it again unless another revocation stands (port49 revoke --list). Contexts it marked stay revoked until a login with a tk minted from now joins them

(d) sessions with A's two and C's one:

```
show system users 
11:50PM  up 2 mins, 4 users, load averages: 1.75, 0.87, 0.35
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    11:49PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    11:49PM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    11:50PM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    11:50PM     - -cli (cli)    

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
11:50PM  up 2 mins, 4 users, load averages: 1.23, 0.83, 0.36
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    11:49PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    11:49PM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    11:50PM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    11:50PM     - -cli (cli)    

slice02@srx1>
```

(d): `show log messages | last 40`:

```
show log messages | last 40 | no-more 
Dec 26 23:49:43  srx1 mgd[14348]: UI_EPHEMERAL_COMMIT: User 'root' has requested commit on 'junos-analytics' ephemeral database
Dec 26 23:49:43  srx1 mosquitto[14221]: New connection from 128.0.0.4 on port 51883.
Dec 26 23:49:43  srx1 mosquitto[14221]: New client connected from 128.0.0.4 as <LONG> (c1, k6000).
Dec 26 23:49:43  srx1 mgd[14348]: <LONG>: commit complete on 'junos-analytics' ephemeral database
Dec 26 23:49:43  srx1 jlaunchd[14086]: commit-batch (PID 14327) exited with status=0 Normal Exit
Dec 26 23:49:44  srx1 pfed: <LONG>: <LONG>: registering 2 rows
Dec 26 23:49:44  srx1 transportd[14338]: <LONG>: <LONG>: registering 42 rows
Dec 26 23:49:44  srx1 mgd[14369]: UI_EPHEMERAL_COMMIT: User 'root' has requested commit on 'junos-analytics' ephemeral database
Dec 26 23:49:44  srx1 mosquitto[14221]: New connection from 128.0.0.4 on port 51883.
Dec 26 23:49:44  srx1 mosquitto[14221]: New client connected from 128.0.0.4 as <LONG> (c1, k6000).
Dec 26 23:49:44  srx1 mgd[14369]: <LONG>: commit complete on 'junos-analytics' ephemeral database
Dec 26 23:49:45  srx1 dot1xd[14347]: <LONG>: Ifstate Sync Done. Task: knl Ifstate
Dec 26 23:49:46  srx1 sshd: <LONG>: Failed in sending authentication with error connect: Connection refused.
Dec 26 23:49:47  srx1 mgd[14410]: UI_DBASE_LOGIN_EVENT: User 'breakglass' entering configuration mode
Dec 26 23:49:47  srx1 mgd[14410]: UI_COMMIT: User 'breakglass' requested 'commit' operation (comment: none)
Dec 26 23:49:47  srx1 ffp: "dynamic-profiles": No change to profiles
Dec 26 23:49:48  srx1 jlaunchd[14086]: Registered PID 14881(datapath-trace-service): exec_command
Dec 26 23:49:48  srx1 jlaunchd[14086]: datapath-trace-service (PID 14881) started
Dec 26 23:49:48  srx1 jlaunchd[14086]: Registered PID 14881(datapath-trace-service): new process
Dec 26 23:49:48  srx1 jlaunchd[14086]: Registered PID 14882(commit-batch): exec_command
Dec 26 23:49:48  srx1 jlaunchd[14086]: commit-batch (PID 14882) started
Dec 26 23:49:48  srx1 jlaunchd[14086]: Registered PID 14882(commit-batch): new process
Dec 26 23:49:48  srx1 mgd[14410]: UI_COMMIT_COMPLETED:  : commit complete
Dec 26 23:49:48  srx1 chassisd[14095]: CHASSISD_SNMP_TRAP7: SNMP trap generated: FRU insertion (jnxFruContentsIndex 7, jnxFruL1Index 1, jnxFruL2Index 0, jnxFruL3Index 0, jnxFruName FPC: Virtual FPC @ 0/*/*, jnxFruType 3, jnxFruSlot 0)
Dec 26 23:49:48  srx1 chassisd[14095]: CHASSISD_SNMP_TRAP10: SNMP trap generated: FRU power on (jnxFruContentsIndex 7, jnxFruL1Index 1, jnxFruL2Index 0, jnxFruL3Index 0, jnxFruName FPC: Virtual FPC @ 0/*/*, jnxFruType 3, jnxFruSlot 0, jnxFruOfflineReason 2, jnxFruLastPowerOff 0, jnxFruLastPowerOn 6760)
Dec 26 23:49:48  srx1 mgd[14410]: UI_DBASE_LOGOUT_EVENT: User 'breakglass' exiting configuration mode
Dec 26 23:49:53  srx1 jlaunchd[14086]: commit-batch (PID 14882) exited with status=0 Normal Exit
Dec 26 23:50:08  srx1 rpd[14296]: RPD_RT_HWM_NOTICE: New RIB highwatermark for unique destinations: 16 [2026-12-26 23:49:39]
Dec 26 23:50:08  srx1 rpd[14296]: RPD_RT_HWM_NOTICE: New RIB highwatermark for routes: 17 [2026-12-26 23:49:39]
Dec 26 23:50:09  srx1 rpd[14296]: RPD_RT_HWM_NOTICE: New FIB highwatermark for routes: 2 [2026-12-26 23:49:39]
---(more 100%)---                                        Dec 26 23:50:22  srx1 mgd[14933]: UI_CHILD_EXITED: Child exited: PID 15679, status 1, command '<LONG>'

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

(d) after: A's first session {Ended:true TransportDown:false After:101.192113ms TransportAfter:0s}, A's second {Ended:true TransportDown:false After:101.230745ms TransportAfter:0s}, C's ended false and runs `show version` true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

(d) sessions after:

```
show system users 
11:51PM  up 3 mins, 2 users, load averages: 0.81, 0.76, 0.34
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    11:49PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    11:49PM     - -cli (cli)    

slice02@srx1>
```

(f): sessions with A's two new logins (this client and OpenSSH):

```
show system users 
11:51PM  up 3 mins, 4 users, load averages: 0.81, 0.76, 0.34
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    11:49PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    11:49PM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    11:51PM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    11:51PM     - -cli (cli)    

slice02@srx1>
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
slice02@srx1> start shell    
```

(f): `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14929 14107 root   sshd: slice02 [priv] (sshd)
14931 14929 remote sshd: remote@0 (sshd)
14935 14107 root   sshd: slice03 [priv] (sshd)
14940 14935 remote sshd: remote@1 (sshd)
15648 14107 root   sshd: slice01 [priv] (sshd)
15650 15648 remote sshd: remote@notty (sshd)
15654 14107 root   sshd: slice01 [priv] (sshd)
15656 15654 remote sshd: remote@notty (sshd)
15998 14107 root   sshd: slice01 [priv] (sshd)
16000 15998 remote sshd: remote@2 (sshd)
16005 14107 root   sshd: slice01 [priv] (sshd)
16008 16005 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f): `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.52564                               172.100.100.1.49                              SYN_SENT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51544                           ESTABLISHED
tcp4       0      0  10.0.0.15.64085                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51538                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37338                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37334                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.59176                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.59164                           ESTABLISHED

slice02@srx1>
```

(f): B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f): B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f): this client's session ended true after 100ms; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3461968))

(f): pty shell on the new channel: opened, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>", ran show version: true

(f): exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 23.4R2-S2.1 Kernel 64-bit  <LONG>"

(f): port49d recorded for slice01 while the new channels were tried: 

(f): B's view after:

```
show system users 
11:51PM  up 3 mins, 2 users, load averages: 0.87, 0.78, 0.36
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    11:49PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    11:49PM     - -cli (cli)    

slice02@srx1>
```

(f): 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3461968))

(f): pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": sessions with A's two new logins (this client and OpenSSH):

```
show system users 
11:52PM  up 4 mins, 4 users, load averages: 0.52, 0.69, 0.35
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    11:49PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    11:49PM     1 -cli (cli)    
slice01  pts/2    172.100.100.1                    11:52PM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    11:52PM     - -cli (cli)    

slice02@srx1>
```

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": Junos help, B typed `start shell ?`:

```
start shell ?
Possible completions:
  <[Enter]>            Execute this command
  audit-sh             Start Bourne-style shell (ash - with syslogging)
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell    
```

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
14929 14107 root   sshd: slice02 [priv] (sshd)
14931 14929 remote sshd: remote@0 (sshd)
14935 14107 root   sshd: slice03 [priv] (sshd)
14940 14935 remote sshd: remote@1 (sshd)
15648 14107 root   sshd: slice01 [priv] (sshd)
15650 15648 remote sshd: remote@notty (sshd)
15654 14107 root   sshd: slice01 [priv] (sshd)
15656 15654 remote sshd: remote@notty (sshd)
15998 14107 root   sshd: slice01 [priv] (sshd)
16000 15998 remote sshd: remote@notty (sshd)
16005 14107 root   sshd: slice01 [priv] (sshd)
16008 16005 remote sshd: remote@notty (sshd)
16906 14107 root   sshd: slice01 [priv] (sshd)
16908 16906 remote sshd: remote@2 (sshd)
16911 14107 root   sshd: slice01 [priv] (sshd)
16914 16911 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.43736                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.43722                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51544                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51538                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37338                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.37334                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.59176                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.59164                           ESTABLISHED

slice02@srx1>
```

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": B typed `start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: slice01 .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done"`: back after 100ms (err <nil>):

```
start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: slice01 .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done" 

slice02@srx1>
```

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": this client's session ended true after 100ms; OpenSSH's session ended true; this client's connection still answers a keepalive: false; OpenSSH master: running false (Control socket connect(<LONG>): No such file or directory)

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": a new session channel on the connection: refused: EOF

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": a second new session channel: refused: EOF

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": port49d recorded for slice01 while the new channels were tried: 

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": B's view after:

```
show system users 
11:52PM  up 4 mins, 2 users, load averages: 0.47, 0.68, 0.35
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    11:49PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    11:49PM     1 -cli (cli)    

slice02@srx1>
```

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": 60 s later: this client's connection answers a keepalive: false; OpenSSH master running: false (Control socket connect(<LONG>): No such file or directory)

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": pty shell refused; exec refused; ControlMaster channel refused

(e): `request system logout user slice01` typed: back after 100ms (the closing session ended false, err <nil>):

```
request system logout user slice01 
logout-user: done

breakglass@srx1>
```

(e) A's session: {Ended:true TransportDown:false After:100.986883ms TransportAfter:0s}; the break-glass session still runs `show version`: true (show version Hostname: srx1 Model: vmx Junos: 23.4R2-S2.1 JUNOS OS Kernel 64-bit [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG>] JUNOS Packet Forwarding Engine Simulation Package [<LONG>] JUNOS sflow mx [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] ...)

