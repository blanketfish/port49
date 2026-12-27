# L106 — juniper_vsrx

- **Date measured:** 2026-12-27
- **Platform:** juniper_vsrx (containerlab node `vsrx1`, 172.100.100.22)
- **Image version:** vSRX3 21.4R3.15 (`vrnetlab/juniper_vsrx:21.4R3.15`)
- **Topology:** `tests/lab/topologies/vsrx.clab.yml`
- **Capture:** `tests/lab/evidence/L106-juniper_vsrx.pcap` — 5088 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L106-juniper_vsrx.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `4a0a4836cf4254f0e6854529a8e9242b6456854a-dirty`, `PORT49_LAB_PLATFORMS=vsrx`, `-run ^TestL106$`

## Claim

How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's survive, and which of a user's two sessions the command closes (spec §15 L106).

## Observation

**Measured:** `request system logout user slice01` closed A's session (its channel ended 500ms after Enter); with two of A's sessions open that command did not work as typed and `request system logout terminal pts/2` closed one, and `request system logout user slice01 all` the other; the unrelated user's session stayed; that left A's SSH connection up and a new channel on it ran commands, so `request system process terminate <pid of `sshd: <name> [priv]`>` ends the connection too.

lab scaffolding: `set system login user remote class super-user` for the run (the template is p49-readonly otherwise), put back after

sessions before the revocation, as B sees them:

```
show system users 
 1:42AM  up 55 secs, 3 users, load averages: 2.51, 0.77, 0.29
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:42AM      - -cli (cli)    

slice02@srx1>
```

(a) `port49 revoke --principal user:alice@slice.port49.test` exit 0:

```
target: user:alice@slice.port49.test (subject slice_operator)
lift it with `port49 revoke --lift` and the same principal or certificate (it needs api: lift_revocations and a press of your security key)
not reached, on a platform that never asks port49 about a command (close these on the device): vsrx1 (slice01)
```

(a) A's open session after the revocation runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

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

(b): `request system logout user slice01` typed: back after 500ms (the closing session ended false, err <nil>):

```
request system logout user slice01 
logout-user: done

slice02@srx1>
```

(b) the sessions after:

```
show system users 
 1:42AM  up 1 min, 2 users, load averages: 2.18, 0.78, 0.30
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    

slice02@srx1>
```

(b) after the close: B's session runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...); C's: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(c) A's agent ended: false; a mint for A after the close: port49 tk: the session is over: this principal was revoked at 2026-12-27T01:42:21Z; nothing is minted for it until an operator lifts the revocation (port49 revoke --lift) (exit: exit status 1)

(d) lift: ok true: lifted the revocation of user:alice@slice.port49.test (in force since 2026-12-27T01:42:21Z); mints are made for it again unless another revocation stands (port49 revoke --list). Contexts it marked stay revoked until a login with a tk minted from now joins them

(d) sessions with A's two and C's one:

```
show system users 
 1:42AM  up 1 min, 4 users, load averages: 2.15, 0.82, 0.32
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:42AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:42AM      - -cli (cli)    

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
 1:43AM  up 2 mins, 4 users, load averages: 1.96, 0.92, 0.38
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:42AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:42AM      - -cli (cli)    

slice02@srx1>
```

(d): `show log messages | last 40`:

```
show log messages | last 40 | no-more 
Dec 27 01:42:59  srx1 chassisd[27931]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 01:42:59  srx1 Node for service control ifl 71, is already present
Dec 27 01:42:59  srx1 mib2d[27964]: SNMP_TRAP_LINK_UP: ifIndex 513, ifAdminStatus up(1), ifOperStatus up(1), ifName mt-0/0/0
Dec 27 01:43:01  srx1 chassisd[27931]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 01:43:01  srx1 chassisd[27931]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 01:43:01  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 01:43:03  srx1 chassisd[27931]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 01:43:03  srx1 chassisd[27931]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 01:43:03  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 01:43:05  srx1 chassisd[27931]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 01:43:05  srx1 chassisd[27931]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 01:43:05  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 01:43:07  srx1 chassisd[27931]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 01:43:07  srx1 chassisd[27931]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 01:43:07  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 01:43:09  srx1 chassisd[27931]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 01:43:09  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 01:43:09  srx1 chassisd[27931]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 01:43:11  srx1 craftd[27948]:  Minor alarm set, License for feature Virtual Appliance(119) is about to expire
Dec 27 01:43:11  srx1 alarmd[27939]: Alarm set: License id=0, color=YELLOW, class=CHASSIS, reason=License for feature Virtual Appliance(119) is about to expire
Dec 27 01:43:11  srx1 alarmd[27939]: LICENSE_NEARING_EXPIRY: License for feature Virtual Appliance(119) expires in 60 days. Contact Juniper partner or account team.
Dec 27 01:43:11  srx1 craftd[27948]:  Minor alarm set, License for feature VCPU Scale(292) is about to expire
Dec 27 01:43:11  srx1 alarmd[27939]: Alarm set: License id=0, color=YELLOW, class=CHASSIS, reason=License for feature VCPU Scale(292) is about to expire
Dec 27 01:43:11  srx1 alarmd[27939]: LICENSE_NEARING_EXPIRY: License for feature VCPU Scale(292) expires in 60 days. Contact Juniper partner or account team.
Dec 27 01:43:11  srx1 chassisd[27931]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 01:43:11  srx1 chassisd[27931]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 01:43:11  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 01:43:12  srx1 mib2d[27964]: SNMP_TRAP_LINK_UP: ifIndex 514, ifAdminStatus up(1), ifOperStatus up(1), ifName lt-0/0/0
Dec 27 01:43:13  srx1 chassisd[27931]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 01:43:13  srx1 chassisd[27931]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 01:43:13  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 01:43:15  srx1 chassisd[27931]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 01:43:15  srx1 chassisd[27931]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 01:43:15  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 01:43:18  srx1 chassisd[27931]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 01:43:18  srx1 chassisd[27931]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 01:43:18  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 01:43:20  srx1 chassisd[27931]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 01:43:20  srx1 chassisd[27931]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
---(more 100%)---                                        Dec 27 01:43:20  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0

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

(d) after: A's first session {Ended:true TransportDown:false After:100.110781ms TransportAfter:0s}, A's second {Ended:true TransportDown:false After:100.272851ms TransportAfter:0s}, C's ended false and runs `show version` true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(d) sessions after:

```
show system users 
 1:43AM  up 2 mins, 2 users, load averages: 1.69, 0.94, 0.40
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    

slice02@srx1>
```

(f): sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:43AM  up 2 mins, 4 users, load averages: 1.69, 0.94, 0.40
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:43AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:43AM      - -cli (cli)    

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
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f): `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
29041  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29043  -  S        0:00.01 sshd: remote@0 (sshd)
29047  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29049  -  S        0:00.00 sshd: remote@1 (sshd)
29522  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29524  -  I        0:00.00 sshd: remote@notty (sshd)
29528  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29530  -  S        0:00.00 sshd: remote@notty (sshd)
29827  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
29829  -  S        0:00.00 sshd: remote@2 (sshd)
29832  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
29835  -  S        0:00.00 sshd: remote@3 (sshd)

slice02@srx1>
```

(f): `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29041 27969 root   sshd: slice02 [priv] (sshd)
29043 29041 remote sshd: remote@0 (sshd)
29047 27969 root   sshd: slice03 [priv] (sshd)
29049 29047 remote sshd: remote@1 (sshd)
29522 27969 root   sshd: slice01 [priv] (sshd)
29524 29522 remote sshd: remote@notty (sshd)
29528 27969 root   sshd: slice01 [priv] (sshd)
29530 29528 remote sshd: remote@notty (sshd)
29827 27969 root   sshd: slice01 [priv] (sshd)
29829 29827 remote sshd: remote@2 (sshd)
29832 27969 root   sshd: slice01 [priv] (sshd)
29835 29832 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f): `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.56277                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.60487                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.61231                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.57936                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33004                           ESTABLISHED
tcp4       0      0  10.0.0.15.57120                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.54920                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.32994                           ESTABLISHED
tcp4       0      0  10.0.0.15.65404                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.52690                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46748                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46734                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.53184                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.53182                           ESTABLISHED

slice02@srx1>
```

(f): B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f): B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f): this client's session ended true after 100ms; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3609889))

(f): pty shell on the new channel: opened, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>", ran show version: true

(f): exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>"

(f): port49d recorded for slice01 while the new channels were tried: 

(f): B's view after:

```
show system users 
 1:44AM  up 3 mins, 2 users, load averages: 1.83, 1.07, 0.47
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    

slice02@srx1>
```

(f): 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3609889))

(f): afterwards B's own session runs `show version`: true; the unrelated user's: true

(f): pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:45AM  up 4 mins, 4 users, load averages: 1.53, 1.13, 0.53
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:45AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:45AM      - -cli (cli)    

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
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
29041  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29043  -  S        0:00.01 sshd: remote@0 (sshd)
29047  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29049  -  S        0:00.01 sshd: remote@1 (sshd)
29522  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29524  -  I        0:00.00 sshd: remote@notty (sshd)
29528  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29530  -  I        0:00.00 sshd: remote@notty (sshd)
29827  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29829  -  S        0:00.01 sshd: remote@notty (sshd)
29832  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29835  -  I        0:00.01 sshd: remote@notty (sshd)
30709  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
30711  -  S        0:00.00 sshd: remote@2 (sshd)
30714  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
30717  -  S        0:00.00 sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29041 27969 root   sshd: slice02 [priv] (sshd)
29043 29041 remote sshd: remote@0 (sshd)
29047 27969 root   sshd: slice03 [priv] (sshd)
29049 29047 remote sshd: remote@1 (sshd)
29522 27969 root   sshd: slice01 [priv] (sshd)
29524 29522 remote sshd: remote@notty (sshd)
29528 27969 root   sshd: slice01 [priv] (sshd)
29530 29528 remote sshd: remote@notty (sshd)
29827 27969 root   sshd: slice01 [priv] (sshd)
29829 29827 remote sshd: remote@notty (sshd)
29832 27969 root   sshd: slice01 [priv] (sshd)
29835 29832 remote sshd: remote@notty (sshd)
30709 27969 root   sshd: slice01 [priv] (sshd)
30711 30709 remote sshd: remote@2 (sshd)
30714 27969 root   sshd: slice01 [priv] (sshd)
30717 30714 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.56177                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.54325                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.59543                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44916                           ESTABLISHED
tcp4       0      0  10.0.0.15.63804                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.53611                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44910                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33004                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.32994                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46748                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46734                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.53184                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.53182                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29522`: back after 100ms (err <nil>):

```
request system logout pid 29522 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29528`: back after 100ms (err <nil>):

```
request system logout pid 29528 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29827`: back after 100ms (err <nil>):

```
request system logout pid 29827 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29832`: back after 100ms (err <nil>):

```
request system logout pid 29832 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 30709`: back after 100ms (err <nil>):

```
request system logout pid 30709 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 30714`: back after 100ms (err <nil>):

```
request system logout pid 30714 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: this client's session ended false after 0s; OpenSSH's session ended false; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3610465))

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: pty shell on the new channel: opened, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>", ran show version: true

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B's view after:

```
show system users 
 1:46AM  up 5 mins, 4 users, load averages: 1.51, 1.21, 0.62
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      1 -cli (cli)    
slice01  pts/2    172.100.100.1                    1:45AM      1 -cli (cli)    
slice01  pts/3    172.100.100.1                    1:45AM      1 -cli (cli)    

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3610465))

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout pid <pid of the `sshd: remote@N` child>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:47AM  up 6 mins, 6 users, load averages: 1.78, 1.34, 0.70
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:45AM      2 -cli (cli)    
slice01  pts/3    172.100.100.1                    1:45AM      2 -cli (cli)    
slice01  pts/4    172.100.100.1                    1:47AM      - -cli (cli)    
slice01  pts/5    172.100.100.1                    1:47AM      - -cli (cli)    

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
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
29041  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29043  -  S        0:00.02 sshd: remote@0 (sshd)
29047  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29049  -  S        0:00.01 sshd: remote@1 (sshd)
29522  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29524  -  I        0:00.00 sshd: remote@notty (sshd)
29528  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29530  -  I        0:00.00 sshd: remote@notty (sshd)
29827  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29829  -  I        0:00.01 sshd: remote@notty (sshd)
29832  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29835  -  I        0:00.01 sshd: remote@notty (sshd)
30709  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30711  -  S        0:00.01 sshd: remote@2 (sshd)
30714  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30717  -  I        0:00.01 sshd: remote@3 (sshd)
31565  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
31567  -  S        0:00.00 sshd: remote@4 (sshd)
31570  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
31573  -  S        0:00.00 sshd: remote@5 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29041 27969 root   sshd: slice02 [priv] (sshd)
29043 29041 remote sshd: remote@0 (sshd)
29047 27969 root   sshd: slice03 [priv] (sshd)
29049 29047 remote sshd: remote@1 (sshd)
29522 27969 root   sshd: slice01 [priv] (sshd)
29524 29522 remote sshd: remote@notty (sshd)
29528 27969 root   sshd: slice01 [priv] (sshd)
29530 29528 remote sshd: remote@notty (sshd)
29827 27969 root   sshd: slice01 [priv] (sshd)
29829 29827 remote sshd: remote@notty (sshd)
29832 27969 root   sshd: slice01 [priv] (sshd)
29835 29832 remote sshd: remote@notty (sshd)
30709 27969 root   sshd: slice01 [priv] (sshd)
30711 30709 remote sshd: remote@2 (sshd)
30714 27969 root   sshd: slice01 [priv] (sshd)
30717 30714 remote sshd: remote@3 (sshd)
31565 27969 root   sshd: slice01 [priv] (sshd)
31567 31565 remote sshd: remote@4 (sshd)
31570 27969 root   sshd: slice01 [priv] (sshd)
31573 31570 remote sshd: remote@5 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.59248                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.55155                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46026                           ESTABLISHED
tcp4       0      0  10.0.0.15.49545                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.50360                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.56349                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46012                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44916                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44910                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33004                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.32994                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46748                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46734                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.53184                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.53182                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 30711`: back after 100ms (err <nil>):

```
request system logout pid 30711 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 30717`: back after 100ms (err <nil>):

```
request system logout pid 30717 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 31567`: back after 100ms (err <nil>):

```
request system logout pid 31567 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 31573`: back after 100ms (err <nil>):

```
request system logout pid 31573 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: this client's session ended false after 0s; OpenSSH's session ended false; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3611006))

(f) with request system logout pid <pid of the `sshd: remote@N` child>: pty shell on the new channel: opened, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>", ran show version: true

(f) with request system logout pid <pid of the `sshd: remote@N` child>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B's view after:

```
show system users 
 1:49AM  up 8 mins, 6 users, load averages: 1.43, 1.32, 0.76
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      1 -cli (cli)    
slice01  pts/2    172.100.100.1                    1:45AM      3 -cli (cli)    
slice01  pts/3    172.100.100.1                    1:45AM      3 -cli (cli)    
slice01  pts/4    172.100.100.1                    1:47AM      1 -cli (cli)    
slice01  pts/5    172.100.100.1                    1:47AM      1 -cli (cli)    

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3611006))

(f) with request system logout pid <pid of the `sshd: remote@N` child>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout pid <pid of the `sshd: remote@N` child>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:50AM  up 9 mins, 8 users, load averages: 1.71, 1.45, 0.84
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:45AM      4 -cli (cli)    
slice01  pts/3    172.100.100.1                    1:45AM      4 -cli (cli)    
slice01  pts/4    172.100.100.1                    1:47AM      2 -cli (cli)    
slice01  pts/5    172.100.100.1                    1:47AM      2 -cli (cli)    
slice01  pts/6    172.100.100.1                    1:50AM      - -cli (cli)    
slice01  pts/7    172.100.100.1                    1:50AM      - -cli (cli)    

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
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
29041  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29043  -  S        0:00.03 sshd: remote@0 (sshd)
29047  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29049  -  S        0:00.01 sshd: remote@1 (sshd)
29522  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29524  -  I        0:00.00 sshd: remote@notty (sshd)
29528  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29530  -  I        0:00.00 sshd: remote@notty (sshd)
29827  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29829  -  I        0:00.01 sshd: remote@notty (sshd)
29832  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29835  -  I        0:00.01 sshd: remote@notty (sshd)
30709  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30711  -  I        0:00.01 sshd: remote@2 (sshd)
30714  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30717  -  I        0:00.01 sshd: remote@3 (sshd)
31565  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31567  -  S        0:00.01 sshd: remote@4 (sshd)
31570  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31573  -  I        0:00.01 sshd: remote@5 (sshd)
32425  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
32427  -  S        0:00.00 sshd: remote@6 (sshd)
32430  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
32433  -  S        0:00.00 sshd: remote@7 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29041 27969 root   sshd: slice02 [priv] (sshd)
29043 29041 remote sshd: remote@0 (sshd)
29047 27969 root   sshd: slice03 [priv] (sshd)
29049 29047 remote sshd: remote@1 (sshd)
29522 27969 root   sshd: slice01 [priv] (sshd)
29524 29522 remote sshd: remote@notty (sshd)
29528 27969 root   sshd: slice01 [priv] (sshd)
29530 29528 remote sshd: remote@notty (sshd)
29827 27969 root   sshd: slice01 [priv] (sshd)
29829 29827 remote sshd: remote@notty (sshd)
29832 27969 root   sshd: slice01 [priv] (sshd)
29835 29832 remote sshd: remote@notty (sshd)
30709 27969 root   sshd: slice01 [priv] (sshd)
30711 30709 remote sshd: remote@2 (sshd)
30714 27969 root   sshd: slice01 [priv] (sshd)
30717 30714 remote sshd: remote@3 (sshd)
31565 27969 root   sshd: slice01 [priv] (sshd)
31567 31565 remote sshd: remote@4 (sshd)
31570 27969 root   sshd: slice01 [priv] (sshd)
31573 31570 remote sshd: remote@5 (sshd)
32425 27969 root   sshd: slice01 [priv] (sshd)
32427 32425 remote sshd: remote@6 (sshd)
32430 27969 root   sshd: slice01 [priv] (sshd)
32433 32430 remote sshd: remote@7 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.56638                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.57664                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.52387                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.57564                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.43074                           ESTABLISHED
tcp4       0      0  10.0.0.15.63048                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.43060                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46026                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46012                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44916                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44910                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33004                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.32994                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46748                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46734                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.53184                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.53182                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29522`: back after 100ms (err <nil>):

```
request system logout pid 29522 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29528`: back after 100ms (err <nil>):

```
request system logout pid 29528 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29827`: back after 100ms (err <nil>):

```
request system logout pid 29827 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29832`: back after 100ms (err <nil>):

```
request system logout pid 29832 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 30709`: back after 100ms (err <nil>):

```
request system logout pid 30709 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 30714`: back after 100ms (err <nil>):

```
request system logout pid 30714 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 31565`: back after 100ms (err <nil>):

```
request system logout pid 31565 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 31570`: back after 100ms (err <nil>):

```
request system logout pid 31570 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 32425`: back after 100ms (err <nil>):

```
request system logout pid 32425 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 32430`: back after 100ms (err <nil>):

```
request system logout pid 32430 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: this client's session ended true after 1.1s; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3611594))

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: pty shell on the new channel: opened, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>", ran show version: true

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B's view after:

```
show system users 
 1:50AM  up 10 mins, 2 users, load averages: 1.49, 1.42, 0.86
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3611594))

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:51AM  up 11 mins, 4 users, load averages: 1.36, 1.40, 0.89
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:51AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:51AM      - -cli (cli)    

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
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
29041  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29043  -  S        0:00.04 sshd: remote@0 (sshd)
29047  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29049  -  S        0:00.01 sshd: remote@1 (sshd)
29522  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29524  -  I        0:00.00 sshd: remote@notty (sshd)
29528  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29530  -  I        0:00.00 sshd: remote@notty (sshd)
29827  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29829  -  I        0:00.01 sshd: remote@notty (sshd)
29832  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29835  -  I        0:00.01 sshd: remote@notty (sshd)
30709  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30711  -  I        0:00.01 sshd: remote@notty (sshd)
30714  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30717  -  I        0:00.01 sshd: remote@notty (sshd)
31565  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31567  -  I        0:00.01 sshd: remote@notty (sshd)
31570  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31573  -  I        0:00.01 sshd: remote@notty (sshd)
32425  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32427  -  S        0:00.01 sshd: remote@notty (sshd)
32430  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32433  -  I        0:00.01 sshd: remote@notty (sshd)
33335  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
33337  -  S        0:00.00 sshd: remote@2 (sshd)
33340  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
33343  -  S        0:00.00 sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29041 27969 root   sshd: slice02 [priv] (sshd)
29043 29041 remote sshd: remote@0 (sshd)
29047 27969 root   sshd: slice03 [priv] (sshd)
29049 29047 remote sshd: remote@1 (sshd)
29522 27969 root   sshd: slice01 [priv] (sshd)
29524 29522 remote sshd: remote@notty (sshd)
29528 27969 root   sshd: slice01 [priv] (sshd)
29530 29528 remote sshd: remote@notty (sshd)
29827 27969 root   sshd: slice01 [priv] (sshd)
29829 29827 remote sshd: remote@notty (sshd)
29832 27969 root   sshd: slice01 [priv] (sshd)
29835 29832 remote sshd: remote@notty (sshd)
30709 27969 root   sshd: slice01 [priv] (sshd)
30711 30709 remote sshd: remote@notty (sshd)
30714 27969 root   sshd: slice01 [priv] (sshd)
30717 30714 remote sshd: remote@notty (sshd)
31565 27969 root   sshd: slice01 [priv] (sshd)
31567 31565 remote sshd: remote@notty (sshd)
31570 27969 root   sshd: slice01 [priv] (sshd)
31573 31570 remote sshd: remote@notty (sshd)
32425 27969 root   sshd: slice01 [priv] (sshd)
32427 32425 remote sshd: remote@notty (sshd)
32430 27969 root   sshd: slice01 [priv] (sshd)
32433 32430 remote sshd: remote@notty (sshd)
33335 27969 root   sshd: slice01 [priv] (sshd)
33337 33335 remote sshd: remote@2 (sshd)
33340 27969 root   sshd: slice01 [priv] (sshd)
33343 33340 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50720                           ESTABLISHED
tcp4       0      0  10.0.0.15.58039                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.56295                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.65016                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.54422                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50704                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.43074                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.43060                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46026                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46012                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44916                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44910                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33004                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.32994                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46748                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46734                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.53184                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.53182                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 33337`: back after 100ms (err <nil>):

```
request system logout pid 33337 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B typed `request system logout pid 33343`: back after 100ms (err <nil>):

```
request system logout pid 33343 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: this client's session ended true after 300ms; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3611996))

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: pty shell on the new channel: opened, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>", ran show version: true

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B's view after:

```
show system users 
 1:52AM  up 11 mins, 2 users, load averages: 1.66, 1.46, 0.93
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3611996))

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 1:53AM  up 12 mins, 4 users, load averages: 1.56, 1.47, 0.97
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    
slice01  pts/2    172.100.100.1                    1:53AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    1:53AM      - -cli (cli)    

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
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell                         
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: " | no-more`:

```
show system processes | match "sshd: " | no-more 
29041  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29043  -  S        0:00.05 sshd: remote@0 (sshd)
29047  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29049  -  S        0:00.01 sshd: remote@1 (sshd)
29522  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29524  -  I        0:00.00 sshd: remote@notty (sshd)
29528  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29530  -  I        0:00.00 sshd: remote@notty (sshd)
29827  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29829  -  I        0:00.01 sshd: remote@notty (sshd)
29832  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29835  -  I        0:00.01 sshd: remote@notty (sshd)
30709  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30711  -  I        0:00.01 sshd: remote@notty (sshd)
30714  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30717  -  I        0:00.01 sshd: remote@notty (sshd)
31565  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31567  -  I        0:00.01 sshd: remote@notty (sshd)
31570  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31573  -  I        0:00.01 sshd: remote@notty (sshd)
32425  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32427  -  I        0:00.01 sshd: remote@notty (sshd)
32430  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32433  -  I        0:00.01 sshd: remote@notty (sshd)
33335  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
33337  -  S        0:00.01 sshd: remote@notty (sshd)
33340  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
33343  -  I        0:00.01 sshd: remote@notty (sshd)
34232  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
34234  -  S        0:00.00 sshd: remote@2 (sshd)
34237  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
34240  -  S        0:00.00 sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29041 27969 root   sshd: slice02 [priv] (sshd)
29043 29041 remote sshd: remote@0 (sshd)
29047 27969 root   sshd: slice03 [priv] (sshd)
29049 29047 remote sshd: remote@1 (sshd)
29522 27969 root   sshd: slice01 [priv] (sshd)
29524 29522 remote sshd: remote@notty (sshd)
29528 27969 root   sshd: slice01 [priv] (sshd)
29530 29528 remote sshd: remote@notty (sshd)
29827 27969 root   sshd: slice01 [priv] (sshd)
29829 29827 remote sshd: remote@notty (sshd)
29832 27969 root   sshd: slice01 [priv] (sshd)
29835 29832 remote sshd: remote@notty (sshd)
30709 27969 root   sshd: slice01 [priv] (sshd)
30711 30709 remote sshd: remote@notty (sshd)
30714 27969 root   sshd: slice01 [priv] (sshd)
30717 30714 remote sshd: remote@notty (sshd)
31565 27969 root   sshd: slice01 [priv] (sshd)
31567 31565 remote sshd: remote@notty (sshd)
31570 27969 root   sshd: slice01 [priv] (sshd)
31573 31570 remote sshd: remote@notty (sshd)
32425 27969 root   sshd: slice01 [priv] (sshd)
32427 32425 remote sshd: remote@notty (sshd)
32430 27969 root   sshd: slice01 [priv] (sshd)
32433 32430 remote sshd: remote@notty (sshd)
33335 27969 root   sshd: slice01 [priv] (sshd)
33337 33335 remote sshd: remote@notty (sshd)
33340 27969 root   sshd: slice01 [priv] (sshd)
33343 33340 remote sshd: remote@notty (sshd)
34232 27969 root   sshd: slice01 [priv] (sshd)
34234 34232 remote sshd: remote@2 (sshd)
34237 27969 root   sshd: slice01 [priv] (sshd)
34240 34237 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.59923                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.56540                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.54197                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57314                           ESTABLISHED
tcp4       0      0  10.0.0.15.55106                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57308                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50720                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50704                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.43074                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.43060                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46026                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46012                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44916                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.44910                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33004                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.32994                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46748                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.46734                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.53184                           ESTABLISHED
tcp4       0    164  10.0.0.15.22                                  172.100.100.1.53182                           ESTABLISHED

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 29522`: back after 100ms (err <nil>):

```
request system process terminate 29522 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 29528`: back after 100ms (err <nil>):

```
request system process terminate 29528 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 29827`: back after 100ms (err <nil>):

```
request system process terminate 29827 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 29832`: back after 100ms (err <nil>):

```
request system process terminate 29832 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 30709`: back after 100ms (err <nil>):

```
request system process terminate 30709 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 30714`: back after 100ms (err <nil>):

```
request system process terminate 30714 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 31565`: back after 100ms (err <nil>):

```
request system process terminate 31565 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 31570`: back after 300ms (err <nil>):

```
request system process terminate 31570 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 32425`: back after 300ms (err <nil>):

```
request system process terminate 32425 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 32430`: back after 300ms (err <nil>):

```
request system process terminate 32430 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 33335`: back after 300ms (err <nil>):

```
request system process terminate 33335 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 33340`: back after 300ms (err <nil>):

```
request system process terminate 33340 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 34232`: back after 300ms (err <nil>):

```
request system process terminate 34232 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 34237`: back after 300ms (err <nil>):

```
request system process terminate 34237 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: this client's session ended true after 2.8s; OpenSSH's session ended true; this client's connection still answers a keepalive: false; OpenSSH master: running false (Control socket connect(<LONG>): No such file or directory)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: a new session channel on the connection: refused: EOF

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: a second new session channel: refused: EOF

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B's view after:

```
show system users 
 1:53AM  up 13 mins, 2 users, load averages: 1.44, 1.45, 0.97
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    1:42AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    1:42AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: false; OpenSSH master running: false (Control socket connect(<LONG>): No such file or directory)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: pty shell refused; exec refused; ControlMaster channel refused

(e): break-glass typed `request system process terminate 34573`: back after 300ms (err <nil>):

```
request system process terminate 34573 

breakglass@srx1>
```

(e) after (request system process terminate <pid of `sshd: <name> [priv]`>): A's session ended true, the connection gone true

(e) A's session: {Ended:true TransportDown:true After:302.11498ms TransportAfter:302.148172ms}; the break-glass session still runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

