# L106 — juniper_vsrx

- **Date measured:** 2026-12-27
- **Platform:** juniper_vsrx (containerlab node `vsrx1`, 172.100.100.22)
- **Image version:** vSRX3 21.4R3.15 (`vrnetlab/juniper_vsrx:21.4R3.15`)
- **Topology:** `tests/lab/topologies/vsrx.clab.yml`
- **Capture:** `tests/lab/evidence/L106-juniper_vsrx.pcap` — 5210 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L106-juniper_vsrx.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `00242b53ed4c80f0eb7fe3474c5b3a522891b70e-dirty`, `PORT49_LAB_PLATFORMS=vsrx`, `-run ^TestL106$`

## Claim

How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's survive, and which of a user's two sessions the command closes (spec §15 L106).

## Observation

**Measured:** `request system logout user slice01` closed A's session (its channel ended 100ms after Enter); with two of A's sessions open that command did not work as typed and `request system logout terminal pts/3` closed one, and `request system logout user slice01 all` the other; the unrelated user's session stayed; that left A's SSH connection up and a new channel on it ran commands, so `request system process terminate <pid of `sshd: <name> [priv]`>` ends the connection too.

lab scaffolding: `set system login user remote class super-user` for the run (the template is p49-readonly otherwise), put back after

sessions before the revocation, as B sees them:

```
show system users 
 2:29AM  up 1 min, 4 users, load averages: 3.28, 1.03, 0.39
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:29AM      - -cli (cli)    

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

(b): `request system logout user slice01` typed: back after 100ms (the closing session ended false, err <nil>):

```
request system logout user slice01 
logout-user: done

slice02@srx1>
```

(b) the sessions after:

```
show system users 
 2:30AM  up 1 min, 3 users, load averages: 2.93, 1.03, 0.40
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      - -cli (cli)    

slice02@srx1>
```

(b) after the close: B's session runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...); C's: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(c) A's agent ended: false; a mint for A after the close: port49 tk: the session is over: this principal was revoked at 2026-12-27T02:29:59Z; nothing is minted for it until an operator lifts the revocation (port49 revoke --lift) (exit: exit status 1)

(d) lift: ok true: lifted the revocation of user:alice@slice.port49.test (in force since 2026-12-27T02:29:59Z); mints are made for it again unless another revocation stands (port49 revoke --list). Contexts it marked stay revoked until a login with a tk minted from now joins them

(d) sessions with A's two and C's one:

```
show system users 
 2:30AM  up 1 min, 5 users, load averages: 2.72, 1.04, 0.41
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:30AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:30AM      - -cli (cli)    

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
 2:30AM  up 2 mins, 5 users, load averages: 2.08, 1.07, 0.44
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      1 -cli (cli)    
slice01  pts/3    172.100.100.1                    2:30AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:30AM      - -cli (cli)    

slice02@srx1>
```

(d): `show log messages | last 40`:

```
show log messages | last 40 | no-more 
Dec 27 02:30:36  srx1 chassisd[27921]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 02:30:36  srx1 chassisd[27921]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 02:30:36  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 02:30:38  srx1 chassisd[27921]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 02:30:38  srx1 chassisd[27921]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 02:30:38  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 02:30:40  srx1 chassisd[27921]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 02:30:40  srx1 chassisd[27921]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 02:30:40  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 02:30:42  srx1 craftd[27931]:  Minor alarm set, License for feature Virtual Appliance(119) is about to expire
Dec 27 02:30:42  srx1 alarmd[27924]: Alarm set: License id=0, color=YELLOW, class=CHASSIS, reason=License for feature Virtual Appliance(119) is about to expire
Dec 27 02:30:42  srx1 alarmd[27924]: LICENSE_NEARING_EXPIRY: License for feature Virtual Appliance(119) expires in 60 days. Contact Juniper partner or account team.
Dec 27 02:30:42  srx1 craftd[27931]:  Minor alarm set, License for feature VCPU Scale(292) is about to expire
Dec 27 02:30:42  srx1 alarmd[27924]: Alarm set: License id=0, color=YELLOW, class=CHASSIS, reason=License for feature VCPU Scale(292) is about to expire
Dec 27 02:30:42  srx1 alarmd[27924]: LICENSE_NEARING_EXPIRY: License for feature VCPU Scale(292) expires in 60 days. Contact Juniper partner or account team.
Dec 27 02:30:43  srx1 chassisd[27921]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 02:30:43  srx1 chassisd[27921]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 02:30:43  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 02:30:45  srx1 chassisd[27921]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 02:30:45  srx1 chassisd[27921]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 02:30:45  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 02:30:45  srx1 mib2d[27951]: SNMP_TRAP_LINK_UP: ifIndex 514, ifAdminStatus up(1), ifOperStatus up(1), ifName lt-0/0/0
Dec 27 02:30:47  srx1 chassisd[27921]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 02:30:47  srx1 chassisd[27921]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 02:30:47  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 02:30:49  srx1 chassisd[27921]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 02:30:49  srx1 chassisd[27921]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 02:30:49  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 02:30:51  srx1 chassisd[27921]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 02:30:51  srx1 chassisd[27921]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 02:30:51  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 02:30:53  srx1 chassisd[27921]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 02:30:53  srx1 chassisd[27921]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 02:30:53  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 02:30:55  srx1 chassisd[27921]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 02:30:55  srx1 chassisd[27921]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 02:30:55  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 02:30:57  srx1 chassisd[27921]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 02:30:57  srx1 chassisd[27921]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
---(more 100%)---                                        Dec 27 02:30:57  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0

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

(d) after: A's first session {Ended:true TransportDown:false After:100.639361ms TransportAfter:0s}, A's second {Ended:true TransportDown:false After:100.430936ms TransportAfter:0s}, C's ended false and runs `show version` true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(d) sessions after:

```
show system users 
 2:31AM  up 2 mins, 3 users, load averages: 2.12, 1.16, 0.49
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      1 -cli (cli)    

slice02@srx1>
```

(f): `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f): `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f): `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
29057  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29060  -  S        0:00.01 sshd: remote@0 (sshd)
29064  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29066  -  S        0:00.00 sshd: remote@1 (sshd)
29069  -  Is       0:00.01 sshd: slice012 [priv] (sshd)
29071  -  I        0:00.00 sshd: remote@2 (sshd)
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29547  -  S        0:00.00 sshd: remote@notty (sshd)
29551  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
29553  -  S        0:00.00 sshd: remote@notty (sshd)
29863  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
29865  -  S        0:00.00 sshd: remote@3 (sshd)
29868  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
29871  -  S        0:00.00 sshd: remote@4 (sshd)

slice02@srx1>
```

(f): the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f): sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:31AM  up 2 mins, 5 users, load averages: 2.12, 1.16, 0.49
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      1 -cli (cli)    
slice01  pts/3    172.100.100.1                    2:31AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:31AM      - -cli (cli)    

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

(f): `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29057 27962 root   sshd: slice02 [priv] (sshd)
29060 29057 remote sshd: remote@0 (sshd)
29064 27962 root   sshd: slice03 [priv] (sshd)
29066 29064 remote sshd: remote@1 (sshd)
29069 27962 root   sshd: slice012 [priv] (sshd)
29071 29069 remote sshd: remote@2 (sshd)
29545 27962 root   sshd: slice01 [priv] (sshd)
29547 29545 remote sshd: remote@notty (sshd)
29551 27962 root   sshd: slice01 [priv] (sshd)
29553 29551 remote sshd: remote@notty (sshd)
29863 27962 root   sshd: slice01 [priv] (sshd)
29865 29863 remote sshd: remote@3 (sshd)
29868 27962 root   sshd: slice01 [priv] (sshd)
29871 29868 remote sshd: remote@4 (sshd)

slice02@srx1>
```

(f): `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.63176                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.60398                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.57316                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.53422                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33994                           ESTABLISHED
tcp4       0      0  10.0.0.15.56193                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33986                           ESTABLISHED
tcp4       0      0  10.0.0.15.54606                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.49791                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50770                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50760                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51958                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51942                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51938                           ESTABLISHED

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
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f): this client's session ended true after 100ms; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3675208))

(f): pty shell on the new channel: opened, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>", ran show version: true

(f): exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>"

(f): port49d recorded for slice01 while the new channels were tried: 

(f): B's view after:

```
show system users 
 2:32AM  up 3 mins, 3 users, load averages: 1.89, 1.20, 0.53
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      2 -cli (cli)    

slice02@srx1>
```

(f): 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3675208))

(f): the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(f): afterwards B's own session runs `show version`: true; the unrelated user's: true

(f): pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
29057  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29060  -  S        0:00.01 sshd: remote@0 (sshd)
29064  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29066  -  S        0:00.00 sshd: remote@1 (sshd)
29069  -  Is       0:00.01 sshd: slice012 [priv] (sshd)
29071  -  S        0:00.00 sshd: remote@2 (sshd)
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29547  -  I        0:00.00 sshd: remote@notty (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29553  -  I        0:00.00 sshd: remote@notty (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29865  -  S        0:00.01 sshd: remote@notty (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29871  -  I        0:00.01 sshd: remote@notty (sshd)
30865  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
30867  -  S        0:00.00 sshd: remote@3 (sshd)
30870  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
30873  -  S        0:00.00 sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:33AM  up 4 mins, 5 users, load averages: 1.58, 1.24, 0.60
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:33AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:33AM      - -cli (cli)    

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

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29057 27962 root   sshd: slice02 [priv] (sshd)
29060 29057 remote sshd: remote@0 (sshd)
29064 27962 root   sshd: slice03 [priv] (sshd)
29066 29064 remote sshd: remote@1 (sshd)
29069 27962 root   sshd: slice012 [priv] (sshd)
29071 29069 remote sshd: remote@2 (sshd)
29545 27962 root   sshd: slice01 [priv] (sshd)
29547 29545 remote sshd: remote@notty (sshd)
29551 27962 root   sshd: slice01 [priv] (sshd)
29553 29551 remote sshd: remote@notty (sshd)
29863 27962 root   sshd: slice01 [priv] (sshd)
29865 29863 remote sshd: remote@notty (sshd)
29868 27962 root   sshd: slice01 [priv] (sshd)
29871 29868 remote sshd: remote@notty (sshd)
30865 27962 root   sshd: slice01 [priv] (sshd)
30867 30865 remote sshd: remote@3 (sshd)
30870 27962 root   sshd: slice01 [priv] (sshd)
30873 30870 remote sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.52012                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.61917                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.61506                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.63674                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.61627                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.55236                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.54647                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.59467                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.47942                           ESTABLISHED
tcp4       0      0  10.0.0.15.52922                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.60947                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.47936                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33994                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33986                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50770                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50760                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51958                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51942                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51938                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29545`: back after 100ms (err <nil>):

```
request system logout pid 29545 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29551`: back after 100ms (err <nil>):

```
request system logout pid 29551 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29863`: back after 100ms (err <nil>):

```
request system logout pid 29863 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29868`: back after 100ms (err <nil>):

```
request system logout pid 29868 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 30865`: back after 100ms (err <nil>):

```
request system logout pid 30865 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 30870`: back after 100ms (err <nil>):

```
request system logout pid 30870 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: the listing again (`show system processes | match "sshd: slice01 \[priv"`) holds 6 lines of slice01's:

```
show system processes | match "sshd: slice01 \[priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: this client's session ended false after 0s; OpenSSH's session ended false; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3675497))

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: pty shell on the new channel: opened, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>", ran show version: true

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>"

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: B's view after:

```
show system users 
 2:34AM  up 6 mins, 5 users, load averages: 1.45, 1.36, 0.71
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      1 -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      1 -cli (cli)    
slice01  pts/3    172.100.100.1                    2:33AM      1 -cli (cli)    
slice01  pts/4    172.100.100.1                    2:33AM      1 -cli (cli)    

slice02@srx1>
```

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3675497))

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout pid <pid of `sshd: <name> [priv]`>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31841  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
31846  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31841  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
31846  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
29057  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29060  -  S        0:00.02 sshd: remote@0 (sshd)
29064  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29066  -  S        0:00.01 sshd: remote@1 (sshd)
29069  -  Is       0:00.01 sshd: slice012 [priv] (sshd)
29071  -  S        0:00.00 sshd: remote@2 (sshd)
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29547  -  I        0:00.00 sshd: remote@notty (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29553  -  I        0:00.00 sshd: remote@notty (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29865  -  I        0:00.01 sshd: remote@notty (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29871  -  I        0:00.01 sshd: remote@notty (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30867  -  S        0:00.01 sshd: remote@3 (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30873  -  I        0:00.01 sshd: remote@4 (sshd)
31841  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
31843  -  S        0:00.00 sshd: remote@5 (sshd)
31846  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
31849  -  S        0:00.00 sshd: remote@6 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f) with request system logout pid <pid of the `sshd: remote@N` child>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:35AM  up 7 mins, 7 users, load averages: 1.34, 1.33, 0.73
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:33AM      2 -cli (cli)    
slice01  pts/4    172.100.100.1                    2:33AM      2 -cli (cli)    
slice01  pts/5    172.100.100.1                    2:35AM      - -cli (cli)    
slice01  pts/6    172.100.100.1                    2:35AM      - -cli (cli)    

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

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29057 27962 root   sshd: slice02 [priv] (sshd)
29060 29057 remote sshd: remote@0 (sshd)
29064 27962 root   sshd: slice03 [priv] (sshd)
29066 29064 remote sshd: remote@1 (sshd)
29069 27962 root   sshd: slice012 [priv] (sshd)
29071 29069 remote sshd: remote@2 (sshd)
29545 27962 root   sshd: slice01 [priv] (sshd)
29547 29545 remote sshd: remote@notty (sshd)
29551 27962 root   sshd: slice01 [priv] (sshd)
29553 29551 remote sshd: remote@notty (sshd)
29863 27962 root   sshd: slice01 [priv] (sshd)
29865 29863 remote sshd: remote@notty (sshd)
29868 27962 root   sshd: slice01 [priv] (sshd)
29871 29868 remote sshd: remote@notty (sshd)
30865 27962 root   sshd: slice01 [priv] (sshd)
30867 30865 remote sshd: remote@3 (sshd)
30870 27962 root   sshd: slice01 [priv] (sshd)
30873 30870 remote sshd: remote@4 (sshd)
31841 27962 root   sshd: slice01 [priv] (sshd)
31843 31841 remote sshd: remote@5 (sshd)
31846 27962 root   sshd: slice01 [priv] (sshd)
31849 31846 remote sshd: remote@6 (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.58314                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.61863                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.61925                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57336                           ESTABLISHED
tcp4       0      0  10.0.0.15.63478                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.61937                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.49491                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.56577                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.58277                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33330                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.47942                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.47936                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33994                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33986                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50770                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50760                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51958                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51942                           ESTABLISHED
tcp4       0    492  10.0.0.15.22                                  172.100.100.1.51938                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout pid <pid of the `sshd: remote@N` child>: the listing again (`show system processes | match "sshd: slice01 \[priv"`) holds 8 lines of slice01's:

```
show system processes | match "sshd: slice01 \[priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31841  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31846  -  Is       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: this client's session ended false after 0s; OpenSSH's session ended false; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3676136))

(f) with request system logout pid <pid of the `sshd: remote@N` child>: pty shell on the new channel: opened, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>", ran show version: true

(f) with request system logout pid <pid of the `sshd: remote@N` child>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>"

(f) with request system logout pid <pid of the `sshd: remote@N` child>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout pid <pid of the `sshd: remote@N` child>: B's view after:

```
show system users 
 2:36AM  up 8 mins, 7 users, load averages: 0.96, 1.21, 0.75
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      1 -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      1 -cli (cli)    
slice01  pts/3    172.100.100.1                    2:33AM      3 -cli (cli)    
slice01  pts/4    172.100.100.1                    2:33AM      3 -cli (cli)    
slice01  pts/5    172.100.100.1                    2:35AM      1 -cli (cli)    
slice01  pts/6    172.100.100.1                    2:35AM      1 -cli (cli)    

slice02@srx1>
```

(f) with request system logout pid <pid of the `sshd: remote@N` child>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3676136))

(f) with request system logout pid <pid of the `sshd: remote@N` child>: the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(f) with request system logout pid <pid of the `sshd: remote@N` child>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout pid <pid of the `sshd: remote@N` child>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31841  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31846  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32821  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
32826  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31841  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31846  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32821  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
32826  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
29057  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29060  -  S        0:00.03 sshd: remote@0 (sshd)
29064  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29066  -  S        0:00.01 sshd: remote@1 (sshd)
29069  -  Is       0:00.01 sshd: slice012 [priv] (sshd)
29071  -  S        0:00.00 sshd: remote@2 (sshd)
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29547  -  I        0:00.00 sshd: remote@notty (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29553  -  I        0:00.00 sshd: remote@notty (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29865  -  I        0:00.01 sshd: remote@notty (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29871  -  I        0:00.01 sshd: remote@notty (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30867  -  I        0:00.01 sshd: remote@3 (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30873  -  I        0:00.01 sshd: remote@4 (sshd)
31841  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31843  -  S        0:00.01 sshd: remote@5 (sshd)
31846  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31849  -  I        0:00.01 sshd: remote@6 (sshd)
32821  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
32823  -  S        0:00.00 sshd: remote@7 (sshd)
32826  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
32829  -  S        0:00.00 sshd: remote@8 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:37AM  up 9 mins, 9 users, load averages: 1.12, 1.20, 0.77
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:33AM      4 -cli (cli)    
slice01  pts/4    172.100.100.1                    2:33AM      4 -cli (cli)    
slice01  pts/5    172.100.100.1                    2:35AM      2 -cli (cli)    
slice01  pts/6    172.100.100.1                    2:35AM      2 -cli (cli)    
slice01  pts/7    172.100.100.1                    2:37AM      - -cli (cli)    
slice01  pts/8    172.100.100.1                    2:37AM      - -cli (cli)    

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

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29057 27962 root   sshd: slice02 [priv] (sshd)
29060 29057 remote sshd: remote@0 (sshd)
29064 27962 root   sshd: slice03 [priv] (sshd)
29066 29064 remote sshd: remote@1 (sshd)
29069 27962 root   sshd: slice012 [priv] (sshd)
29071 29069 remote sshd: remote@2 (sshd)
29545 27962 root   sshd: slice01 [priv] (sshd)
29547 29545 remote sshd: remote@notty (sshd)
29551 27962 root   sshd: slice01 [priv] (sshd)
29553 29551 remote sshd: remote@notty (sshd)
29863 27962 root   sshd: slice01 [priv] (sshd)
29865 29863 remote sshd: remote@notty (sshd)
29868 27962 root   sshd: slice01 [priv] (sshd)
29871 29868 remote sshd: remote@notty (sshd)
30865 27962 root   sshd: slice01 [priv] (sshd)
30867 30865 remote sshd: remote@3 (sshd)
30870 27962 root   sshd: slice01 [priv] (sshd)
30873 30870 remote sshd: remote@4 (sshd)
31841 27962 root   sshd: slice01 [priv] (sshd)
31843 31841 remote sshd: remote@5 (sshd)
31846 27962 root   sshd: slice01 [priv] (sshd)
31849 31846 remote sshd: remote@6 (sshd)
32821 27962 root   sshd: slice01 [priv] (sshd)
32823 32821 remote sshd: remote@7 (sshd)
32826 27962 root   sshd: slice01 [priv] (sshd)
32829 32826 remote sshd: remote@8 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.63454                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.53816                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.51006                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.50890                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.49956                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.63072                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.52280                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.55438                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54646                           ESTABLISHED
tcp4       0      0  10.0.0.15.57040                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.59970                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54640                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57336                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33330                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.47942                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.47936                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33994                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33986                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50770                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50760                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51958                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51942                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51938                           ESTABLISHED

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29545`: back after 100ms (err <nil>):

```
request system logout pid 29545 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29551`: back after 100ms (err <nil>):

```
request system logout pid 29551 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29863`: back after 100ms (err <nil>):

```
request system logout pid 29863 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 29868`: back after 100ms (err <nil>):

```
request system logout pid 29868 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 30865`: back after 100ms (err <nil>):

```
request system logout pid 30865 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 30870`: back after 100ms (err <nil>):

```
request system logout pid 30870 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 31841`: back after 100ms (err <nil>):

```
request system logout pid 31841 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 31846`: back after 100ms (err <nil>):

```
request system logout pid 31846 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 32821`: back after 100ms (err <nil>):

```
request system logout pid 32821 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B typed `request system logout pid 32826`: back after 100ms (err <nil>):

```
request system logout pid 32826 
error: pid must be of mgd

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: the listing again (`show system processes | match "sshd: slice01 \[priv"`) holds 10 lines of slice01's:

```
show system processes | match "sshd: slice01 \[priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
31841  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
31846  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
32821  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
32826  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: this client's session ended true after 1.1s; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3676713))

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: pty shell on the new channel: opened, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>", ran show version: true

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>"

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: B's view after:

```
show system users 
 2:38AM  up 10 mins, 3 users, load averages: 1.14, 1.19, 0.79
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3676713))

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31841  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31846  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32821  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32826  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
33854  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
33862  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31841  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31846  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32821  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32826  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
33854  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
33862  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
29057  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29060  -  S        0:00.04 sshd: remote@0 (sshd)
29064  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29066  -  S        0:00.01 sshd: remote@1 (sshd)
29069  -  Is       0:00.01 sshd: slice012 [priv] (sshd)
29071  -  S        0:00.01 sshd: remote@2 (sshd)
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29547  -  I        0:00.00 sshd: remote@notty (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29553  -  I        0:00.00 sshd: remote@notty (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29865  -  I        0:00.01 sshd: remote@notty (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29871  -  I        0:00.01 sshd: remote@notty (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30867  -  I        0:00.01 sshd: remote@notty (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30873  -  I        0:00.01 sshd: remote@notty (sshd)
31841  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31843  -  I        0:00.01 sshd: remote@notty (sshd)
31846  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31849  -  I        0:00.01 sshd: remote@notty (sshd)
32821  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32823  -  S        0:00.01 sshd: remote@notty (sshd)
32826  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32829  -  I        0:00.01 sshd: remote@notty (sshd)
33854  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
33856  -  S        0:00.00 sshd: remote@3 (sshd)
33862  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
33865  -  S        0:00.00 sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:39AM  up 11 mins, 5 users, load averages: 1.04, 1.15, 0.80
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:39AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:39AM      - -cli (cli)    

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

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29057 27962 root   sshd: slice02 [priv] (sshd)
29060 29057 remote sshd: remote@0 (sshd)
29064 27962 root   sshd: slice03 [priv] (sshd)
29066 29064 remote sshd: remote@1 (sshd)
29069 27962 root   sshd: slice012 [priv] (sshd)
29071 29069 remote sshd: remote@2 (sshd)
29545 27962 root   sshd: slice01 [priv] (sshd)
29547 29545 remote sshd: remote@notty (sshd)
29551 27962 root   sshd: slice01 [priv] (sshd)
29553 29551 remote sshd: remote@notty (sshd)
29863 27962 root   sshd: slice01 [priv] (sshd)
29865 29863 remote sshd: remote@notty (sshd)
29868 27962 root   sshd: slice01 [priv] (sshd)
29871 29868 remote sshd: remote@notty (sshd)
30865 27962 root   sshd: slice01 [priv] (sshd)
30867 30865 remote sshd: remote@notty (sshd)
30870 27962 root   sshd: slice01 [priv] (sshd)
30873 30870 remote sshd: remote@notty (sshd)
31841 27962 root   sshd: slice01 [priv] (sshd)
31843 31841 remote sshd: remote@notty (sshd)
31846 27962 root   sshd: slice01 [priv] (sshd)
31849 31846 remote sshd: remote@notty (sshd)
32821 27962 root   sshd: slice01 [priv] (sshd)
32823 32821 remote sshd: remote@notty (sshd)
32826 27962 root   sshd: slice01 [priv] (sshd)
32829 32826 remote sshd: remote@notty (sshd)
33854 27962 root   sshd: slice01 [priv] (sshd)
33856 33854 remote sshd: remote@3 (sshd)
33862 27962 root   sshd: slice01 [priv] (sshd)
33865 33862 remote sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.60079                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.63227                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.62782                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.55686                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.50740                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.62865                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.53379                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.50864                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33306                           ESTABLISHED
tcp4       0      0  10.0.0.15.63748                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33294                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54646                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54640                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57336                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33330                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.47942                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.47936                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33994                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33986                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50770                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50760                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51958                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51942                           ESTABLISHED
tcp4       0    492  10.0.0.15.22                                  172.100.100.1.51938                           ESTABLISHED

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
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31841  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31846  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32821  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32826  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
33854  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
33862  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: this client's session ended true after 100ms; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3677221))

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: pty shell on the new channel: opened, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>", ran show version: true

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>"

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: port49d recorded for slice01 while the new channels were tried: 

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: B's view after:

```
show system users 
 2:40AM  up 11 mins, 3 users, load averages: 1.53, 1.27, 0.85
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3677221))

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 \[priv"` lists:

```
show system processes | match "sshd: slice01 \[priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31841  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31846  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32821  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32826  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
33854  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
33862  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
34882  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
34887  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: slice01 .priv"` lists:

```
show system processes | match "sshd: slice01 .priv" 
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31841  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31846  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32821  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32826  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
33854  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
33862  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
34882  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
34887  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system processes | match "sshd: "` lists:

```
show system processes | match "sshd: " 
29057  -  Is       0:00.01 sshd: slice02 [priv] (sshd)
29060  -  S        0:00.04 sshd: remote@0 (sshd)
29064  -  Is       0:00.01 sshd: slice03 [priv] (sshd)
29066  -  S        0:00.01 sshd: remote@1 (sshd)
29069  -  Is       0:00.01 sshd: slice012 [priv] (sshd)
29071  -  S        0:00.01 sshd: remote@2 (sshd)
29545  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29547  -  I        0:00.00 sshd: remote@notty (sshd)
29551  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29553  -  I        0:00.00 sshd: remote@notty (sshd)
29863  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29865  -  I        0:00.01 sshd: remote@notty (sshd)
29868  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
29871  -  I        0:00.01 sshd: remote@notty (sshd)
30865  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30867  -  I        0:00.01 sshd: remote@notty (sshd)
30870  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
30873  -  I        0:00.01 sshd: remote@notty (sshd)
31841  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31843  -  I        0:00.01 sshd: remote@notty (sshd)
31846  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
31849  -  I        0:00.01 sshd: remote@notty (sshd)
32821  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32823  -  I        0:00.01 sshd: remote@notty (sshd)
32826  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
32829  -  I        0:00.01 sshd: remote@notty (sshd)
33854  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
33856  -  S        0:00.01 sshd: remote@notty (sshd)
33862  -  Is       0:00.01 sshd: slice01 [priv] (sshd)
33865  -  I        0:00.01 sshd: remote@notty (sshd)
34882  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
34884  -  S        0:00.00 sshd: remote@3 (sshd)
34887  -  Ss       0:00.01 sshd: slice01 [priv] (sshd)
34890  -  S        0:00.00 sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: the form that lists only slice01's login and not slice012's: "show system processes | match \"sshd: slice01 \\[priv\""

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: sessions with A's two new logins (this client and OpenSSH):

```
show system users 
 2:41AM  up 12 mins, 5 users, load averages: 1.54, 1.32, 0.90
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      - -cli (cli)    
slice01  pts/3    172.100.100.1                    2:41AM      - -cli (cli)    
slice01  pts/4    172.100.100.1                    2:41AM      - -cli (cli)    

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

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29057 27962 root   sshd: slice02 [priv] (sshd)
29060 29057 remote sshd: remote@0 (sshd)
29064 27962 root   sshd: slice03 [priv] (sshd)
29066 29064 remote sshd: remote@1 (sshd)
29069 27962 root   sshd: slice012 [priv] (sshd)
29071 29069 remote sshd: remote@2 (sshd)
29545 27962 root   sshd: slice01 [priv] (sshd)
29547 29545 remote sshd: remote@notty (sshd)
29551 27962 root   sshd: slice01 [priv] (sshd)
29553 29551 remote sshd: remote@notty (sshd)
29863 27962 root   sshd: slice01 [priv] (sshd)
29865 29863 remote sshd: remote@notty (sshd)
29868 27962 root   sshd: slice01 [priv] (sshd)
29871 29868 remote sshd: remote@notty (sshd)
30865 27962 root   sshd: slice01 [priv] (sshd)
30867 30865 remote sshd: remote@notty (sshd)
30870 27962 root   sshd: slice01 [priv] (sshd)
30873 30870 remote sshd: remote@notty (sshd)
31841 27962 root   sshd: slice01 [priv] (sshd)
31843 31841 remote sshd: remote@notty (sshd)
31846 27962 root   sshd: slice01 [priv] (sshd)
31849 31846 remote sshd: remote@notty (sshd)
32821 27962 root   sshd: slice01 [priv] (sshd)
32823 32821 remote sshd: remote@notty (sshd)
32826 27962 root   sshd: slice01 [priv] (sshd)
32829 32826 remote sshd: remote@notty (sshd)
33854 27962 root   sshd: slice01 [priv] (sshd)
33856 33854 remote sshd: remote@notty (sshd)
33862 27962 root   sshd: slice01 [priv] (sshd)
33865 33862 remote sshd: remote@notty (sshd)
34882 27962 root   sshd: slice01 [priv] (sshd)
34884 34882 remote sshd: remote@3 (sshd)
34887 27962 root   sshd: slice01 [priv] (sshd)
34890 34887 remote sshd: remote@4 (sshd)

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.64091                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.52393                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.51448                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.53182                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.58620                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.50489                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.60208                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.45488                           ESTABLISHED
tcp4       0      0  10.0.0.15.53390                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.64585                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.45472                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33306                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33294                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54646                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.54640                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57336                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33330                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.47942                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.47936                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33994                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.33986                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50770                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50760                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51958                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51942                           ESTABLISHED
tcp4       0    656  10.0.0.15.22                                  172.100.100.1.51938                           ESTABLISHED

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 29545`: back after 100ms (err <nil>):

```
request system process terminate 29545 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 29551`: back after 100ms (err <nil>):

```
request system process terminate 29551 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 29863`: back after 300ms (err <nil>):

```
request system process terminate 29863 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 29868`: back after 300ms (err <nil>):

```
request system process terminate 29868 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 30865`: back after 300ms (err <nil>):

```
request system process terminate 30865 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 30870`: back after 300ms (err <nil>):

```
request system process terminate 30870 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 31841`: back after 300ms (err <nil>):

```
request system process terminate 31841 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 31846`: back after 300ms (err <nil>):

```
request system process terminate 31846 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 32821`: back after 300ms (err <nil>):

```
request system process terminate 32821 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 32826`: back after 300ms (err <nil>):

```
request system process terminate 32826 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 33854`: back after 300ms (err <nil>):

```
request system process terminate 33854 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 33862`: back after 300ms (err <nil>):

```
request system process terminate 33862 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 34882`: back after 300ms (err <nil>):

```
request system process terminate 34882 

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: B typed `request system process terminate 34887`: back after 300ms (err <nil>):

```
request system process terminate 34887 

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
 2:41AM  up 13 mins, 3 users, load averages: 1.25, 1.27, 0.89
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    2:29AM      - -cli (cli)    
slice03  pts/1    172.100.100.1                    2:29AM      - -cli (cli)    
slice012 pts/2    172.100.100.1                    2:29AM      - -cli (cli)    

slice02@srx1>
```

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: 60 s later: this client's connection answers a keepalive: false; OpenSSH master running: false (Control socket connect(<LONG>): No such file or directory)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: the session of slice012 (a name that starts with A's) runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with request system process terminate <pid of `sshd: <name> [priv]`>: pty shell refused; exec refused; ControlMaster channel refused

(e): break-glass typed `request system process terminate 35343`: back after 300ms (err <nil>):

```
request system process terminate 35343 

breakglass@srx1>
```

(e) after (request system process terminate <pid of `sshd: <name> [priv]`>): A's session ended true, the connection gone true

(e) A's session: {Ended:true TransportDown:true After:301.871769ms TransportAfter:301.901845ms}; the break-glass session still runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

