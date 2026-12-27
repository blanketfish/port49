# L106 — juniper_vsrx

- **Date measured:** 2026-12-27
- **Platform:** juniper_vsrx (containerlab node `vsrx1`, 172.100.100.22)
- **Image version:** vSRX3 21.4R3.15 (`vrnetlab/juniper_vsrx:21.4R3.15`)
- **Topology:** `tests/lab/topologies/vsrx.clab.yml`
- **Capture:** `tests/lab/evidence/L106-juniper_vsrx.pcap` — 1944 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L106-juniper_vsrx.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `041cc5795d8421a0f694b6037ddbdc0c286bb34d-dirty`, `PORT49_LAB_PLATFORMS=vsrx`, `-run ^TestL106$`

## Claim

How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's survive, and which of a user's two sessions the command closes (spec §15 L106).

## Observation

**Measured:** `request system logout user slice01` closed A's session (its channel ended 100ms after Enter); with two of A's sessions open that command did not work as typed and `request system logout terminal pts/2` closed one, and `request system logout user slice01 all` the other; the unrelated user's session stayed; that left A's SSH connection up and a new channel on it ran commands, so `start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done"` ends the connection too.

lab scaffolding: `set system login user remote class super-user` for the run (the template is p49-readonly otherwise), put back after

sessions before the revocation, as B sees them:

```
show system users 
12:00AM  up 1 min, 3 users, load averages: 2.77, 0.88, 0.33
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    12:00AM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    12:00AM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    12:00AM     - -cli (cli)    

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
12:00AM  up 1 min, 2 users, load averages: 2.68, 0.95, 0.37
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    12:00AM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    12:00AM     - -cli (cli)    

slice02@srx1>
```

(b) after the close: B's session runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...); C's: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(c) A's agent ended: false; a mint for A after the close: port49 tk: the session is over: this principal was revoked at 2026-12-27T00:00:25Z; nothing is minted for it until an operator lifts the revocation (port49 revoke --lift) (exit: exit status 1)

(d) lift: ok true: lifted the revocation of user:alice@slice.port49.test (in force since 2026-12-27T00:00:25Z); mints are made for it again unless another revocation stands (port49 revoke --list). Contexts it marked stay revoked until a login with a tk minted from now joins them

(d) sessions with A's two and C's one:

```
show system users 
12:00AM  up 1 min, 4 users, load averages: 2.66, 1.00, 0.39
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    12:00AM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    12:00AM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    12:00AM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    12:00AM     - -cli (cli)    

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
12:01AM  up 2 mins, 4 users, load averages: 2.07, 1.04, 0.43
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    12:00AM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    12:00AM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    12:00AM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    12:00AM     - -cli (cli)    

slice02@srx1>
```

(d): `show log messages | last 40`:

```
show log messages | last 40 | no-more 
Dec 27 00:01:03  srx1 chassisd[27897]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 00:01:03  srx1 chassisd[27897]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 00:01:03  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 00:01:05  srx1 chassisd[27897]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 00:01:05  srx1 chassisd[27897]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 00:01:05  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 00:01:07  srx1 chassisd[27897]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 00:01:07  srx1 chassisd[27897]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 00:01:07  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 00:01:09  srx1 chassisd[27897]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 00:01:09  srx1 chassisd[27897]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 00:01:09  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 00:01:10  srx1 craftd[27900]:  Minor alarm set, License for feature Virtual Appliance(119) is about to expire
Dec 27 00:01:10  srx1 alarmd[27899]: Alarm set: License id=0, color=YELLOW, class=CHASSIS, reason=License for feature Virtual Appliance(119) is about to expire
Dec 27 00:01:10  srx1 alarmd[27899]: LICENSE_NEARING_EXPIRY: License for feature Virtual Appliance(119) expires in 60 days. Contact Juniper partner or account team.
Dec 27 00:01:10  srx1 craftd[27900]:  Minor alarm set, License for feature VCPU Scale(292) is about to expire
Dec 27 00:01:10  srx1 alarmd[27899]: Alarm set: License id=0, color=YELLOW, class=CHASSIS, reason=License for feature VCPU Scale(292) is about to expire
Dec 27 00:01:10  srx1 alarmd[27899]: LICENSE_NEARING_EXPIRY: License for feature VCPU Scale(292) expires in 60 days. Contact Juniper partner or account team.
Dec 27 00:01:10  srx1 mib2d[27903]: SNMP_TRAP_LINK_UP: ifIndex 514, ifAdminStatus up(1), ifOperStatus up(1), ifName lt-0/0/0
Dec 27 00:01:11  srx1 chassisd[27897]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 00:01:11  srx1 chassisd[27897]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 00:01:11  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 00:01:13  srx1 chassisd[27897]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 00:01:13  srx1 chassisd[27897]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 00:01:13  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 00:01:15  srx1 chassisd[27897]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 00:01:15  srx1 chassisd[27897]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 00:01:15  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 00:01:17  srx1 chassisd[27897]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 00:01:17  srx1 chassisd[27897]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 00:01:17  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 00:01:19  srx1 chassisd[27897]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 00:01:19  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 00:01:19  srx1 chassisd[27897]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 00:01:22  srx1 chassisd[27897]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 00:01:22  srx1 chassisd[27897]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 27 00:01:22  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 27 00:01:24  srx1 chassisd[27897]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 27 00:01:24  srx1 chassisd[27897]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
---(more 100%)---                                        Dec 27 00:01:24  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0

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

(d) after: A's first session {Ended:true TransportDown:false After:101.032293ms TransportAfter:0s}, A's second {Ended:true TransportDown:false After:100.254723ms TransportAfter:0s}, C's ended false and runs `show version` true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(d) sessions after:

```
show system users 
12:01AM  up 2 mins, 2 users, load averages: 1.94, 1.09, 0.46
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    12:00AM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    12:00AM     - -cli (cli)    

slice02@srx1>
```

(f): sessions with A's two new logins (this client and OpenSSH):

```
show system users 
12:01AM  up 2 mins, 4 users, load averages: 1.95, 1.10, 0.47
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    12:00AM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    12:00AM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    12:01AM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    12:01AM     - -cli (cli)    

slice02@srx1>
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
slice02@srx1> start shell    
```

(f): `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29053 27906 root   sshd: slice02 [priv] (sshd)
29055 29053 remote sshd: remote@0 (sshd)
29061 27906 root   sshd: slice03 [priv] (sshd)
29063 29061 remote sshd: remote@1 (sshd)
29529 27906 root   sshd: slice01 [priv] (sshd)
29531 29529 remote sshd: remote@notty (sshd)
29535 27906 root   sshd: slice01 [priv] (sshd)
29537 29535 remote sshd: remote@notty (sshd)
29838 27906 root   sshd: slice01 [priv] (sshd)
29840 29838 remote sshd: remote@2 (sshd)
29843 27906 root   sshd: slice01 [priv] (sshd)
29846 29843 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f): `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.51281                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.57542                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.55273                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.57838                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.45092                           ESTABLISHED
tcp4       0      0  10.0.0.15.50444                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.45086                           ESTABLISHED
tcp4       0      0  10.0.0.15.53691                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57398                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50230                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.32770                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.32768                           ESTABLISHED

slice02@srx1>
```

(f): B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f): B typed `request system logout user slice01 all`: back after 100ms (err <nil>):

```
request system logout user slice01 all 
logout-user: done

slice02@srx1>
```

(f): this client's session ended true after 100ms; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3483650))

(f): pty shell on the new channel: opened, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>", ran show version: true

(f): exec `show version` on the new channel: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "Hostname: srx1"

(f): OpenSSH ControlMaster pty shell: ran show version true, first output "--- JUNOS 21.4R3.15 Kernel 64-bit XEN <LONG>"

(f): port49d recorded for slice01 while the new channels were tried: 

(f): B's view after:

```
show system users 
12:02AM  up 3 mins, 2 users, load averages: 1.95, 1.16, 0.51
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    12:00AM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    12:00AM     - -cli (cli)    

slice02@srx1>
```

(f): 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3483650))

(f): pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": sessions with A's two new logins (this client and OpenSSH):

```
show system users 
12:03AM  up 4 mins, 4 users, load averages: 1.63, 1.22, 0.57
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    12:00AM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    12:00AM     1 -cli (cli)    
slice01  pts/2    172.100.100.1                    12:03AM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    12:03AM     - -cli (cli)    

slice02@srx1>
```

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": Junos help, B typed `start shell ?`:

```
start shell ?
Possible completions:
  <[Enter]>            Execute this command
  csh                  Start C shell
  sh                   Start Bourne-style shell (really ash)
  user                 Start shell as another user
  |                    Pipe through a command
slice02@srx1> start shell    
```

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": `start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep"`:

```
start shell command "ps -axo pid,ppid,user,command | grep -i sshd | grep -v grep" 
29053 27906 root   sshd: slice02 [priv] (sshd)
29055 29053 remote sshd: remote@0 (sshd)
29061 27906 root   sshd: slice03 [priv] (sshd)
29063 29061 remote sshd: remote@1 (sshd)
29529 27906 root   sshd: slice01 [priv] (sshd)
29531 29529 remote sshd: remote@notty (sshd)
29535 27906 root   sshd: slice01 [priv] (sshd)
29537 29535 remote sshd: remote@notty (sshd)
29838 27906 root   sshd: slice01 [priv] (sshd)
29840 29838 remote sshd: remote@notty (sshd)
29843 27906 root   sshd: slice01 [priv] (sshd)
29846 29843 remote sshd: remote@notty (sshd)
30471 27906 root   sshd: slice01 [priv] (sshd)
30473 30471 remote sshd: remote@2 (sshd)
30476 27906 root   sshd: slice01 [priv] (sshd)
30479 30476 remote sshd: remote@3 (sshd)

slice02@srx1>
```

(f) with start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done": `show system connections | match 172.100.100.1`:

```
show system connections | match 172.100.100.1 
tcp4       0      0  10.0.0.15.51155                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.50496                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.54518                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51792                           ESTABLISHED
tcp4       0      0  10.0.0.15.57355                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.57417                               172.100.100.1.49                              TIME_WAIT
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.51790                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.45092                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.45086                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.57398                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.50230                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.32770                           ESTABLISHED
tcp4       0      0  10.0.0.15.22                                  172.100.100.1.32768                           ESTABLISHED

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
12:03AM  up 4 mins, 2 users, load averages: 1.62, 1.22, 0.58
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    12:00AM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    12:00AM     1 -cli (cli)    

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

(e) A's session: {Ended:true TransportDown:false After:100.198268ms TransportAfter:0s}; the break-glass session still runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

