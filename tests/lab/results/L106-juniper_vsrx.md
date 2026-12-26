# L106 — juniper_vsrx

- **Date measured:** 2026-12-26
- **Platform:** juniper_vsrx (containerlab node `vsrx1`, 172.100.100.22)
- **Image version:** vSRX3 21.4R3.15 (`vrnetlab/juniper_vsrx:21.4R3.15`)
- **Topology:** `tests/lab/topologies/vsrx.clab.yml`
- **Capture:** `tests/lab/evidence/L106-juniper_vsrx.pcap` — 1014 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L106-juniper_vsrx.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `ae95aff4f924ea0fe8b58ef092ea864bda0926d2`, `PORT49_LAB_PLATFORMS=vsrx`, `-run ^TestL106$`

## Claim

How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's survive, and which of a user's two sessions the command closes (spec §15 L106).

## Observation

**Measured:** `request system logout user slice01` closed A's session (its channel ended 1.1s after Enter); with two of A's sessions open that command did not work as typed and `request system logout terminal pts/2` closed one, and `request system logout user slice01 all` the other; the unrelated user's session stayed.

lab scaffolding: `set system login user remote class super-user` for the run (the template is p49-readonly otherwise), put back after

sessions before the revocation, as B sees them:

```
show system users 
10:41PM  up 55 secs, 3 users, load averages: 2.07, 0.67, 0.25
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    10:41PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    10:41PM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    10:41PM     - -cli (cli)    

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

(b): `request system logout user slice01` typed: back after 1.11s (the closing session ended false, err <nil>):

```
request system logout user slice01 
logout-user: done

slice02@srx1>
```

(b) the sessions after:

```
show system users 
10:41PM  up 1 min, 2 users, load averages: 1.61, 0.64, 0.25
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    10:41PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    10:41PM     - -cli (cli)    

slice02@srx1>
```

(b) after the close: B's session runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...); C's: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(c) A's agent ended: false; a mint for A after the close: port49 tk: the session is over: this principal was revoked at 2026-12-26T22:41:24Z; nothing is minted for it until an operator lifts the revocation (port49 revoke --lift) (exit: exit status 1)

(d) lift: ok true: lifted the revocation of user:alice@slice.port49.test (in force since 2026-12-26T22:41:24Z); mints are made for it again unless another revocation stands (port49 revoke --list). Contexts it marked stay revoked until a login with a tk minted from now joins them

(d) sessions with A's two and C's one:

```
show system users 
10:41PM  up 1 min, 4 users, load averages: 1.75, 0.70, 0.27
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    10:41PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    10:41PM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    10:41PM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    10:41PM     - -cli (cli)    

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
10:42PM  up 2 mins, 4 users, load averages: 1.64, 0.78, 0.32
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    10:41PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    10:41PM     - -cli (cli)    
slice01  pts/2    172.100.100.1                    10:41PM     - -cli (cli)    
slice01  pts/3    172.100.100.1                    10:41PM     - -cli (cli)    

slice02@srx1>
```

(d): `show log messages | last 40`:

```
show log messages | last 40 | no-more 
Dec 26 22:42:01  srx1 chassisd[27898]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 26 22:42:01  srx1 Node for service control ifl 71, is already present
Dec 26 22:42:01  srx1 mib2d[27932]: SNMP_TRAP_LINK_UP: ifIndex 513, ifAdminStatus up(1), ifOperStatus up(1), ifName mt-0/0/0
Dec 26 22:42:03  srx1 chassisd[27898]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 26 22:42:03  srx1 chassisd[27898]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 26 22:42:03  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 26 22:42:05  srx1 chassisd[27898]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 26 22:42:05  srx1 chassisd[27898]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 26 22:42:05  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 26 22:42:07  srx1 chassisd[27898]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 26 22:42:07  srx1 chassisd[27898]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 26 22:42:07  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 26 22:42:09  srx1 chassisd[27898]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 26 22:42:09  srx1 chassisd[27898]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 26 22:42:09  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 26 22:42:12  srx1 chassisd[27898]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 26 22:42:12  srx1 chassisd[27898]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 26 22:42:12  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 26 22:42:13  srx1 craftd[27910]:  Minor alarm set, License for feature Virtual Appliance(119) is about to expire
Dec 26 22:42:13  srx1 alarmd[27903]: Alarm set: License id=0, color=YELLOW, class=CHASSIS, reason=License for feature Virtual Appliance(119) is about to expire
Dec 26 22:42:13  srx1 alarmd[27903]: LICENSE_NEARING_EXPIRY: License for feature Virtual Appliance(119) expires in 60 days. Contact Juniper partner or account team.
Dec 26 22:42:13  srx1 craftd[27910]:  Minor alarm set, License for feature VCPU Scale(292) is about to expire
Dec 26 22:42:13  srx1 alarmd[27903]: Alarm set: License id=0, color=YELLOW, class=CHASSIS, reason=License for feature VCPU Scale(292) is about to expire
Dec 26 22:42:13  srx1 alarmd[27903]: LICENSE_NEARING_EXPIRY: License for feature VCPU Scale(292) expires in 60 days. Contact Juniper partner or account team.
Dec 26 22:42:14  srx1 chassisd[27898]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 26 22:42:14  srx1 chassisd[27898]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 26 22:42:14  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 26 22:42:14  srx1 mib2d[27932]: SNMP_TRAP_LINK_UP: ifIndex 514, ifAdminStatus up(1), ifOperStatus up(1), ifName lt-0/0/0
Dec 26 22:42:16  srx1 chassisd[27898]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 26 22:42:16  srx1 chassisd[27898]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 26 22:42:16  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 26 22:42:18  srx1 chassisd[27898]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 26 22:42:18  srx1 chassisd[27898]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 26 22:42:18  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 26 22:42:20  srx1 chassisd[27898]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 26 22:42:20  srx1 chassisd[27898]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
Dec 26 22:42:20  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0
Dec 26 22:42:22  srx1 chassisd[27898]: <LONG>: ifdev_create: rtslib_ifdm_add failed (Invalid argument)
Dec 26 22:42:22  srx1 chassisd[27898]: <LONG>: create_pics: unable to create interface device for lsq-0/0/0 (Invalid argument)
---(more 100%)---                                        Dec 26 22:42:22  srx1 kernel: if_pfe_ml_mlppp_ifd_add: Could not get the multilink port attributes - nic 0, pic 0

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

(d) after: A's first session {Ended:true TransportDown:false After:100.313003ms TransportAfter:0s}, A's second {Ended:true TransportDown:false After:100.903666ms TransportAfter:0s}, C's ended false and runs `show version` true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

(d) sessions after:

```
show system users 
10:42PM  up 2 mins, 2 users, load averages: 1.60, 0.84, 0.35
USER     TTY      FROM                              LOGIN@  IDLE WHAT
slice02  pts/0    172.100.100.1                    10:41PM     - -cli (cli)    
slice03  pts/1    172.100.100.1                    10:41PM     - -cli (cli)    

slice02@srx1>
```

(e): `request system logout user slice01` typed: back after 100ms (the closing session ended false, err <nil>):

```
request system logout user slice01 
logout-user: done

breakglass@srx1>
```

(e) A's session: {Ended:true TransportDown:false After:100.697244ms TransportAfter:0s}; the break-glass session still runs `show version`: true (show version Hostname: srx1 Model: vSRX Junos: 21.4R3.15 JUNOS OS Kernel 64-bit XEN [<LONG>] JUNOS OS libs [<LONG>] JUNOS OS runtime [<LONG>] JUNOS OS time zone information [<LONG>] JUNOS OS libs compat32 [<LONG>] JUNOS OS 32-bit compatibility [<LONG>] JUNOS py extensions [<LONG>] JUNOS py base [<LONG>] JUNOS OS vmguest [<LONG>] JUNOS OS crypto [<LONG>] JUNOS OS boot-ve files [<LONG>] JUNOS network stack and utilities [<LONG>] JUNOS libs [<LONG>] JUNOS libs compat32 [<LONG>] JUNOS runtime [<LONG...)

