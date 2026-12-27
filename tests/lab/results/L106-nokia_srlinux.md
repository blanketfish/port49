# L106 — nokia_srlinux

- **Date measured:** 2026-12-26
- **Platform:** nokia_srlinux (containerlab node `srl1`, 172.100.100.71)
- **Image version:** SR Linux 26.7.2-519 (`ghcr.io/nokia/srlinux:26.7.2-519`)
- **Topology:** `tests/lab/topologies/srlinux.clab.yml`
- **Capture:** `tests/lab/evidence/L106-nokia_srlinux.pcap` — 1372 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L106-nokia_srlinux.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `041cc5795d8421a0f694b6037ddbdc0c286bb34d`, `PORT49_LAB_PLATFORMS=srlinux`, `-run ^TestL106$`

## Claim

How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's survive, and which of a user's two sessions the command closes (spec §15 L106).

## Observation

**Measured:** `tools system aaa authentication session 17 stop` closed A's session (its channel ended 1.1s after Enter); with two open it closed one of A's two sessions; the unrelated user's session stayed; the connection refused a new channel.

sessions before the revocation, as B sees them:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.607Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.929Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.514Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.805Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.364Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.635Z | p49-admin, p49-read |
  | 17 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:12.206Z | p49-admin, p49-read |
  | 18 | slice01    | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:12.477Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(a) `port49 revoke --principal user:alice@slice.port49.test` exit 0:

```
target: user:alice@slice.port49.test (subject slice_operator)
lift it with `port49 revoke --lift` and the same principal or certificate (it needs api: lift_revocations and a press of your security key)
not reached, on a platform that never asks port49 about a command (close these on the device): srl1 (slice01)
```

(a) A's open session after the revocation runs `show version`: true (show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:F2:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-26T23:54:57.855Z Total Memory : 31558400 kB Free Memory : 12690092 kB <LONG> --{ running }--[ ]-- A:slice01@srl1# (late))

SR Linux help, B typed `tools system disconnect ?`:

```
--{ running }--[  ]--
A:slice02@srl1# tools system disconnect
--{ running }--[  ]--
A:slice02@srl1# tools system disconnect

--{ running }--[  ]--
A:slice02@srl1# tools system disconnectusage: disconnect [user <value>] [session-id <value>] [address <value>]

Disconnect the user cli session(s)

Named arguments:
  address           The address of the remote host session(s) to disconnect
  session-id        The session id to disconnect
  user              The username for the session(s) to disconnect

*** Not all commands are listed, press '?' again to see all options ***

--{ running }--[  ]--
A:slice02@srl1# tools system disconnect
```

SR Linux help, B typed `tools system aaa authentication session 18 ?`:

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 18
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 18

--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 18usage: session <id>

List of active sessions in the system

Positional arguments:
  id                [number, range -2147483648..2147483647] System generated session ID

Local commands:
  disconnect*       Disconnect the cli session, requesting the cli to terminate
  stop*             Stop the aaa session, the process belonging to the session will be terminated gracefully

*** Not all commands are listed, press '?' again to see all options ***

--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 18
```

SR Linux help, B typed `tools system aaa authentication session 17 ?`:

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 17
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 17

--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 17usage: session <id>

List of active sessions in the system

Positional arguments:
  id                [number, range -2147483648..2147483647] System generated session ID

Local commands:
  disconnect*       Disconnect the cli session, requesting the cli to terminate
  stop*             Stop the aaa session, the process belonging to the session will be terminated gracefully

*** Not all commands are listed, press '?' again to see all options ***

--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 17
```

(b): `tools system aaa authentication session 17 stop` typed: back after 110ms (the closing session ended false, err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 17 stop
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 17 stop
<LONG>[id=17]:
    Stopping aaa session 17 (pid 7577)

Warning: Terminal doesn't support cursor position requests (CPR).

--{ running }--[  ]--
A:slice02@srl1#
```

(b): after `tools system aaa authentication session 17 stop`: the session's channel ended true after 1.1s; the SSH connection gone true after 1.1s

(b) the sessions after:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.607Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.929Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.514Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.805Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.364Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.635Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(b) after the close: B's session runs `show version`: true (--{ running }--[ ]-- A:slice02@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:F2:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-26T23:54:57.855Z Total Memory : 31558400 kB Free Memory : 12665024 kB <LONG> --{ running }--[ ]-- A:slice02@srl1#); C's: true (--{ running }--[ ]-- A:slice03@srl1# show version --{ running }--[ ]-- A:slice03@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:F2:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-26T23:54:57.855Z Total Memory : 31558400 kB Free Memory : 12665024 kB <LONG> Warning: Terminal doesn't support cursor position reques...)

(c) A's agent ended: false; a mint for A after the close: port49 tk: the session is over: this principal was revoked at 2026-12-26T23:55:15Z; nothing is minted for it until an operator lifts the revocation (port49 revoke --lift) (exit: exit status 1)

(d) lift: ok true: lifted the revocation of user:alice@slice.port49.test (in force since 2026-12-26T23:55:15Z); mints are made for it again unless another revocation stands (port49 revoke --list). Contexts it marked stay revoked until a login with a tk minted from now joins them

(d) sessions with A's two and C's one:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.607Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.929Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.514Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.805Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.364Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.635Z | p49-admin, p49-read |
  | 19 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:45.121Z | p49-admin, p49-read |
  | 20 | slice01    | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:45.391Z | p49-admin, p49-read |
  | 21 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:45.960Z | p49-admin, p49-read |
  | 22 | slice01    | srlinux-cli  | port49                | 15       | pts/12 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:46.225Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(d): `tools system aaa authentication session 19 stop` typed: back after 110ms (the closing session ended false, err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 19 stop
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 19 stop
<LONG>[id=19]:
    Stopping aaa session 19 (pid 8533)


--{ running }--[  ]--
A:slice02@srl1#
```

(d): after `tools system aaa authentication session 19 stop`: the session's channel ended true after 1.1s; the SSH connection gone true after 1.1s

(d) after: A's first session {Ended:true TransportDown:true After:1.105594043s TransportAfter:1.105636923s}, A's second {Ended:false TransportDown:false After:0s TransportAfter:0s}, C's ended false and runs `show version` true (--{ running }--[ ]-- A:slice03@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:F2:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-26T23:54:57.855Z Total Memory : 31558400 kB Free Memory : 12588468 kB <LONG> --{ running }--[ ]-- A:slice03@srl1#)

(d) sessions after:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.607Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.929Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.514Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.805Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.364Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.635Z | p49-admin, p49-read |
  | 21 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:45.960Z | p49-admin, p49-read |
  | 22 | slice01    | srlinux-cli  | port49                | 15       | pts/12 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:46.225Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(f): sessions with A's two new logins (this client and OpenSSH):

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.607Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.929Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.514Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.805Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.364Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.635Z | p49-admin, p49-read |
  | 21 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:45.960Z | p49-admin, p49-read |
  | 22 | slice01    | srlinux-cli  | port49                | 15       | pts/12 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:46.225Z | p49-admin, p49-read |
  | 23 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:56.473Z | p49-admin, p49-read |
  | 24 | slice01    | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:56.742Z | p49-admin, p49-read |
  | 25 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:57.376Z | p49-admin, p49-read |
  | 26 | slice01    | srlinux-cli  | port49                | 15       | pts/13 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:57.654Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(f): B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f): B typed `tools system aaa authentication session 21 stop`: back after 110ms (err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 21 stop
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 21 stop
<LONG>[id=21]:
    Stopping aaa session 21 (pid 8637)


--{ running }--[  ]--
A:slice02@srl1#
```

(f): B typed `tools system aaa authentication session 23 stop`: back after 110ms (err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 23 stop
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 23 stop
<LONG>[id=23]:
    Stopping aaa session 23 (pid 8906)


--{ running }--[  ]--
A:slice02@srl1#
```

(f): B typed `tools system aaa authentication session 25 stop`: back after 110ms (err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 25 stop
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 25 stop
<LONG>[id=25]:
    Stopping aaa session 25 (pid 9012)


--{ running }--[  ]--
A:slice02@srl1#
```

(f): this client's session ended true after 3.3s; OpenSSH's session ended true; this client's connection still answers a keepalive: false; OpenSSH master: running false (Control socket connect(<LONG>): No such file or directory)

(f): a new session channel on the connection: refused: EOF

(f): a second new session channel: refused: EOF

(f): port49d recorded for slice01 while the new channels were tried: 

(f): B's view after:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.607Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.929Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.514Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.805Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.364Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.635Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(f): 60 s later: this client's connection answers a keepalive: false; OpenSSH master running: false (Control socket connect(<LONG>): No such file or directory)

(f): pty shell refused; exec refused; ControlMaster channel refused

(f) with disconnect on the srlinux-cli row only: sessions with A's two new logins (this client and OpenSSH):

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.607Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.929Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.514Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.805Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.364Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.635Z | p49-admin, p49-read |
  | 27 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:57:06.793Z | p49-admin, p49-read |
  | 28 | slice01    | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-26T23:57:07.063Z | p49-admin, p49-read |
  | 29 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:57:07.692Z | p49-admin, p49-read |
  | 30 | slice01    | srlinux-cli  | port49                | 15       | pts/12 | 172.100.100.1 | mgmt             | 2026-12-26T23:57:07.961Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(f) with disconnect on the srlinux-cli row only: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with disconnect on the srlinux-cli row only: B typed `tools system aaa authentication session 28 disconnect`: back after 110ms (err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 28 disconnect
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 28 disconnect
<LONG>[id=28]:
    Disconnecting srlinux-cli aaa session: 28


--{ running }--[  ]--
A:slice02@srl1#
```

(f) with disconnect on the srlinux-cli row only: B typed `tools system aaa authentication session 30 disconnect`: back after 110ms (err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 30 disconnect
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 30 disconnect
<LONG>[id=30]:
    Disconnecting srlinux-cli aaa session: 30


--{ running }--[  ]--
A:slice02@srl1#
```

(f) with disconnect on the srlinux-cli row only: this client's session ended true after 8s; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3474624))

(f) with disconnect on the srlinux-cli row only: pty shell on the new channel: opened, first output "Last login: Sat Dec 26 23:57:07 2026 from 172.100.100.1", ran show version: true

(f) with disconnect on the srlinux-cli row only: exec `show version` on the new channel: opened true, ran true, error , first output "<LONG>"

(f) with disconnect on the srlinux-cli row only: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(f) with disconnect on the srlinux-cli row only: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sat Dec 26 23:57:27 2026 from 172.100.100.1"

(f) with disconnect on the srlinux-cli row only: port49d recorded for slice01 while the new channels were tried: 

(f) with disconnect on the srlinux-cli row only: B's view after:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.607Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:07.929Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.514Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T23:55:10.805Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.364Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T23:55:11.635Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(f) with disconnect on the srlinux-cli row only: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3474624))

(f) with disconnect on the srlinux-cli row only: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(e): `tools system aaa authentication session 35 stop` typed: back after 1.01s (the closing session ended false, err <nil>):

```
--{ running }--[  ]--
A:breakglass@srl1# tools system aaa authentication session 35 stop
--{ running }--[  ]--
A:breakglass@srl1# tools system aaa authentication session 35 stop
<LONG>[id=35]:
    Stopping aaa session 35 (pid 11442)


--{ running }--[  ]--
A:breakglass@srl1#
```

(e): after `tools system aaa authentication session 35 stop`: the session's channel ended true after 2s; the SSH connection gone true after 2s

(e) A's session: {Ended:true TransportDown:true After:2.011646173s TransportAfter:2.011679385s}; the break-glass session still runs `show version`: true (show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:F2:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-26T23:54:57.855Z Total Memory : 31558400 kB Free Memory : 12603856 kB <LONG> --{ running }--[ ]-- A:breakglass@srl1# (late))

