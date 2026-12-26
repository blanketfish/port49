# L106 — nokia_srlinux

- **Date measured:** 2026-12-26
- **Platform:** nokia_srlinux (containerlab node `srl1`, 172.100.100.71)
- **Image version:** SR Linux 26.7.2-519 (`ghcr.io/nokia/srlinux:26.7.2-519`)
- **Topology:** `tests/lab/topologies/srlinux.clab.yml`
- **Capture:** `tests/lab/evidence/L106-nokia_srlinux.pcap` — 672 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L106-nokia_srlinux.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `1b9f1cf2ae6c058682202dc938dc28eb900381c8`, `PORT49_LAB_PLATFORMS=srlinux`, `-run ^TestL106$`

## Claim

How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's survive, and which of a user's two sessions the command closes (spec §15 L106).

## Observation

**Measured:** `tools system aaa authentication session 18 disconnect` closed A's session (its channel ended 2.7s after Enter); with two open it closed one of A's two sessions; the unrelated user's session stayed.

sessions before the revocation, as B sees them:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:44.935Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:45.254Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:47.778Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.090Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.631Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.927Z | p49-admin, p49-read |
  | 17 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:49.470Z | p49-admin, p49-read |
  | 18 | slice01    | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-26T22:44:49.749Z | p49-admin, p49-read |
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

(a) A's open session after the revocation runs `show version`: true (show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:CE:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-26T22:44:34.198Z Total Memory : 31558400 kB Free Memory : 12199232 kB <LONG> --{ running }--[ ]-- A:slice01@srl1# (late))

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

(b): `tools system aaa authentication session 18 disconnect` typed: back after 110ms (the closing session ended false, err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 18 disconnect
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 18 disconnect
<LONG>[id=18]:
    Disconnecting srlinux-cli aaa session: 18

Warning: Terminal doesn't support cursor position requests (CPR).

--{ running }--[  ]--
A:slice02@srl1#
```

(b): after `tools system aaa authentication session 18 disconnect`: the session's channel ended true after 2.7s; the SSH connection gone false after 0s

(b) the sessions after:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:44.935Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:45.254Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:47.778Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.090Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.631Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.927Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(b) after the close: B's session runs `show version`: true (--{ running }--[ ]-- A:slice02@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:CE:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-26T22:44:34.198Z Total Memory : 31558400 kB Free Memory : 12394380 kB <LONG> --{ running }--[ ]-- A:slice02@srl1#); C's: true (--{ running }--[ ]-- A:slice03@srl1# show version --{ running }--[ ]-- A:slice03@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:CE:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-26T22:44:34.198Z Total Memory : 31558400 kB Free Memory : 12394380 kB <LONG> Warning: Terminal doesn't support cursor position reques...)

(c) A's agent ended: false; a mint for A after the close: port49 tk: the session is over: this principal was revoked at 2026-12-26T22:44:52Z; nothing is minted for it until an operator lifts the revocation (port49 revoke --lift) (exit: exit status 1)

(d) lift: ok true: lifted the revocation of user:alice@slice.port49.test (in force since 2026-12-26T22:44:52Z); mints are made for it again unless another revocation stands (port49 revoke --list). Contexts it marked stay revoked until a login with a tk minted from now joins them

(d) sessions with A's two and C's one:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:44.935Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:45.254Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:47.778Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.090Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.631Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.927Z | p49-admin, p49-read |
  | 19 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:45:34.131Z | p49-admin, p49-read |
  | 20 | slice01    | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-26T22:45:34.411Z | p49-admin, p49-read |
  | 21 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:45:34.970Z | p49-admin, p49-read |
  | 22 | slice01    | srlinux-cli  | port49                | 15       | pts/12 | 172.100.100.1 | mgmt             | 2026-12-26T22:45:35.246Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(d): `tools system aaa authentication session 20 disconnect` typed: back after 110ms (the closing session ended false, err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 20 disconnect
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 20 disconnect
<LONG>[id=20]:
    Disconnecting srlinux-cli aaa session: 20


--{ running }--[  ]--
A:slice02@srl1#
```

(d): after `tools system aaa authentication session 20 disconnect`: the session's channel ended true after 7.7s; the SSH connection gone false after 0s

(d) after: A's first session {Ended:true TransportDown:false After:7.71409767s TransportAfter:0s}, A's second {Ended:false TransportDown:false After:0s TransportAfter:0s}, C's ended false and runs `show version` true (--{ running }--[ ]-- A:slice03@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:CE:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-26T22:44:34.198Z Total Memory : 31558400 kB Free Memory : 12457624 kB <LONG> --{ running }--[ ]-- A:slice03@srl1#)

(d) sessions after:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:44.935Z | p49-admin           |
  | 12 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:45.254Z | p49-admin           |
  | 13 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:47.778Z | p49-admin, p49-read |
  | 14 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.090Z | p49-admin, p49-read |
  | 15 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.631Z | p49-admin, p49-read |
  | 16 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-26T22:44:48.927Z | p49-admin, p49-read |
  | 21 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-26T22:45:34.970Z | p49-admin, p49-read |
  | 22 | slice01    | srlinux-cli  | port49                | 15       | pts/12 | 172.100.100.1 | mgmt             | 2026-12-26T22:45:35.246Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(e): `tools system aaa authentication session 24 disconnect` typed: back after 1.01s (the closing session ended false, err <nil>):

```
--{ running }--[  ]--
A:breakglass@srl1# tools system aaa authentication session 24 disconnect
--{ running }--[  ]--
A:breakglass@srl1# tools system aaa authentication session 24 disconnect
<LONG>[id=24]:
    Disconnecting srlinux-cli aaa session: 24


--{ running }--[  ]--
A:breakglass@srl1#
```

(e): after `tools system aaa authentication session 24 disconnect`: the session's channel ended true after 7.6s; the SSH connection gone false after 0s

(e) A's session: {Ended:true TransportDown:false After:7.62141721s TransportAfter:0s}; the break-glass session still runs `show version`: true (--{ running }--[ ]-- A:breakglass@srl1# show version --{ running }--[ ]-- A:breakglass@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:CE:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-26T22:44:34.198Z Total Memory : 31558400 kB Free Memory : 12419996 kB <LONG> Warning: Terminal doesn't support cursor position ...)

