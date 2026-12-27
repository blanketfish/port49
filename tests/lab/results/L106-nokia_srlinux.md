# L106 — nokia_srlinux

- **Date measured:** 2026-12-27
- **Platform:** nokia_srlinux (containerlab node `srl1`, 172.100.100.71)
- **Image version:** SR Linux 26.7.2-519 (`ghcr.io/nokia/srlinux:26.7.2-519`)
- **Topology:** `tests/lab/topologies/srlinux.clab.yml`
- **Capture:** `tests/lab/evidence/L106-nokia_srlinux.pcap` — 5270 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L106-nokia_srlinux.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **Transport:** SSH
- **Run:** commit `8438bef1deb14218a4b9c5244d39c83e98ea12bb`, `PORT49_LAB_PLATFORMS=srlinux`, `-run ^TestL106$`

## Claim

How an admin closes a revoked person's open SSH session on Junos and SR Linux, which `port49 revoke` lists as not reached: the device's own command, run by an admin logged in through port49 and by break-glass with port49d stopped, whether the client's connection ends, whether the admin's own session and an unrelated user's survive, and which of a user's two sessions the command closes (spec §15 L106).

## Observation

**Measured:** `tools system aaa authentication session 18 stop` closed A's session (its channel ended 1.1s after Enter); with two open it closed one of A's two sessions; the unrelated user's session stayed; the connection refused a new channel.

sessions before the revocation, as B sees them:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 10 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.424Z | p49-admin           |
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.737Z | p49-admin           |
  | 12 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 16 | slice012   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.003Z | p49-admin, p49-read |
  | 17 | slice012   | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.274Z | p49-admin, p49-read |
  | 18 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.830Z | p49-admin, p49-read |
  | 19 | slice01    | srlinux-cli  | port49                | 15       | pts/12 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:17.101Z | p49-admin, p49-read |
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

(a) A's open session after the revocation runs `show version`: true (show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:09:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-27T03:46:02.306Z Total Memory : 31558400 kB Free Memory : 12277096 kB <LONG> --{ running }--[ ]-- A:slice01@srl1# (late))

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

SR Linux help, B typed `tools system aaa authentication session 19 ?`:

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 19
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 19

--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 19usage: session <id>

List of active sessions in the system

Positional arguments:
  id                [number, range -2147483648..2147483647] System generated session ID

Local commands:
  disconnect*       Disconnect the cli session, requesting the cli to terminate
  stop*             Stop the aaa session, the process belonging to the session will be terminated gracefully

*** Not all commands are listed, press '?' again to see all options ***

--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 19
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

(b): `tools system aaa authentication session 18 stop` typed: back after 110ms (the closing session ended false, err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 18 stop
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 18 stop
<LONG>[id=18]:
    Stopping aaa session 18 (pid 7510)

Warning: Terminal doesn't support cursor position requests (CPR).

--{ running }--[  ]--
A:slice02@srl1#
```

(b): after `tools system aaa authentication session 18 stop`: the session's channel ended true after 1.1s; the SSH connection gone true after 1.1s

(b) the sessions after:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 10 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.424Z | p49-admin           |
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.737Z | p49-admin           |
  | 12 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 16 | slice012   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.003Z | p49-admin, p49-read |
  | 17 | slice012   | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.274Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(b) after the close: B's session runs `show version`: true (--{ running }--[ ]-- A:slice02@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:09:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-27T03:46:02.306Z Total Memory : 31558400 kB Free Memory : 12145600 kB <LONG> --{ running }--[ ]-- A:slice02@srl1#); C's: true (--{ running }--[ ]-- A:slice03@srl1# show version --{ running }--[ ]-- A:slice03@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:09:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-27T03:46:02.306Z Total Memory : 31558400 kB Free Memory : 12215308 kB <LONG> Warning: Terminal doesn't support cursor position reques...)

(c) A's agent ended: false; a mint for A after the close: port49 tk: the session is over: this principal was revoked at 2026-12-27T03:46:20Z; nothing is minted for it until an operator lifts the revocation (port49 revoke --lift) (exit: exit status 1)

(d) lift: ok true: lifted the revocation of user:alice@slice.port49.test (in force since 2026-12-27T03:46:20Z); mints are made for it again unless another revocation stands (port49 revoke --list). Contexts it marked stay revoked until a login with a tk minted from now joins them

(d) sessions with A's two and C's one:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 10 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.424Z | p49-admin           |
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.737Z | p49-admin           |
  | 12 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 16 | slice012   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.003Z | p49-admin, p49-read |
  | 17 | slice012   | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.274Z | p49-admin, p49-read |
  | 20 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:49.618Z | p49-admin, p49-read |
  | 21 | slice01    | srlinux-cli  | port49                | 15       | pts/12 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:49.888Z | p49-admin, p49-read |
  | 22 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:50.448Z | p49-admin, p49-read |
  | 23 | slice01    | srlinux-cli  | port49                | 15       | pts/13 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:50.720Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(d): `tools system aaa authentication session 20 stop` typed: back after 110ms (the closing session ended false, err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 20 stop
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 20 stop
<LONG>[id=20]:
    Stopping aaa session 20 (pid 8597)


--{ running }--[  ]--
A:slice02@srl1#
```

(d): after `tools system aaa authentication session 20 stop`: the session's channel ended true after 1.1s; the SSH connection gone true after 1.1s

(d) after: A's first session {Ended:true TransportDown:true After:1.105289272s TransportAfter:1.105339265s}, A's second {Ended:false TransportDown:false After:0s TransportAfter:0s}, C's ended false and runs `show version` true (--{ running }--[ ]-- A:slice03@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:09:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-27T03:46:02.306Z Total Memory : 31558400 kB Free Memory : 12175736 kB <LONG> --{ running }--[ ]-- A:slice03@srl1#)

(d) sessions after:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 10 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.424Z | p49-admin           |
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.737Z | p49-admin           |
  | 12 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 16 | slice012   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.003Z | p49-admin, p49-read |
  | 17 | slice012   | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.274Z | p49-admin, p49-read |
  | 22 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:50.448Z | p49-admin, p49-read |
  | 23 | slice01    | srlinux-cli  | port49                | 15       | pts/13 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:50.720Z | p49-admin, p49-read |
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
  | 10 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.424Z | p49-admin           |
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.737Z | p49-admin           |
  | 12 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 16 | slice012   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.003Z | p49-admin, p49-read |
  | 17 | slice012   | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.274Z | p49-admin, p49-read |
  | 22 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:50.448Z | p49-admin, p49-read |
  | 23 | slice01    | srlinux-cli  | port49                | 15       | pts/13 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:50.720Z | p49-admin, p49-read |
  | 24 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:47:00.941Z | p49-admin, p49-read |
  | 25 | slice01    | srlinux-cli  | port49                | 15       | pts/12 | 172.100.100.1 | mgmt             | 2026-12-27T03:47:01.218Z | p49-admin, p49-read |
  | 26 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:47:01.837Z | p49-admin, p49-read |
  | 27 | slice01    | srlinux-cli  | port49                | 15       | pts/14 | 172.100.100.1 | mgmt             | 2026-12-27T03:47:02.108Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(f): B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f): B typed `tools system aaa authentication session 22 stop`: back after 110ms (err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 22 stop
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 22 stop
<LONG>[id=22]:
    Stopping aaa session 22 (pid 8705)


--{ running }--[  ]--
A:slice02@srl1#
```

(f): B typed `tools system aaa authentication session 24 stop`: back after 110ms (err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 24 stop
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 24 stop
<LONG>[id=24]:
    Stopping aaa session 24 (pid 9017)


--{ running }--[  ]--
A:slice02@srl1#
```

(f): B typed `tools system aaa authentication session 26 stop`: back after 110ms (err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 26 stop
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 26 stop
<LONG>[id=26]:
    Stopping aaa session 26 (pid 9127)


--{ running }--[  ]--
A:slice02@srl1#
```

(f): the session table again holds 0 rows of slice01's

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
  | 10 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.424Z | p49-admin           |
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.737Z | p49-admin           |
  | 12 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 16 | slice012   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.003Z | p49-admin, p49-read |
  | 17 | slice012   | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.274Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(f): 60 s later: this client's connection answers a keepalive: false; OpenSSH master running: false (Control socket connect(<LONG>): No such file or directory)

(f): the session of slice012 (a name that starts with A's) runs `show version`: true (--{ running }--[ ]-- A:slice012@srl1# show version --{ running }--[ ]-- A:slice012@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:09:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-27T03:46:02.306Z Total Memory : 31558400 kB Free Memory : 12250068 kB <LONG> Warning: Terminal doesn't support cursor position requ...)

(f): afterwards B's own session runs `show version`: true; the unrelated user's: true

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
  | 10 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.424Z | p49-admin           |
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.737Z | p49-admin           |
  | 12 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 16 | slice012   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.003Z | p49-admin, p49-read |
  | 17 | slice012   | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.274Z | p49-admin, p49-read |
  | 28 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:48:16.387Z | p49-admin, p49-read |
  | 29 | slice01    | srlinux-cli  | port49                | 15       | pts/12 | 172.100.100.1 | mgmt             | 2026-12-27T03:48:16.663Z | p49-admin, p49-read |
  | 30 | slice01    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:48:17.282Z | p49-admin, p49-read |
  | 31 | slice01    | srlinux-cli  | port49                | 15       | pts/13 | 172.100.100.1 | mgmt             | 2026-12-27T03:48:17.557Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(f) with disconnect on the srlinux-cli row only: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(f) with disconnect on the srlinux-cli row only: B typed `tools system aaa authentication session 29 disconnect`: back after 110ms (err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 29 disconnect
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 29 disconnect
<LONG>[id=29]:
    Disconnecting srlinux-cli aaa session: 29


--{ running }--[  ]--
A:slice02@srl1#
```

(f) with disconnect on the srlinux-cli row only: B typed `tools system aaa authentication session 31 disconnect`: back after 110ms (err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 31 disconnect
--{ running }--[  ]--
A:slice02@srl1# tools system aaa authentication session 31 disconnect
<LONG>[id=31]:
    Disconnecting srlinux-cli aaa session: 31


--{ running }--[  ]--
A:slice02@srl1#
```

(f) with disconnect on the srlinux-cli row only: the session table again holds 0 rows of slice01's

(f) with disconnect on the srlinux-cli row only: this client's session ended true after 7.8s; OpenSSH's session ended true; this client's connection still answers a keepalive: true; OpenSSH master: running true (Master running (pid=3821299))

(f) with disconnect on the srlinux-cli row only: pty shell on the new channel: opened, first output "Last login: Sun Dec 27 03:48:17 2026 from 172.100.100.1", ran show version: true

(f) with disconnect on the srlinux-cli row only: exec `show version` on the new channel: opened true, ran true, error , first output "<LONG>"

(f) with disconnect on the srlinux-cli row only: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(f) with disconnect on the srlinux-cli row only: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sun Dec 27 03:48:38 2026 from 172.100.100.1"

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
  | 10 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.424Z | p49-admin           |
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.737Z | p49-admin           |
  | 12 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 16 | slice012   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.003Z | p49-admin, p49-read |
  | 17 | slice012   | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.274Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(f) with disconnect on the srlinux-cli row only: 60 s later: this client's connection answers a keepalive: true; OpenSSH master running: true (Master running (pid=3821299))

(f) with disconnect on the srlinux-cli row only: the session of slice012 (a name that starts with A's) runs `show version`: true (--{ running }--[ ]-- A:slice012@srl1# show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:09:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-27T03:46:02.306Z Total Memory : 31558400 kB Free Memory : 12228340 kB <LONG> --{ running }--[ ]-- A:slice012@srl1#)

(f) with disconnect on the srlinux-cli row only: afterwards B's own session runs `show version`: true; the unrelated user's: true

(f) with disconnect on the srlinux-cli row only: pty shell opened and ran `show version`; exec opened and ran `show version`; ControlMaster channel opened and ran `show version`

(g) tools system disconnect user <name>: A closed the shell (ssh exited true); the master connection is running: true (Master running (pid=3823756))

(g) tools system disconnect user <name>: the session table after A closed the shell:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name  | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 10 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.424Z | p49-admin           |
  | 11 | breakglass | sshd         | local                 |          | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:11.737Z | p49-admin           |
  | 12 | slice02    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*   | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03    | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03    | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 16 | slice012   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.003Z | p49-admin, p49-read |
  | 17 | slice012   | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:16.274Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(g) tools system disconnect user <name>: before the revoke, rows of A's in the session table: 0

(g) tools system disconnect user <name>: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(g) tools system disconnect user <name>: rows of A's in the session table: 0

(g) tools system disconnect user <name>: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(g) tools system disconnect user <name>: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sun Dec 27 03:49:57 2026 from 172.100.100.1"

(g) tools system disconnect user <name>: a new shell on the held connection: opened true, ran show version true

(g) tools system disconnect user <name>: the master's local port on this host, which is the client port the device sees: 46786

(g) tools system disconnect user <name>: B typed `tools system ssh-server mgmt`:

```
--{ running }--[  ]--
A:slice02@srl1# tools system ssh-server mgmt

--{ running }--[  ]--
A:slice02@srl1#
```

(g) tools system disconnect user <name>: B typed `info from running system ssh-server`:

```
--{ running }--[  ]--
A:slice02@srl1# info from running system ssh-server
--{ running }--[  ]--
A:slice02@srl1# info from running system ssh-server
Parsing error: While parsing 'ssh-server': Missing value for 'name'

--{ running }--[  ]--
A:slice02@srl1#
```

(g) tools system disconnect user <name>: B typed `tools system disconnect user slice01`: back after 110ms (B's session ended false, err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# tools system disconnect user slice012
--{ running }--[  ]--
A:slice02@srl1# tools system disconnect user slice012
Terminating cli session 17 owned by user 'slice012' logged from pts/11
<LONG>[id=17]:
    Disconnecting srlinux-cli aaa session: 17


--{ running }--[  ]--
A:slice02@srl1#
```

(g) tools system disconnect user <name>: after the attempt: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(g) tools system disconnect user <name>: after the attempt: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sun Dec 27 03:50:01 2026 from 172.100.100.1"

(g) tools system disconnect user <name>: after the attempt a new shell on the held connection: opened true, ran show version true

(g) tools system disconnect user <name>: the master is gone: false; still gone after 60 s: false; B, C and the similar login still run: true true false

(g) kill A's sshd from bash: A closed the shell (ssh exited true); the master connection is running: true (Master running (pid=3825947))

(g) kill A's sshd from bash: the session table after A closed the shell:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 12 | slice02   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*  | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03   | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 42 | slice012  | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:51:42.984Z | p49-admin, p49-read |
  | 43 | slice012  | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:51:43.246Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(g) kill A's sshd from bash: before the revoke, rows of A's in the session table: 0

(g) kill A's sshd from bash: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(g) kill A's sshd from bash: rows of A's in the session table: 0

(g) kill A's sshd from bash: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(g) kill A's sshd from bash: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sun Dec 27 03:51:44 2026 from 172.100.100.1"

(g) kill A's sshd from bash: a new shell on the held connection: opened true, ran show version true

(g) kill A's sshd from bash: the master's local port on this host, which is the client port the device sees: 50576

(g) kill A's sshd from bash: B typed `bash`: back after 110ms (B's session ended false, err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# bash
slice02@srl1:~$
```

(g) kill A's sshd from bash: B typed `sudo -n -l`: back after 110ms (B's session ended false, err <nil>):

```
slice02@srl1:~$
```

(g) kill A's sshd from bash: B typed `ps -eo pid,ppid,user,args | grep 'sshd-session: slice01 '`: back after 110ms (B's session ended false, err <nil>):

```
10291    4432 root     sshd-session: slice01 [priv]
  10399    4432 root     sshd-session: slice01 [priv]
  12462    4432 root     sshd-session: slice01 [priv]
  14338    4432 root     sshd-session: slice01 [priv]
  15031   14914 slice02  grep sshd-session: slice01 
slice02@srl1:~$
```

(g) kill A's sshd from bash: B typed `kill 10291`: back after 110ms (B's session ended false, err <nil>):

```
bash: kill: (10291) - Operation not permitted
slice02@srl1:~$
```

(g) kill A's sshd from bash: B typed `sudo -n kill 10291`: back after 110ms (B's session ended false, err <nil>):

```
slice02@srl1:~$
```

(g) kill A's sshd from bash: B typed `ps -eo pid,ppid,user,args | grep 'sshd-session: slice01 '`: back after 110ms (B's session ended false, err <nil>):

```
10291    4432 root     sshd-session: slice01 [priv]
  10399    4432 root     sshd-session: slice01 [priv]
  12462    4432 root     sshd-session: slice01 [priv]
  14338    4432 root     sshd-session: slice01 [priv]
  15282   14914 slice02  grep sshd-session: slice01 
slice02@srl1:~$
```

(g) kill A's sshd from bash: after the attempt: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(g) kill A's sshd from bash: after the attempt: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sun Dec 27 03:51:49 2026 from 172.100.100.1"

(g) kill A's sshd from bash: after the attempt a new shell on the held connection: opened true, ran show version true

(g) kill A's sshd from bash: the master is gone: false; still gone after 60 s: false; B, C and the similar login still run: true true true

(g) kill A's sshd from bash as the break-glass admin: A closed the shell (ssh exited true); the master connection is running: true (Master running (pid=3828882))

(g) kill A's sshd from bash as the break-glass admin: the session table after A closed the shell:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 12 | slice02   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*  | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03   | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 42 | slice012  | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:51:42.984Z | p49-admin, p49-read |
  | 43 | slice012  | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:51:43.246Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(g) kill A's sshd from bash as the break-glass admin: before the revoke, rows of A's in the session table: 0

(g) kill A's sshd from bash as the break-glass admin: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(g) kill A's sshd from bash as the break-glass admin: rows of A's in the session table: 0

(g) kill A's sshd from bash as the break-glass admin: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(g) kill A's sshd from bash as the break-glass admin: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sun Dec 27 03:53:37 2026 from 172.100.100.1"

(g) kill A's sshd from bash as the break-glass admin: a new shell on the held connection: opened true, ran show version true

(g) kill A's sshd from bash as the break-glass admin: the master's local port on this host, which is the client port the device sees: 48444

(g) kill A's sshd from bash as the break-glass admin: B typed `bash`: back after 910ms (B's session ended false, err <nil>):

```
--{ running }--[  ]--
A:breakglass@srl1# bash
--{ running }--[  ]--
A:breakglass@srl1# bash
breakglass@srl1:~$
```

(g) kill A's sshd from bash as the break-glass admin: B typed `id`: back after 100ms (B's session ended false, err <nil>):

```
uid=48872620(breakglass) gid=991(ntwkuser) groups=991(ntwkuser)
breakglass@srl1:~$
```

(g) kill A's sshd from bash as the break-glass admin: B typed `sudo -n -l`: back after 110ms (B's session ended false, err <nil>):

```
breakglass@srl1:~$
```

(g) kill A's sshd from bash as the break-glass admin: B typed `ps -eo pid,ppid,user,args | grep 'sshd-session: slice01 '`: back after 110ms (B's session ended false, err <nil>):

```
10291    4432 root     sshd-session: slice01 [priv]
  10399    4432 root     sshd-session: slice01 [priv]
  12462    4432 root     sshd-session: slice01 [priv]
  14338    4432 root     sshd-session: slice01 [priv]
  16889    4432 root     sshd-session: slice01 [priv]
  17789   17592 breakgl+ grep sshd-session: slice01 
breakglass@srl1:~$
```

(g) kill A's sshd from bash as the break-glass admin: B typed `kill 10291`: back after 110ms (B's session ended false, err <nil>):

```
bash: kill: (10291) - Operation not permitted
breakglass@srl1:~$
```

(g) kill A's sshd from bash as the break-glass admin: B typed `sudo -n kill 10291`: back after 110ms (B's session ended false, err <nil>):

```
breakglass@srl1:~$
```

(g) kill A's sshd from bash as the break-glass admin: B typed `ps -eo pid,ppid,user,args | grep 'sshd-session: slice01 '`: back after 110ms (B's session ended false, err <nil>):

```
10291    4432 root     sshd-session: slice01 [priv]
  10399    4432 root     sshd-session: slice01 [priv]
  12462    4432 root     sshd-session: slice01 [priv]
  14338    4432 root     sshd-session: slice01 [priv]
  16889    4432 root     sshd-session: slice01 [priv]
  18057   17592 breakgl+ grep sshd-session: slice01 
breakglass@srl1:~$
```

(g) kill A's sshd from bash as the break-glass admin: after the attempt: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(g) kill A's sshd from bash as the break-glass admin: after the attempt: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sun Dec 27 03:53:42 2026 from 172.100.100.1"

(g) kill A's sshd from bash as the break-glass admin: after the attempt a new shell on the held connection: opened true, ran show version true

(g) kill A's sshd from bash as the break-glass admin: the master is gone: false; still gone after 60 s: false; B, C and the similar login still run: true true true

(g) disable and enable the mgmt ssh server: A closed the shell (ssh exited true); the master connection is running: true (Master running (pid=3832035))

(g) disable and enable the mgmt ssh server: the session table after A closed the shell:

```
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 12 | slice02   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*  | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03   | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 42 | slice012  | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:51:42.984Z | p49-admin, p49-read |
  | 43 | slice012  | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:51:43.246Z | p49-admin, p49-read |
  <LONG>

--{ running }--[  ]--
A:slice02@srl1#
```

(g) disable and enable the mgmt ssh server: before the revoke, rows of A's in the session table: 0

(g) disable and enable the mgmt ssh server: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(g) disable and enable the mgmt ssh server: rows of A's in the session table: 0

(g) disable and enable the mgmt ssh server: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(g) disable and enable the mgmt ssh server: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sun Dec 27 03:55:34 2026 from 172.100.100.1"

(g) disable and enable the mgmt ssh server: a new shell on the held connection: opened true, ran show version true

(g) disable and enable the mgmt ssh server: the master's local port on this host, which is the client port the device sees: 41028

(g) disable and enable the mgmt ssh server: B typed `enter candidate`: back after 110ms (B's session ended false, err <nil>):

```
--{ running }--[  ]--
A:slice02@srl1# enter candidate

--{ candidate shared default }--[  ]--
A:slice02@srl1#
```

(g) disable and enable the mgmt ssh server: B typed `set / system ssh-server mgmt admin-state disable`: back after 110ms (B's session ended false, err <nil>):

```
--{ candidate shared default }--[  ]--
A:slice02@srl1# set / system ssh-server mgmt admin-state disable
--{ candidate shared default }--[  ]--
A:slice02@srl1# set / system ssh-server mgmt admin-state disable

--{ * candidate shared default }--[  ]--
A:slice02@srl1#
```

(g) disable and enable the mgmt ssh server: B typed `commit now`: back after 110ms (B's session ended false, err <nil>):

```
--{ * candidate shared default }--[  ]--
A:slice02@srl1# commit now
All changes have been committed. Leaving candidate mode.

--{ + running }--[  ]--
A:slice02@srl1#
```

(g) disable and enable the mgmt ssh server: B typed `enter candidate`: back after 110ms (B's session ended false, err <nil>):

```
--{ + running }--[  ]--
A:slice02@srl1# enter candidate

--{ + candidate shared default }--[  ]--
A:slice02@srl1#
```

(g) disable and enable the mgmt ssh server: B typed `set / system ssh-server mgmt admin-state enable`: back after 110ms (B's session ended false, err <nil>):

```
--{ + candidate shared default }--[  ]--
A:slice02@srl1# set / system ssh-server mgmt admin-state enable
--{ + candidate shared default }--[  ]--
A:slice02@srl1# set / system ssh-server mgmt admin-state enable

--{ +* candidate shared default }--[  ]--
A:slice02@srl1#
```

(g) disable and enable the mgmt ssh server: B typed `commit now`: back after 110ms (B's session ended false, err <nil>):

```
--{ +* candidate shared default }--[  ]--
A:slice02@srl1# commit now
All changes have been committed. Leaving candidate mode.

--{ + running }--[  ]--
A:slice02@srl1#
```

(g) disable and enable the mgmt ssh server: after the attempt: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(g) disable and enable the mgmt ssh server: after the attempt: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sun Dec 27 03:55:39 2026 from 172.100.100.1"

(g) disable and enable the mgmt ssh server: after the attempt a new shell on the held connection: opened true, ran show version true

(g) disable and enable the mgmt ssh server: the master is gone: false; still gone after 60 s: false; B, C and the similar login still run: true true true

(g) restart the mgmt ssh server app: A closed the shell (ssh exited true); the master connection is running: true (Master running (pid=3834871))

(g) restart the mgmt ssh server app: the session table after A closed the shell:

```
--{ + running }--[  ]--
A:slice02@srl1# show system aaa authentication session
--{ + running }--[  ]--
A:slice02@srl1# show system aaa authentication session
  <LONG>
  | ID | User name | Service name | Authentication method | Priv-lvl |  TTY   |  Remote host  | Network instance |        Login time        |        Role         |
  <LONG>
  | 12 | slice02   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.325Z | p49-admin, p49-read |
  | 13 | slice02*  | srlinux-cli  | port49                | 15       | pts/9  | 172.100.100.1 | mgmt             | 2026-12-27T03:46:14.608Z | p49-admin, p49-read |
  | 14 | slice03   | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.172Z | p49-admin, p49-read |
  | 15 | slice03   | srlinux-cli  | port49                | 15       | pts/10 | 172.100.100.1 | mgmt             | 2026-12-27T03:46:15.444Z | p49-admin, p49-read |
  | 42 | slice012  | sshd         | port49                | 15       | ssh    | 172.100.100.1 | mgmt             | 2026-12-27T03:51:42.984Z | p49-admin, p49-read |
  | 43 | slice012  | srlinux-cli  | port49                | 15       | pts/11 | 172.100.100.1 | mgmt             | 2026-12-27T03:51:43.246Z | p49-admin, p49-read |
  <LONG>

--{ + running }--[  ]--
A:slice02@srl1#
```

(g) restart the mgmt ssh server app: before the revoke, rows of A's in the session table: 0

(g) restart the mgmt ssh server app: B revoked A (exit 0): target: user:alice@slice.port49.test (subject slice_operator)

(g) restart the mgmt ssh server app: rows of A's in the session table: 0

(g) restart the mgmt ssh server app: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(g) restart the mgmt ssh server app: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sun Dec 27 03:57:25 2026 from 172.100.100.1"

(g) restart the mgmt ssh server app: a new shell on the held connection: opened true, ran show version true

(g) restart the mgmt ssh server app: the master's local port on this host, which is the client port the device sees: 45806

(g) restart the mgmt ssh server app: B typed `tools system app-management application ?`:

```
--{ + running }--[  ]--
A:slice02@srl1# tools system app-management application
--{ + running }--[  ]--
A:slice02@srl1# tools system app-management application

--{ + running }--[  ]--
A:slice02@srl1# tools system app-management applicationusage: application <name>

List of all applications managed by the application manager

Positional arguments:
  name              [string, length 0..4096 bytes] Unique name of this application instance


--{ + running }--[  ]--
A:slice02@srl1# tools system app-management application<name>
```

(g) restart the mgmt ssh server app: the ssh applications:

```
--{ + running }--[  ]--
A:slice02@srl1# info from state system app-management application * | grep -i ssh
--{ + running }--[  ]--
A:slice02@srl1# info from state system app-management application * | grep -i ssh
                srl_nokia-ssh
    application sshd-mgmt {
        launch-command "unset TZ; LD_PRELOAD=\"\" /usr/sbin/sshd -f <LONG>"
        search-command "sshd: /usr/sbin/sshd -f <LONG>"
        version "OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.6 7 Apr 2026"
    application sshd-mgmt-netconf {
        launch-command "unset TZ; LD_PRELOAD=\"\" /usr/sbin/sshd -f <LONG>"
        search-command "sshd: /usr/sbin/sshd -f <LONG>"
        version "OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.6 7 Apr 2026"

--{ + running }--[  ]--
A:slice02@srl1#
```

(g) restart the mgmt ssh server app: B typed `tools system app-management application sshd-mgmt restart`: back after 210ms (B's session ended false, err <nil>):

```
--{ + running }--[  ]--
A:slice02@srl1# tools system app-management application sshd-mgmt restart
--{ + running }--[  ]--
A:slice02@srl1# tools system app-management application sshd-mgmt restart
<LONG>[name=sshd-mgmt]:
    Application 'sshd-mgmt' was killed with signal 15 (SIGTERM)

<LONG>[name=sshd-mgmt]:
Application 'sshd-mgmt' was restarted



--{ + running }--[  ]--
A:slice02@srl1#
```

(g) restart the mgmt ssh server app: after the attempt: OpenSSH ControlMaster exec `show version`: opened true, ran true, error , first output "<LONG>"

(g) restart the mgmt ssh server app: after the attempt: OpenSSH ControlMaster pty shell: ran show version true, first output "Last login: Sun Dec 27 03:57:30 2026 from 172.100.100.1"

(g) restart the mgmt ssh server app: after the attempt a new shell on the held connection: opened true, ran show version true

(g) restart the mgmt ssh server app: the master is gone: false; still gone after 60 s: false; B, C and the similar login still run: true true true

(e): `tools system aaa authentication session 71 stop` typed: back after 1.01s (the closing session ended false, err <nil>):

```
--{ + running }--[  ]--
A:breakglass@srl1# tools system aaa authentication session 71 stop
--{ + running }--[  ]--
A:breakglass@srl1# tools system aaa authentication session 71 stop
<LONG>[id=71]:
    Stopping aaa session 71 (pid 24270)


--{ + running }--[  ]--
A:breakglass@srl1#
```

(e): after `tools system aaa authentication session 71 stop`: the session's channel ended true after 2s; the SSH connection gone true after 2s

(e) A's session: {Ended:true TransportDown:true After:2.011559249s TransportAfter:2.011593633s}; the break-glass session still runs `show version`: true (show version <LONG> Hostname : srl1 Chassis Type : 7220 IXR-D2L Part Number : Sim Part No. Serial Number : Sim Serial No. System HW MAC Address: 1A:09:00:FF:00:00 OS : SR Linux Software Version : v26.7.2 Build Number : 519-g94fbd638fa8 Architecture : x86_64 Last Booted : 2026-12-27T03:46:02.306Z Total Memory : 31558400 kB Free Memory : 12108340 kB <LONG> --{ + running }--[ ]-- A:breakglass@srl1# (late))

