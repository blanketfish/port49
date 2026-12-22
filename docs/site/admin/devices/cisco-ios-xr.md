---
title: Cisco IOS XR
description: Set up a Cisco IOS XR router so people log in through port49, and what to do when something goes wrong.
---

# Cisco IOS XR

## What you'll have and what you need

This page sets up a Cisco IOS XR router so people log in through port49, and port49 decides what each may run. It takes about fifteen minutes.

You need:

- SSH access, and a local [break-glass](../../concepts/index.md#glossary) account: the device's own login for when port49 can't answer.
- Two running port49d servers, and a `platforms:` block for XR in your policy file.
- We tested XRd control plane 26.1.1, a container, over plain TCP and TLS. We haven't tested hardware routers or other releases. We don't know the oldest release with the TLS client.

!!! warning "Break-glass is refused while port49d answers, on the console too"
    XR's console asks port49 as well. If port49 has a problem, you may have to stop port49d to get in. [The steps are below](#what-happens-when-port49-is-down).

## The configuration to load

Load one file from `deploy/device-aaa/`:

- [`cisco_iosxr.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxr.cfg) uses TACACS+ on port 49.
- [`cisco_iosxr-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxr-tls.cfg) uses TLS. Always set the server's `port` to port49d's RFC 9887 listener, because XR dials 49 otherwise.

Replace every placeholder first. The [placeholders table](index.md#placeholders) says what each one is. Then add the [`policy-platforms.yaml`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/policy-platforms.yaml) block to your policy file. Without it the login works, but XR refuses every command locally with `% This command is not authorized`, and nothing works:

```yaml
platforms:
  cisco_iosxr:
    privilege:
      readonly: ["priv-lvl=1"]
      operator: ["priv-lvl=1"]
      admin: ["priv-lvl=15"]
```

These lines do the work:

```text
tacacs source-interface <SOURCE_INTERFACE> vrf <MGMT_VRF>
tacacs-server host <PORT49_1> key 0 <KEY>
aaa group server tacacs+ port49
 server <PORT49_1>
 server <PORT49_2>
aaa authentication login default group port49 local
aaa authorization exec default group port49 local
aaa authorization commands default group port49 local
```

Over TLS, each host carries its port and options, one option per line:

```text
tacacs-server host <PORT49_1> port <TLS_PORT> tls trustpoint <CERT_ID>
tacacs-server host <PORT49_1> port <TLS_PORT> single-connection
```

The group's `vrf` line is for a named management VRF only. If you manage in the default VRF, leave it out.

## Paste it, step by step

!!! warning "A wrong line doesn't stop the commit"
    XR can accept a `commit` with a refused line missing, and then show nothing about it. Read the paste for `% Invalid input` before you `commit`. After the `commit`, the pasting session can do nothing more, and break-glass is refused. Don't use `commit confirmed`: the file was gone after the timer in all four runs.

On a router that doesn't use port49 yet:

1. Create the break-glass account by hand, with a secret only you know, and add the `platforms:` block to your policy.
2. Use the safe order: paste with the router out of the inventory or with port49d stopped, read the config back, and then add the router.
3. Log in over SSH with break-glass, go to configuration mode, and paste the whole file. Read the paste for `% Invalid input`.
4. Type `commit`. Nothing changes before it. A session that closed before it left none of the file's lines.
5. Read the configuration back, and check that every line of the file is there.
6. Add the router to the inventory on every port49d it uses, or start port49d again if you stopped it. We haven't measured a wait here on XR.
7. Log in over SSH as a port49 user. XR has no save step: the `commit` put the file in.

On a router that uses port49 already, a port49 user who may configure it pastes the file and commits. We tested that once, to put a corrected file in.

## Check that it works

1. Read the configuration back and check that every line of the file is there.
2. Log in over SSH as a port49 user. You should get in, with what your policy allows.
3. Try break-glass over SSH and on the console. While port49d answers, the router refuses it. That is correct.

## Locked out partway

Use the first of these that you can:

1. A port49 user who may configure the router logs in and repairs it.
2. If there is no such user, take the router out of the inventory on every port49d it uses. Wait for `inventory reloaded` in each port49d's log, then wait a minute, and log in as break-glass.
3. Or stop every port49d the router uses. Break-glass logs in then.

Stopping port49d takes port49 away from every device it serves. Once you are in, remove `aaa authorization commands default group port49 local` and `commit`. Then fix the file, paste it again, and put the router back in the inventory. [To get in with break-glass](../../operate/troubleshooting/index.md#no-token-way-in) has the cases of a synced inventory and a small fleet.

## What happens when port49 is down

| What you see | How long | What to do |
|---|---|---|
| port49d is stopped. Break-glass logs in, over SSH and on the console. | Until port49d runs | Use break-glass. Start port49d. |
| port49d answers but its store is down. Break-glass is refused, over SSH and on the console. | About 5 seconds on etcd, until port49d stops listening | Wait 15 seconds, then stop port49d if it is still refused. |
| No port49d answers at all. Break-glass gets in, in under a second. | Until one answers | Use break-glass. |
| A port49d just came back. Users are refused. | About half a minute | Wait. |

### Break-glass while port49d answers {#break-glass-while-port49d-answers}

| port49d | Over SSH | On the console |
|---|---|---|
| Answers, store healthy | Refused | Refused |
| Answers `ERROR` | Refused, in three tries | Refused |
| Stopped | Logs in | Logs in |

To get in while port49d answers:

1. If port49 works, log in over SSH as a port49 user.
2. If not, stop every port49d in the router's server list. Then log in with break-glass. Until you start port49d again, nobody can log in with a token on any device that uses it.

The console then shows `port49: authentication failed` or `not authorized to start an EXEC shell`. [Break-glass on the console at all times](cisco-ios-xr-details.md#console-lines) is possible, and port49 doesn't recommend it. We haven't tested a hardware router's console.

## Turning it off again

We haven't tested taking port49 off an XR router. Before you try, take the router out of the inventory so break-glass can log in, and keep a session open.

## Problems you may see

| What you see | Why | What to do |
|---|---|---|
| Every command is refused with `% This command is not authorized`. | The policy has no `platforms:` block for XR. | Add the block. |
| A local account logs in without port49 for about 24 to 46 seconds after earlier failures. | XR answers locally after failures. | Keep local accounts to break-glass only. |
| `commit` is refused after you moved a host's port. | XR may refuse to remove a group member and re-add its host in one commit. We haven't measured it. | Remove the member in its own commit first. |
| `vrf default` reverts the whole commit. | XR reserves `default`. The file says so. | Leave the group's `vrf` line out. |

For the measurements behind this page, see [How Cisco IOS XR behaves, and how we tested it](cisco-ios-xr-details.md). Before enrolling a certificate, set a `domain name`: [why](cisco-ios-xr-details.md#unmeasured).
