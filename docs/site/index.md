---
title: port49
description: Sign in to your routers and switches with your company login or a certificate, instead of a shared TACACS+ password.
---

# port49

port49 is a TACACS+ server. Your engineers sign in to routers and switches with your company login
(through Keycloak or another OIDC provider), a certificate or a directory password, instead of a
shared password. The devices need no new software, only the TACACS+ lines they already understand.

## What it looks like

An engineer runs this on their laptop:

```sh title="On your workstation"
port49 login --oidc               # sign in once, in the browser
port49 ssh edge-rtr-1             # a shell on the router
port49 ssh edge-rtr-1 -- show version
```

[`port49 login`](reference/commands/port49.md#port49-login) signs them in, and
[`port49 ssh`](reference/commands/port49.md#port49-ssh) makes a password that works once, on that one device, for a few minutes.
They never type a device password, and a captured session holds nothing worth stealing.

## What you get

- **One login per person.** [Revoke](operate/people/revoke.md) someone once, and they lose access to every device. With an
  LDAP directory, access follows their groups.
- **Who may do what is a file you review.** [`port49 policy diff`](reference/commands/port49.md#port49-policy-diff)
  fails a change that gives someone more access until a test or a note explains it.
- **A record of every login,** with the person's name instead of a shared account, and of every command the device asks
  port49 about.
- **A plan for a bad day.** When port49 is down, devices use their local account. Each
  [device page](install/device/index.md) says what we measured on that platform.

## Devices it works with

[Arista EOS](install/device/arista-eos.md), [Cisco IOS XE](install/device/cisco-ios-xe.md),
[NX-OS](install/device/cisco-nx-os.md), [IOS XR](install/device/cisco-ios-xr.md),
[Juniper Junos](install/device/juniper-junos.md) and [Nokia SR Linux](install/device/nokia-sr-linux.md).
Another platform may work: see [Other platforms](install/device/other-platforms.md).

## What you need

- Linux servers with systemd, one Docker host, or a Kubernetes cluster with Helm. port49 keeps its data in etcd.
- A way people already sign in: an OIDC provider, a certificate authority, or an LDAP directory.
- Your device list, from NetBox, Nautobot or a file.

## Start

- **[Is port49 right for you?](start/is-it-for-you.md)** What it needs, and what doesn't work yet.
- **[How a login works](start/how-a-login-works.md):** one engineer's login, step by step.
- **[A small pilot](start/pilot.md):** one real switch, next to your old server.

Already running port49? [Log in to a device](use/log-in.md), [check that it is healthy](operate/check-health.md), or
[fix a problem](fix/index.md). Running an AI agent? Start at [For AI agents](agents/index.md).

port49 is pre-release. The first beta is `v0.1.0`, and [Versions](reference/versions.md) says what
beta promises. Source: <https://github.com/blanketfish/port49>, Apache-2.0. To
contribute, read [CONTRIBUTING.md](https://github.com/blanketfish/port49/blob/main/CONTRIBUTING.md).
