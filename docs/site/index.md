---
title: port49
description: A TACACS+ server that lets people log in to routers and switches with their company login or a certificate, instead of a shared password.
---

# port49

port49 is a TACACS+ server for network teams. Your engineers log in to routers and switches with their company
login, a certificate or their directory password, and nobody shares a device password any more.

You don't install anything on your routers and switches. You change a few lines of their configuration, so that they ask
port49 who may log in.

[Try it on your laptop](start/try-it.md){ .md-button .md-button--primary }
[What you need](start/is-it-for-you.md){ .md-button }

## What it looks like

An engineer types this on their laptop:

```sh title="On your workstation"
port49 login --oidc                      # once, in the browser
port49 ssh edge-rtr-1                    # a shell on the router
port49 ssh edge-rtr-1 -- show version    # or one command
```

[`port49 login`](reference/commands/port49.md#port49-login) signs them in for the day.
[`port49 ssh`](reference/commands/port49.md#port49-ssh) gets a temporary password that is good for that one device, and
types it for them.

[How a login works](start/how-a-login-works.md) shows it step by step.

## What you get

- **People log in as themselves.** When someone leaves your company, [one command](operate/people/revoke.md) stops their logins on every
  device.
- **One file says who may do what.** You review a change to it like any other change, and
  [`port49 policy diff`](reference/commands/port49.md#port49-policy-diff) shows who would gain access.
- **A log with names.** It records every login, and every command a device asks port49 about.
- **A way in when port49 is down.** Devices then use their local account. We measured that on every platform below.

## Devices it works with

[Arista EOS](install/device/arista-eos.md), [Cisco IOS XE](install/device/cisco-ios-xe.md),
[NX-OS](install/device/cisco-nx-os.md) and [IOS XR](install/device/cisco-ios-xr.md),
[Juniper Junos](install/device/juniper-junos.md) and [Nokia SR Linux](install/device/nokia-sr-linux.md).
[Other platforms](install/device/other-platforms.md) may work.

## What you need

- Linux servers with systemd, one Docker host, or Kubernetes with Helm.
- A way people already sign in: an identity provider such as Keycloak, a certificate authority, or an LDAP directory.
- A list of your devices, from NetBox, Nautobot or a file.

[What you need](start/is-it-for-you.md) has the details.

port49 is pre-release: the first beta will be `v0.1.0` ([Versions](reference/versions.md)).

## Already running port49?

[Log in to a device](use/log-in.md), [check its health](operate/check-health.md) or [fix a problem](fix/index.md).
AI agents start at [For AI agents](agents/index.md).

port49 is open source under Apache-2.0: [the code](https://github.com/blanketfish/port49) and
[how to contribute](https://github.com/blanketfish/port49/blob/main/CONTRIBUTING.md).
