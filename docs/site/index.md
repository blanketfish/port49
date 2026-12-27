---
title: port49
description: A TACACS+ server that brings single sign-on to the routers and switches you already have.
---

# Your routers can't do single sign-on. port49 does it for them.

Sign in once with your company login, then open any device your policy allows. port49 is a TACACS+ server, so your routers and switches
need nothing new installed. They get the normal TACACS+ configuration you already know, pointed at port49.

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

- **Your password never touches a device.** Each login gets its own password. It works on that one device, then expires.
- **YubiKey touch, where you want it.** Ask for [a touch](install/second-factor-per-login.md) before a login to your most important
  devices, or all of them.
- **Automation without saved passwords.** [Ansible](use/ansible.md), [Python](use/python.md) and
  [backup jobs](install/scripts-and-services.md) sign in as themselves and get a temporary password for each device.
- **Policy you can test.** [See who gains or loses access](operate/policy/test-and-review.md) before a change goes live.
- **A log that says why.** See who logged in, what they ran, and [which rule allowed or refused it](reference/decision-log.md).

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

[Log in to a device](use/log-in.md), [check its health](operate/check-health.md) or [troubleshoot a problem](troubleshoot/index.md).
AI agents start at [For AI agents](agents/index.md).

port49 is open source under Apache-2.0: [the code](https://github.com/blanketfish/port49) and
[how to contribute](https://github.com/blanketfish/port49/blob/main/CONTRIBUTING.md).
