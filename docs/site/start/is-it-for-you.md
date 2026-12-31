---
title: "What you need"
description: The devices, servers and sign-in port49 works with, and what to know before you go to production.
---

# What you need

You can try port49 [on your laptop](try-it.md) without touching a device, then on [one real switch](pilot.md) beside your current
TACACS+ server. A real install needs the following.

## Your devices

Your devices get the normal TACACS+ configuration you already know, pointed at port49. There is nothing to install on them. Move one
device at a time: the others stay on your old TACACS+ server.

We tested Arista EOS, Cisco IOS XE, IOS XR and NX-OS, Juniper Junos and Nokia SR Linux, on virtual images
([setup pages](../install/device/index.md)). For anything else that speaks TACACS+, start with
[Other platforms](../install/device/other-platforms.md).

port49 knows a device by its address. If there is NAT on the way, put port49d on the devices' side of it, or give each device a fixed
address of its own ([why](../reference/requirements.md#device-source-address)).

## Your servers

Pick what you already run:

| Method | Machines | Logins go on when one fails |
|---|---|---|
| Containers | one Docker host. The quickest start. | no: this runs on one machine |
| systemd | three for etcd, and two or more for port49. You can start with one of those. | yes, from two port49 servers on |
| Helm | your Kubernetes cluster | yes |

port49 keeps its data in etcd, a small database that you install with it. The install pages take you through it, and
[backups](../install/backups.md) and [alerts](../install/monitoring.md) come with port49.

## How your people sign in

Use what you have:

- **Your identity provider (OIDC).** Tested with Keycloak. We haven't tested Entra ID or Okta yet
  ([set it up](../install/sign-in/oidc.md)).
- **Certificates** from your CA.
- **A directory password** and authenticator code, with LDAP or Active Directory.

To give access by group, connect port49 to [your LDAP directory or Active Directory](../install/sign-in/groups.md), whichever way your people sign in.

When someone leaves your company, run [`port49 revoke`](../operate/people/revoke.md). It ends their access to every device. Do this even if you disable
them in Entra ID, because a sign-in they already have lasts up to 12 hours, and an open device session can last longer.

## What your people run

`port49` is one program for Linux and macOS. Most people just type [`port49 ssh core-sw01`](../reference/commands/port49.md#port49-ssh). For anything else that asks for a password,
such as PuTTY or a console cable, port49 gives you a [one-time password to paste](../use/log-in.md#other-ssh-program).

**On Windows,** run port49 in WSL (Ubuntu). We've tested it there, YubiKey included ([how](../use/hardware-keys.md#windows)). There's no native
Windows version yet.

The people who administer port49 also need a [YubiKey](../use/hardware-keys.md).

## What if port49 is down?

Each device falls back to its local accounts, as it does with TACACS+ today. [Try it once on each type of
device](../install/device/index.md#break-glass-password) before you need it.

## For your security team

The [threat model](../reference/threat-model.md) says what port49 protects, what an attacker gets from each part, and how it was tested.

## Versions

port49 is new: `v0.1.0` will be the first beta. Until `1.0.0` a new version may change the configuration, and its release notes say how
([Versions](../reference/versions.md)).

**Next:** [How a login works](how-a-login-works.md), or go straight to [Try it on your laptop](try-it.md).
