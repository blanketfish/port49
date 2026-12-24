---
title: "Is port49 right for you?"
description: What port49 needs, what it costs to run, what we haven't tested yet, and when it is the wrong choice.
---

# Is port49 right for you?

<!-- How long the pilot takes goes here, once the pilot page has been timed. -->

## When it is the wrong choice

Look for something else, for now, if one of these is you:

- Most people who log in to devices work only on Windows.
- Nobody can look after etcd, the database port49 uses, and its certificates.
- NAT you can't remove sits between your devices and port49d.
- You need a support contract or a stable configuration.
- Your platforms aren't listed and you can't test them.

## Your devices

The lab tested Arista EOS, Cisco IOS XE, IOS XR and NX-OS, Juniper Junos and Nokia SR Linux, on virtual images
([the list](../install/device/index.md)). Other TACACS+ devices may work, untested
([Other platforms](../install/device/other-platforms.md)).

Devices keep their software and get new TACACS+ lines. port49d knows a device by its source address, so NAT
between the two breaks every login ([why](../reference/requirements.md#device-source-address)).

## What you run

port49d answers the devices. The broker signs people in. Both keep their data in a three-member etcd that you install.
An optional program reads NetBox or Nautobot.

| Method | Machines | One failure stops logins? |
|---|---|---|
| systemd | three for etcd, and two that each run port49d and the broker (you can start with one) | no |
| Containers | one Docker host, one port49d | yes |
| Helm | your Kubernetes cluster: two port49d, two brokers, etcd | no |

You look after etcd's backups and fast disk, NTP, and certificate renewals.

## Certificates

A container trial makes them all. For production:

- A new CA for etcd, and six certificates from it: three members, and logins for port49d, the broker and you.
- A TLS certificate for the broker, from any CA. You give people that CA's file.
- Your people's CA, if they sign in with certificates.
- The TACACS+ key on your devices.

port49 makes the rest. It alerts before its own etcd logins expire, not before the etcd members' certificates or the broker's TLS
certificate do
([the full list](../install/index.md#the-certificates)).

The people who administer port49 itself need a security key (YubiKey), for example to revoke someone's access. Everyone else needs one only
if your policy asks for a touch at login.

## How people sign in

- **Your identity provider (OIDC):** tested with Keycloak only. Entra ID and Okta are untested
  ([read this first](../install/sign-in/oidc.md)).
- **Client certificates** from your CA.
- **A directory password** and authenticator code, against LDAP or Active Directory.

Disabling someone in Entra ID doesn't end their port49 access: they can get into devices for up to 12 hours more, and a device session
that is open can last longer.
[`port49 revoke`](../operate/people/revoke.md) ends it now.
The broker needn't be reachable from the internet, except for
[back-channel logout](../install/sign-in/oidc.md#back-channel-logout), which Entra doesn't offer.

Access by group needs LDAP or Active Directory; port49 doesn't read the identity provider's groups. Without one, list
each person in the policy.

## The client

`port49` runs on Linux and macOS; no Windows client, WSL untested. OIDC and directory sign-ins last 12 hours by default.

[`port49 ssh`](../reference/commands/port49.md#port49-ssh) connects with OpenSSH. For SecureCRT or PuTTY,
[`port49 token`](../reference/commands/port49.md#port49-token) prints a token for one device and username, to paste at the
password prompt. Use it within 30s to 15m ([`token_ttl`](../reference/config/policy.md#subjects-token_ttl)).
Because devices retry, that device accepts it again for 15 minutes after each use, 2 hours at most
([`receipt_idle_ttl`](../reference/config/port49d.md#receipt_idle_ttl)).

## Break-glass

As with `group tacacs+ local` today, the device's local account works when no port49d answers, even one that
has lost its database. While port49 answers, devices refuse it, usually on the console too, so a wrong password
goes unnoticed until an emergency. [Test it](../install/device/index.md#break-glass-password) on each platform.

## It is pre-release

The first beta will be v0.1.0; until 1.0.0, configuration may change ([Versions](../reference/versions.md)).
Devices you haven't moved stay on your old TACACS+ server.

Next: [How a login works](how-a-login-works.md). In a hurry? Go to [a small pilot](pilot.md), one switch beside your old TACACS+ server.
