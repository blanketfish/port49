---
title: Is port49 right for you?
description: What port49 needs, what it costs to run, what we haven't tested yet, and when it is the wrong choice.
---

# Is port49 right for you?

After this page you can say whether port49 fits, what it takes to run, and what doesn't work yet.

<!-- How long the pilot takes goes here, once the pilot page has been timed. -->

## Your devices

The lab tested Arista EOS, Cisco IOS XE, IOS XR and NX-OS, Juniper Junos and Nokia SR Linux, on virtual images, not
hardware ([the list](../install/device/index.md)). Other TACACS+ devices may work, untested
([Other platforms](../install/device/other-platforms.md)).

Devices keep their software and get TACACS+ lines naming port49d. NAT in between breaks every login
([why](../reference/requirements.md#device-source-address)).

## What you run

port49d (the TACACS+ server) and the broker (it signs people in), on a three-member etcd of their own. An optional
program reads devices from NetBox or Nautobot.

| Method | Machines | One failure stops logins? |
|---|---|---|
| systemd | three for etcd, two for port49d and the broker, which may share a machine | no |
| Containers | one Docker host, with one port49d | yes |
| Helm | your Kubernetes cluster: two port49d, two brokers | no |

You look after etcd's backups and disk, NTP, and certificate renewals.

## Certificates and keys

- etcd's CA and seven certificates from it: three members, and logins for port49d, the broker and you.
- One TLS certificate for the broker, from a CA your people's computers trust.
- Your people's CA, if they sign in with certificates.
- The TACACS+ key on your devices, as today.
- port49 makes the rest: an encryption key the servers share, and the CA that issues people's short-lived certificates.

The example certificates last a year. port49 doesn't warn before etcd's member certificates end
([the full list](../install/index.md#the-certificates)).

Only port49 admins, who revoke access, need a YubiKey. Others need one only where your policy asks for a touch at login.

## How people sign in

- **Your identity provider (OIDC):** tested with Keycloak. We haven't tested Microsoft Entra ID or Okta
  ([read this first](../install/sign-in/oidc.md)). The broker needn't be reachable from the internet, except for
  [back-channel logout](../install/sign-in/oidc.md#back-channel-logout), which Entra ID doesn't offer.
- **Client certificates** from your CA.
- **A directory password** with an authenticator code, against LDAP or Active Directory.

Access by group needs LDAP or Active Directory: port49 doesn't read groups from the identity provider. Without a directory,
list each person in the policy.

## The client

`port49` runs on Linux and macOS. There is no Windows client, and we haven't tested WSL. People sign in every 12 hours by default.
[`port49 ssh`](../reference/commands.md#port49-ssh) connects with OpenSSH. For SecureCRT, PuTTY or another tool,
[`port49 token`](../reference/commands.md#port49-token) prints a token to paste at the password prompt. It lasts 30 seconds
to 15 minutes ([`token_ttl`](../reference/config/policy.md#subjects-token_ttl)) and is for one login on one device. That
device accepts it again for a while, because devices and scripts retry.

## Break-glass

As with `group tacacs+ local` today, the device's local account works when no server answers. port49d also stops answering
when it loses its database. While port49 answers, the account is refused, often on the console too. So a wrong password stays
hidden until an emergency: [test it](../install/device/index.md#break-glass-password) on each platform.

## It is pre-release

The first beta will be v0.1.0. Until 1.0.0, configuration may change between releases
([Versions](../operate/servers/upgrade/index.md)). Devices you haven't moved keep using your old TACACS+ server, so you move
them one at a time.

## When port49 is the wrong choice

- Most people who log in to devices work only on Windows.
- Nobody can look after etcd and its certificates.
- NAT you can't remove sits between your devices and the server.
- You need a support contract, or a stable configuration now.
- Your platforms aren't in the list, and you can't test them first.

## Next

<!-- Link to pilot.md once it exists. -->
A small pilot: one switch, beside your old TACACS+ server.
