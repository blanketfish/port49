---
title: Glossary
description: "The words the port49 docs use, each in a line or two: token, broker, principal, break-glass and the rest."
---

# Glossary

Look up a word here. To see them in use, read [How a login works](../start/how-a-login-works.md).

| Word | What it means |
|---|---|
| agent | The program that [`port49 login`](commands/port49.md#port49-login) starts on your computer. It holds your session and gets tokens for you. |
| break-glass | The device's own local account, for when port49 can't answer. [When it works, and when not](../install/device/index.md#break-glass). |
| broker | The port49 server that checks who you are, applies the policy and hands out tokens. |
| Compose folder | The folder `deploy/compose` in the port49 folder, on a server that runs port49 with containers. |
| context | port49d's record of one person's login on one device. It answers each later command from this record. |
| device | A router, switch or firewall. port49d knows it by the address it connects from. |
| directory | Your LDAP server or Active Directory, where people's groups are. |
| directory store | The etcd that keeps what must be the same everywhere, such as revocations. All regions share one. |
| encryption key | The key that encrypts what port49 keeps in etcd. Every port49d and broker has the same one. You make it once, with [`port49d key encryption`](commands/port49d.md#port49d-key-encryption). |
| enrollment store | Where the broker keeps each person's authenticator (second factor) for directory password sign-in. You make it once, with [`port49-broker init-enrollments`](commands/port49-broker.md#port49-broker-init-enrollments). |
| etcd | The database port49 uses. It is a separate program that you install and look after. |
| grant | A line in the policy that gives someone (a subject) some roles on some devices (a scope). |
| security key | A small USB key, such as a YubiKey. port49 uses two keys on it: the **sign-in key**, which says who you are, and the **touch key**, which works only while you touch it. [Set one up](../use/hardware-keys.md). |
| identity provider | Your company's sign-in service, such as Keycloak. port49 talks to it with OIDC, a common standard for signing in through the browser. |
| inventory | The list of devices port49 knows, from a file, NetBox or Nautobot. |
| issuing CA | The broker's own certificate authority. It signs the certificate you get after an OIDC or directory password sign-in. You make it once, with [`port49-broker init-issuing-ca`](commands/port49-broker.md#port49-broker-init-issuing-ca). |
| mint | To make a token. The broker does it. |
| platform set | A numbered version of what port49 knows about each platform. The policy names one, in [`platform_set`](config/policy.md#platform_set). |
| port49 folder | A copy of port49's repository, from `git clone`. The Helm chart is in it too. |
| port49d | The TACACS+ server that the devices talk to. |
| port49d server, broker server | The host that runs port49d, and the one that runs the broker. One host can be both. |
| principal | The name port49 gives a person or a script after checking them, such as `user:alice@example.com` or `app:backup-job`. |
| quarantine | port49 doesn't answer a device that the policy doesn't fit. The device uses its local account. [What to do](../troubleshoot/devices-left-out.md#quarantine). |
| reason code | The word in the log that says why port49 said yes or no. [All of them](reason-codes.md). |
| receipt | port49d's note that a token was used. For a while, the same token gets in again on the same device, because devices send a login twice. [How long](../start/background/tokens-and-sessions.md#why-a-used-token-still-works-for-a-while). |
| revoke, undo | To end access someone already has. To undo is to take that back. |
| role | What someone may do: which commands, at which privilege level, for how long. |
| scope | Which devices, chosen by what the inventory says about them, such as their site. |
| session | Your sign-in, held by the agent: 12 hours, unless the policy sets another [`max_session_age`](config/policy.md#roles-max_session_age). |
| session store | The etcd that keeps tokens and logins. Each region has its own. With one region, it is usually the same etcd as the directory store. |
| subject | Who, in the policy: a group, or people or scripts by name. |
| TACACS+ key | The secret that a device and port49d share. Vendors call it the shared secret. You type it into the device. You make it with [`port49d key device`](commands/port49d.md#port49d-key-device), and [replace it](../operate/keys/device-key.md) when it leaks. |
| token | A temporary password for one device and one username. The policy says how long it lasts unused, from 30 seconds to 15 minutes. |
| trust domain | People or workloads: which of the two a credential belongs to. [Why it matters](../start/background/identities.md#trust-domains). |
| verifier | One way the broker checks a credential, such as your CA's certificates. You list them in the broker's config. |
| where you run kubectl and helm | Any computer that can reach your Kubernetes cluster. |
| workload | A script or a service that signs in by itself, with a certificate or token of its own. |
