---
title: Words we use
description: "The terms the port49 docs use, each in one line: principal, token, broker, break-glass and the rest."
---

# Words we use

This page defines each word the docs use for something port49-specific. Every page links a term here the
first time it uses it. To see the words in action, read [How a login works](how-a-login-works.md).

<span id="terms"></span>

## Glossary {#glossary}

| Term | What it means |
|---|---|
| agent | The background process [`port49 login`](../reference/commands/port49.md#port49-login) starts on the person's host. It holds the session and asks the broker for tokens. |
| break-glass | The device's local account, used when port49 cannot answer. [When it works, and why not always](../install/device/index.md#break-glass). |
| broker | port49's HTTPS service. It checks who the person is, applies policy and mints tokens. |
| context (login context) | port49d's record of one open device session, which later commands are checked against. It is stored per device and username. |
| device (NAS) | A network device. port49d names it by looking up the connection's source address in the inventory. |
| directory store | The etcd that holds people's records and revocations. Every region shares it. |
| enrollment store | Where the broker keeps each person's second factor (their authenticator) for directory password sign-in. You make it once with [`port49-broker init-enrollments`](../reference/commands/port49-broker.md#port49-broker-init-enrollments). |
| grant | Gives a subject some roles in a scope. |
| inventory | The devices port49 knows, with addresses and attributes, from a file, NetBox or Nautobot. |
| issuing CA | A certificate authority inside the broker. It signs the short-lived certificates people get when they sign in with OIDC or a directory password. You make it once with [`port49-broker init-issuer`](../reference/commands/port49-broker.md#port49-broker-init-issuer). |
| mint | Issue a short-lived, single-use token for one device. The broker mints; port49d redeems the token when the device presents it. |
| platform set | The version of port49's knowledge of each platform, named by `platform_set` in the policy. [`platform_set`](../reference/config/policy.md#platform_set) in the reference says what it changes. |
| port49d | The TACACS+ server the devices talk to. |
| principal | The name port49 gives a person or workload after checking their credential, such as `user:alice@example.com` or `app:backup-job`. |
| reason code | The word in the decision log that says why something was refused. |
| receipt | A record that a token was used, so a device that retransmits a login gets the same answer. Until its window closes, the same token is answered again on that device for that username. |
| revoke / lift | Revoke ends access already granted, before it would end on its own: a person everywhere, one certificate, or one device login. Lift undoes a revoke. |
| role | What may be done: command rules, a privilege level and a session length. |
| scope | Which devices: a selector over inventory attributes. |
| sealing key | 32 bytes that encrypt what port49 stores in etcd. Every `port49d` and broker host holds the same one. You make it once with [`port49d key sealing`](../reference/commands/port49d.md#port49d-key-sealing). |
| session | A person's sign-in, held by the agent until [`max_session_age`](../reference/config/policy.md#roles-max_session_age) (12 hours unless a role sets another). |
| session store | The etcd that holds open sessions, tokens, receipts and contexts. There is one per region. |
| store | Where tokens, receipts and contexts live: etcd, or memory inside one process for a trial. |
| subject | Who, in policy: a directory group of people, a group of workloads, or named principals. |
| TACACS+ key | The shared secret that encrypts traffic between a device and `port49d`. You type it into each device. A group of devices can share one. You make it with [`port49d key device`](../reference/commands/port49d.md#port49d-key-device). |
| token | A single-use secret for one device and one username, good for 30 to 900 seconds, given to the device in place of a password. |
| trust domain | Whether a credential was accepted as a person's or as a workload's, decided by which verifier checked it. A workload can never act as a person. |
| verifier | One configured way of checking a credential, such as your CA's certificates or your identity provider's tokens. Listed under `broker.identity.humans` or `broker.identity.machines`. |
| workload | A machine that logs in to devices, such as a CI job, rather than a person. |
