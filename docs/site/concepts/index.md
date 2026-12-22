---
title: Concepts
description: What port49 is, its parts, what happens when someone logs in to a device, and the terms it uses.
---

# Concepts

port49 gives people and workloads their own identity on network devices that only speak TACACS+. After
this page you can say what its parts are and what happens when someone logs in.

The device needs only standard TACACS+ configuration that names port49d as its server. At the password
prompt, the person gives a short-lived, single-use token instead of a shared password. The device sends
that token to port49d like any TACACS+ password, and port49d checks it.

## The parts

| Part | What it does | Where it runs |
|---|---|---|
| `port49` and its agent | Signs you in once, then asks for a token each time you need a device | your workstation |
| The broker | Checks who you are, checks policy, and hands out tokens | the broker host |
| port49d | The TACACS+ server. It checks the token and answers every later question from the device | the TACACS+ hosts |
| The device | Unchanged. It asks for a password, and you give it the token | itself |

## One login, start to finish

Priya Nair is a network engineer. Her policy lets her read `edge-rtr-1`, a router at the Denver site.
This is her login, in order.

1. **She signs in once.** On her laptop she runs [`port49 login --oidc`](../reference/commands.md#port49-login). Her identity provider asks for her
   password and a second factor. The broker checks the answer and issues her laptop a certificate that
   lasts hours. The agent on her laptop keeps it. ([Identities](identities.md) covers the other ways to
   sign in.)
2. **She asks for the router.** She runs [`port49 ssh edge-rtr-1`](../reference/commands.md#port49-ssh). The request goes to the broker over the
   connection the agent already holds, so she signs in nothing again.
3. **The broker checks policy.** It looks up Priya's groups in your directory at that moment. It never
   believes a group the credential claims. If her groups give her no access to `edge-rtr-1`, it refuses.
4. **The broker makes a token.** If policy says yes, the broker mints a token for her username on
   `edge-rtr-1`. It is 30 letters and digits, works once, and expires within minutes. Her screen never
   shows it.
5. **The router asks for a password.** `port49 ssh` gives it the token. The router sends the token to
   port49d as an ordinary TACACS+ login.
6. **port49d checks the token.** It confirms the token belongs to this router, for this username, and
   has not been used. It uses it up in one step, saves a short record of the login, and tells the router
   yes.
7. **She works.** Each command she types, the router asks port49d. port49d answers from the saved record
   of her login, using the policy the broker prepared. If she types a command her role does not allow,
   port49d says no and the router refuses it.

See [Tokens, receipts and contexts](tokens-receipts-contexts.md) for what is saved, and for how long.

## What this means when something breaks

Two things follow from how a login works.

- The router never sees Priya's identity credential. It sees a token that is good for one router.
- The broker is needed to start work, not for every command. If it goes down mid-session, Priya keeps
  working. If it stays down longer than [`session.staleness_ceiling`](../reference/config/port49d.md#session-staleness_ceiling) (4 hours), port49d refuses her
  commands with `context_stale`. They work again when the broker comes back
  ([port49d reference](../reference/config/port49d.md)).

When a login is refused, ask which step said no. The log names the step and gives a reason code. See
[Reason codes](../reference/reason-codes.md) and the [Decision log](../reference/decision-log.md).

## In this section

- [Identities](identities.md): how a person or a workload proves who it is.
- [Tokens, receipts and contexts](tokens-receipts-contexts.md): what port49 stores for a login, and for
  how long.
- [Revocation](revocation.md): ending access already granted, and what it cannot reach.
- [Trust domains](trust-domains.md): why a workload can never act as a person.

<span id="terms"></span>

## Glossary {#glossary}

Every page links a term here the first time it uses it.

| Term | What it means |
|---|---|
| agent | The background process [`port49 login`](../reference/commands.md#port49-login) starts on the person's host. It holds the session and asks the broker for tokens. |
| break-glass | The device's local account, used when port49 cannot answer. [When it works, and why not always](../admin/devices/index.md#break-glass). |
| broker | port49's HTTPS service. It checks who the person is, applies policy and mints tokens. |
| context (login context) | port49d's record of one open device session, which later commands are checked against. It is stored per device and username. |
| device (NAS) | A network device. port49d names it by looking up the connection's source address in the inventory. |
| directory store | The etcd that holds people's records and revocations. Every region shares it. |
| grant | Gives a subject some roles in a scope. |
| inventory | The devices port49 knows, with addresses and attributes, from a file, NetBox or Nautobot. |
| mint | Issue a short-lived, single-use token for one device. The broker mints; port49d redeems the token when the device presents it. |
| port49d | The TACACS+ server the devices talk to. |
| principal | The name port49 gives a person or workload after checking their credential, such as `user:alice@example.com` or `app:backup-job`. |
| reason code | The word in the decision log that says why something was refused. |
| receipt | A record that a token was used, so a device that retransmits a login gets the same answer. Until its window closes, the same token is answered again on that device for that username. |
| revoke / lift | Revoke ends access already granted, before it would end on its own: a person everywhere, one certificate, or one device login. Lift undoes a revoke. |
| role | What may be done: command rules, a privilege level and a session length. |
| scope | Which devices: a selector over inventory attributes. |
| session | A person's sign-in, held by the agent until [`max_session_age`](../reference/config/policy.md#roles-max_session_age) (12 hours unless a role sets another). |
| session store | The etcd that holds open sessions, tokens, receipts and contexts. There is one per region. |
| store | Where tokens, receipts and contexts live: etcd, or memory inside one process for a trial. |
| subject | Who, in policy: a directory group of people, a group of workloads, or named principals. |
| token | A single-use secret for one device and one username, good for 30 to 900 seconds, given to the device in place of a password. |
| trust domain | Whether a credential was accepted as a person's or as a workload's, decided by which verifier checked it. A workload can never act as a person. |
| verifier | One configured way of checking a credential, such as your CA's certificates or your identity provider's tokens. Listed under `broker.identity.humans` or `broker.identity.machines`. |
| workload | A machine that logs in to devices, such as a CI job, rather than a person. |
