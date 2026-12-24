---
title: How a login works
description: What port49 is, its parts, and what happens when someone logs in to a device.
---

# How a login works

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

1. **She signs in once.** On her laptop she runs [`port49 login --oidc`](../reference/commands/port49.md#port49-login). Her identity provider asks for her
   password and a second factor. The broker checks the answer and issues her laptop a certificate that
   lasts hours. The agent on her laptop keeps it. ([Identities](../how-it-works/identities.md) covers the other ways to
   sign in.)
2. **She asks for the router.** She runs [`port49 ssh edge-rtr-1`](../reference/commands/port49.md#port49-ssh). The request goes to the broker over the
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

See [Tokens, receipts and contexts](../how-it-works/tokens-receipts-contexts.md) for what is saved, and for how long.

## What this means when something breaks

Two things follow from how a login works.

- The router never sees Priya's identity credential. It sees a token that is good for one router.
- The broker is needed to start work, not for every command. If it goes down mid-session, Priya keeps
  working. If it stays down longer than [`session.staleness_ceiling`](../reference/config/port49d.md#session-staleness_ceiling) (4 hours), port49d refuses her
  commands with `context_stale`. They work again when the broker comes back
  ([port49d reference](../reference/config/port49d.md)).

When a login is refused, ask which step said no. The log names the step and gives a reason code. See
[Reason codes](../reference/reason-codes.md) and the [Decision log](../reference/decision-log.md).

## Read next

- [Words we use](words-we-use.md): each term in one line.
- [How it works](../how-it-works/index.md): why port49 behaves the way it does.
- [Sign in and connect](../use/index.md): do it yourself.
