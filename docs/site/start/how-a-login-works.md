---
title: How a login works
description: What port49's parts are, and what happens when someone logs in to a device, step by step.
---

# How a login works

After this page you can say what port49's parts are and what happens when someone logs in to a device.

The trick is simple. A device that speaks TACACS+ asks for a password and sends it to a server to be checked. With port49,
that password is a **token**: 30 letters and digits, made a moment ago for this person on this device. The device doesn't
notice the difference.

## The parts

| Part | What it does | Where it runs |
|---|---|---|
| `port49`, the client | Signs you in, then gets a token each time you log in to a device | your computer |
| The broker | Checks who you are and what you may do, and hands out tokens | a server |
| port49d | The TACACS+ server. It checks tokens and answers the devices | a server, often the same one |
| etcd | The database both programs use | usually servers of its own |
| The device | Asks for a password, as always | |

## One login, start to finish

Priya Nair is a network engineer. She may read `edge-rtr-1`, a router in Denver.

1. **She signs in, once.** On her laptop she runs [`port49 login --oidc`](../reference/commands/port49.md#port49-login). Her
   browser opens the company's sign-in page, with its second factor. The broker checks the result and gives her laptop
   a certificate that lasts 12 hours by default. A small background program, the agent, holds it.
2. **She asks for the router.** She runs [`port49 ssh edge-rtr-1`](../reference/commands/port49.md#port49-ssh). The agent asks
   the broker for a token.
3. **The broker checks the policy.** The policy is a file that says which groups may do what on which devices. The broker looks
   up Priya's groups in the company's directory. If they give her no access to `edge-rtr-1`, it refuses, and the story ends here.
4. **The broker makes a token** for Priya on `edge-rtr-1`. If nobody uses it, it expires within minutes.
5. **The router asks for a password.** `port49 ssh` types the token. The router sends it to port49d as an ordinary TACACS+
   login.
6. **port49d checks the token.** Was it made for this router and this username? Is it unused? Then port49d marks it used, saves a
   record of the login, and tells the router yes.
7. **She works.** The router asks port49d about each command she types, and port49d checks it against the policy. A command she
   may not run is refused.

!!! note "Not every device asks about each command"
    Arista EOS and Cisco IOS XE, NX-OS and IOS XR do. Junos gets the person's rules once, at login. SR Linux asks port49
    who may log in and at which level, and its own roles decide which commands that person may run.

## When something is down

- **port49d is down, or has lost its database.** Devices use their own local account, called
  [break-glass](../reference/glossary.md).
- **Only the broker is down.** Nobody gets a new token. People who are logged in keep working, for up to 4 hours
  ([`session.staleness_ceiling`](../reference/config/port49d.md#session-staleness_ceiling)). Devices still refuse break-glass, because
  port49d still answers them. [Nobody can log in](../troubleshoot/nobody-can-log-in.md#nobody-can-get-a-token) says how to get in.

Every refusal is in the log with a [reason code](../reference/reason-codes.md) that says which check said no.

When you need it: [Identities](background/identities.md), [Tokens and sessions](background/tokens-and-sessions.md) and
[Revocation](background/revocation.md) explain each part further.

Next: [Try it on your laptop](try-it.md).
