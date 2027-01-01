---
title: How a login works
description: What port49's parts are, and what happens when someone logs in to a device, step by step.
---

# How a login works

**Today:** you type your password into every device, and each one sends it to your TACACS+ server.

**With port49:** you sign in once. For each device, port49 makes a password that works only there and only once. The device sends it to
port49 to check, exactly as it does today.

## The parts

| Part | What it does | Where it runs |
|---|---|---|
| `port49`, the client | Signs you in, then gets a **token**, a one-time password, each time you log in to a device | your computer |
| The broker | Checks who you are and what you may do, and hands out tokens | a server |
| port49d | The TACACS+ server. It checks tokens and answers the devices | a server, often the same one |
| etcd | The database both programs use | usually servers of its own |
| The device | Asks for a password, as always | |

## One login, start to finish

<figure class="p49-diagram" markdown="0">
<svg viewBox="0 0 900 640" role="img" aria-labelledby="login-title login-desc" xmlns="http://www.w3.org/2000/svg">
<title id="login-title">One login, from the sign-in to the commands</title>
<desc id="login-desc">1: your computer signs in at the broker and gets a certificate. 2: it asks the broker for a token for the device. 3: the broker checks the policy. 4: the broker sends the token. 5: your computer gives the token to the device as the password, and the device asks port49d. 6: port49d checks the token and says yes, and you are logged in. 7: for each command, the device asks port49d, which says yes or no.</desc>
<defs><marker id="login-head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path class="head" d="M0 0 10 5 0 10Z"/></marker></defs>
<path class="zone" d="M200 70V625"/>
<path class="zone" d="M400 70V625"/>
<path class="zone" d="M600 70V625"/>
<path class="zone" d="M800 70V625"/>
<path class="zone own" d="M10 178H890"/>
<path class="zone own" d="M10 482H890"/>
<text class="zone-name" x="14" y="125">Once</text>
<text class="zone-name" x="14" y="143">a day</text>
<text class="zone-name" x="14" y="325">For each</text>
<text class="zone-name" x="14" y="343">login</text>
<text class="zone-name" x="14" y="545">For each</text>
<text class="zone-name" x="14" y="563">command</text>
<rect class="part own" x="120" y="12" width="160" height="58" rx="6"/><text class="name" x="200" y="38">Broker</text><text class="sub" x="200" y="57">hands out tokens</text>
<rect class="part" x="320" y="12" width="160" height="58" rx="6"/><text class="name" x="400" y="38">Your computer</text><text class="sub" x="400" y="57">port49 ssh</text>
<rect class="part" x="520" y="12" width="160" height="58" rx="6"/><text class="name" x="600" y="38">Device</text><text class="sub" x="600" y="57">edge-rtr-1</text>
<rect class="part own" x="720" y="12" width="160" height="58" rx="6"/><text class="name" x="800" y="38">port49d</text><text class="sub" x="800" y="57">answers the device</text>
<path class="line" marker-end="url(#login-head)" d="M396 112H204"/>
<text class="sub" x="300" y="104">sign in</text>
<circle class="dot" cx="400" cy="112" r="13"/><text class="num" x="400" y="117">1</text>
<path class="line back" marker-end="url(#login-head)" d="M204 152H396"/>
<text class="sub" x="300" y="144">certificate</text>
<path class="line" marker-end="url(#login-head)" d="M396 215H204"/>
<text class="sub" x="300" y="207">token for edge-rtr-1?</text>
<circle class="dot" cx="400" cy="215" r="13"/><text class="num" x="400" y="220">2</text>
<rect class="part own" x="128" y="241" width="144" height="32" rx="6"/><text class="sub" x="210" y="261">checks the policy</text>
<circle class="dot" cx="128" cy="257" r="13"/><text class="num" x="128" y="262">3</text>
<path class="line" marker-end="url(#login-head)" d="M204 303H396"/>
<text class="sub" x="300" y="295">token</text>
<circle class="dot" cx="200" cy="303" r="13"/><text class="num" x="200" y="308">4</text>
<path class="line" marker-end="url(#login-head)" d="M404 345H596"/>
<text class="sub" x="500" y="337">token as the password</text>
<circle class="dot" cx="400" cy="345" r="13"/><text class="num" x="400" y="350">5</text>
<path class="line" marker-end="url(#login-head)" d="M604 345H796"/>
<text class="sub" x="700" y="337">is it right?</text>
<rect class="part own" x="728" y="371" width="144" height="32" rx="6"/><text class="sub" x="810" y="391">checks the token</text>
<circle class="dot" cx="728" cy="387" r="13"/><text class="num" x="728" y="392">6</text>
<path class="line back" marker-end="url(#login-head)" d="M796 433H604"/>
<text class="sub" x="700" y="425">yes</text>
<path class="line back" marker-end="url(#login-head)" d="M596 433H404"/>
<text class="sub" x="500" y="425">you are logged in</text>
<path class="line" marker-end="url(#login-head)" d="M404 530H596"/>
<text class="sub" x="500" y="522">a command</text>
<circle class="dot" cx="400" cy="530" r="13"/><text class="num" x="400" y="535">7</text>
<path class="line" marker-end="url(#login-head)" d="M604 530H796"/>
<text class="sub" x="700" y="522">may they run it?</text>
<path class="line back" marker-end="url(#login-head)" d="M796 580H604"/>
<text class="sub" x="700" y="572">yes or no</text>
<path class="line back" marker-end="url(#login-head)" d="M596 580H404"/>
<text class="sub" x="500" y="572">output, or refused</text>
</svg>
<figcaption>The numbers are the steps below.</figcaption>
</figure>

1. **Sign in, once.** Run [`port49 login --oidc`](../reference/commands/port49.md#port49-login). Your browser opens your company's
   sign-in page. The broker checks the result and gives your computer a certificate that lasts 12 hours by default. A small background
   program, the agent, holds it.
2. **Ask for a device.** Run [`port49 ssh edge-rtr-1`](../reference/commands/port49.md#port49-ssh). The agent asks the broker for a token.
3. **The broker checks the policy.** The policy is a file that says who may do what on which devices. If it gives you no access to
   `edge-rtr-1`, the broker refuses, and you get no token.
4. **The broker makes a token** for you on `edge-rtr-1`. If you don't use it, it expires within minutes.
5. **The router asks for a password.** `port49 ssh` types the token. The router sends it to port49d as an ordinary TACACS+ login.
6. **port49d checks the token.** Was it made for this router and this username? Is it unused? Then port49d marks it used, saves a
   record of the login, and tells the router yes.
7. **You work.** The router asks port49d about each command you type, and port49d checks it against the policy. It refuses a command
   that you may not run.

!!! note "Not every device asks about each command"
    Arista EOS and Cisco IOS XE, NX-OS and IOS XR do. Junos gets the person's rules once, at login. SR Linux asks port49
    who may log in and at which level, and its own roles decide which commands that person may run.

## When something is down

- **port49d is down, or has lost its database.** Devices use their own local account, called
  [break-glass](../reference/glossary.md).
- **Only the broker is down.** Nobody gets a new token. People who are logged in keep working, for up to 4 hours
  ([`session.stale_after`](../reference/config/port49d.md#session-stale_after)). Devices still refuse break-glass, because
  port49d still answers them. [Nobody can log in](../troubleshoot/nobody-can-log-in.md#nobody-can-get-a-token) says how to get in.

Every refusal is in the log with a [reason code](../reference/reason-codes.md) that says which check said no.

When you need it: [Identities](background/identities.md), [Tokens and sessions](background/tokens-and-sessions.md) and
[Revocation](background/revocation.md) explain each part further.

Next: [Try it on your laptop](try-it.md).
