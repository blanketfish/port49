---
title: Tokens and sessions
description: What a token, a receipt and a context are, and how a device login uses each.
---

# Tokens and sessions

This page explains what port49 stores for one device login, and for how long. It has no steps. For the
settings, see the [port49d reference](../../reference/config/port49d.md). A login touches three
records. The broker writes the [token](../../reference/words-we-use.md) when it [mints](../../reference/words-we-use.md) it. port49d
writes the [receipt](../../reference/words-we-use.md) and the [context](../../reference/words-we-use.md) when the device presents the
token.

## The session

The session is the person's sign-in. It lasts hours, stays with the agent and is never sent to a device.
The agent mints each device token from it, so nobody pastes a long-lived credential into a device. The
agent holds one mutual-TLS connection to the broker while the network is up. The broker does not close it
for being idle.

- The end time is fixed at login from [`max_session_age`](../../reference/config/policy.md#roles-max_session_age). Reconnects do not move it.
- A dropped connection does not end the session. The agent dials again at its next request, with the same
  certificate, key and random session ID, so the broker sees one session.
- A reconnect is another use of the key, so a hardware key asks for its PIN or a touch again. The broker
  turns TLS session resumption off.
- Each new connection gets a fresh `auth_time`, and a context's end is `auth_time` plus [`max_session_age`](../../reference/config/policy.md#roles-max_session_age).
  A context minted after a reconnect can outlast the end the agent states. So can a limit the device
  counts from it.
- The session ends at its end time, on a [revocation](revocation.md), when the broker stops trusting the
  certificate, or when the agent exits.

## The token

A token is a handle: exactly 30 letters and digits, with no prefix and no separator, like
`xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx` (a stand-in, not a value). It carries no claims. The identity, the groups
and the device it is valid for live in the store, so deleting a token ends it at once.

- **One device.** The token is stored under `(nas, username)`: the device (the NAS, in TACACS+ terms) and
  the device-facing username. port49d names the device from the connection's source address, through the
  inventory, never from anything the device sends. A token minted for another device is refused as
  `device_mismatch`. That does not happen in normal operation, so alert on it.
- **One use.** Redemption is an atomic match-and-delete. A cap on the set of tokens
  (`candidate_cap_reached`) refuses a mint, never a redemption.
- **Short life, set per subject.** [`token_ttl`](../../reference/config/policy.md#subjects-token_ttl) is 30 to 900 seconds, set per subject in
  [policy](../../reference/config/policy.md). A longer [`token_ttl`](../../reference/config/policy.md#subjects-token_ttl) gives a thief more time with an unspent
  token. Size it to a run that visits many devices.
- **Encrypted at rest** with a key held by the broker and port49d, so a store dump alone yields no
  credential. See [Secrets](../../install/secret-managers.md#how-port49-reads-secret-files).
- **Expiry is read on port49d's clock.** Keep every broker and port49d host on NTP. The
  [requirements](../../reference/requirements.md#clocks) say what skew does.

An `enable` login gets a pair: a login token and an enable token. Both are bound to the device, both are
single use, and they share a TTL.

## The receipt

Devices retry. So when port49d redeems a token, it leaves a receipt: the decision and the context it
created, keyed by `(nas, username, credential_sha256)`. The key holds a hash of what was presented: the
token for PAP and ASCII, the exchange for CHAP. A byte-identical retransmission gets the stored decision
(`receipt_replayed`) and the same context. A different password for the same user is judged on its own.

A receipt works as a window that a reused token keeps open:

1. A used token keeps working on that device for a while. Devices retry, and automation logs in many
   times per task.
2. Each reuse pushes the end of the window out by [`receipt_idle_ttl`](../../reference/config/port49d.md#receipt_idle_ttl) (default 15 minutes), but never past
   [`receipt_max_age`](../../reference/config/port49d.md#receipt_max_age) (default 2 hours) after the first use.
3. After that the token is refused like a wrong password, and the log says `token_spent`.
   [Reason codes](../../reference/reason-codes.md) lists what else `token_spent` covers.
4. A person at a prompt uses a token once, so the window never matters to them.

!!! warning "A copied token works until the window closes"
    The window covers the whole device, not one line (`port49`'s `port`). A copied token that was already
    used works on that device over any transport until the window closes. Keep both settings short. They
    are in the [port49d configuration reference](../../reference/config/port49d.md).

Client libraries differ in how often they authenticate, so one task can use several logins.

!!! warning "Unmeasured"
    We haven't tested every library or platform ([L15](../../agents/lab-register.md#l15), open). Don't
    size [`receipt_idle_ttl`](../../reference/config/port49d.md#receipt_idle_ttl) on a count you haven't measured for your own client. What we did measure:

    - Arista EOS, pyeapi: one authentication per task, 10 `authorize_session` records for ten tasks
      ([note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L15-clients-arista_eos.md)).
    - Cisco NX-OS, NAPALM's `nxos` driver: 23 for ten tasks, all in one context
      ([note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L15-clients-cisco_nxos.md)).

## The login context

A context is "this principal's authorization on this device". port49d creates it only when a token is
redeemed successfully, keyed `(nas, username)`. A session port49 did not authenticate has no context, so it
is denied.

It records:

- the [principal](../../reference/words-we-use.md) and the groups
- the privilege and the compiled policy for this device
- the credential that authorized it
- the session clock and a revocation mark

The device never sends the credential, so the context is the only place port49d can learn who it is
talking to.

- **Keyed on the username, not the line.** `port` and `rem_addr` are recorded for the log and accounting.
  They are part of no key, because a device does not present the same `port` at login and at
  authorization.
- **Logging in again joins it.** A second login by the same principal under the same username on the same
  device keeps the context. It only raises privilege, and never shortens a window already granted.
- **It belongs to one principal.** A login by anyone else under that username starts a fresh context and
  logs the replacement (`session.replaced_ctx_id`). Usernames are unique per subject, so this happens only
  if that check was bypassed.
- **It is sealed.** Every field the authorizer trusts is encrypted and bound to its `(nas, username)` key.
  A store write cannot raise a privilege, lift a revocation or move a record to another device.

!!! warning "Protect write access to the store"
    A writer to the store can still put back a record port49 sealed earlier.

A context ends when any of these happens:

1. The session end passes: a role's [`max_session_age`](../../reference/config/policy.md#roles-max_session_age), counted from the person's authentication.
2. It sits idle past [`context_idle_ttl`](../../reference/config/port49d.md#context_idle_ttl).
3. It is [revoked](revocation.md).

Past [`session.staleness_ceiling`](../../reference/config/port49d.md#session-staleness_ceiling) (4 hours) a context does not end. It means the broker has been unreachable
that long, or it could not check the person's directory membership that long. Then:

1. port49d refuses the request, and the log says `context_stale`.
2. port49d keeps the context.
3. When the broker refreshes the context, it works again with no new login.

!!! warning "Session control stops at the device"
    TACACS+ has no way for a server to disconnect a device's session. port49 can stop authorizing. It
    can't close a connection. A platform that asks port49 only at login never asks again, so a session end
    or a revocation reaches a context nobody reads there. Junos is one, unless its
    `authorization-time-interval` is set. [Revocation](revocation.md) has what was measured.
