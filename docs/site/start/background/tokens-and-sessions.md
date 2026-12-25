---
title: Tokens and sessions
description: What a token is, how long it works, and how long a login on a device lasts.
---

# Tokens and sessions

Three things have an end time: your sign-in, the token for one device, and your login on that device.

| | What it is | How long, by default |
|---|---|---|
| Your session | your sign-in, held by the agent on your computer | 12 hours |
| A token | the password for one device | 30 seconds to 15 minutes unused, as the policy says |
| A login on a device | port49d's record that you are logged in there | until your session time is over, or 12 hours without activity |

## The session

You sign in once with [`port49 login`](../../reference/commands/port49.md#port49-login), and the agent keeps the session. It is never sent
to a device. Its length is [`max_session_age`](../../reference/config/policy.md#roles-max_session_age), counted from your sign-in.

If the network drops, the agent connects again by itself, and the end time stays the same. Connecting uses your key again, so a
hardware key asks for its PIN or a touch again.

## The token

A token is 30 letters and digits. It says nothing by itself: who it is for, and which device, is in port49's store.

- **It works on one device, for one username.** port49d knows the device by the address the connection comes from, never from anything the
  device sends. A token used on another device is refused with `device_mismatch`. That shouldn't happen in normal use, so look into it.
- **Unused, it ends soon.** [`token_ttl`](../../reference/config/policy.md#subjects-token_ttl) in the policy says when, and
  port49d's clock decides. Keep [every server's clock right](../../reference/requirements.md#clocks).

### Why a used token still works for a while

Devices send the same login twice when an answer is late, and some tools log in several times for one task. So port49d keeps a note, the
receipt, and lets the same token in again on the same device:

- for 15 minutes after its last use ([`receipt_idle_ttl`](../../reference/config/port49d.md#receipt_idle_ttl)), and
- never longer than 2 hours after the first ([`receipt_max_age`](../../reference/config/port49d.md#receipt_max_age)).

After that, the login fails and the log says `token_spent`.

!!! warning "Someone who copies a used token can use it on that device until then"
    Keep both times short. If your scripts log in many times, count how often before you shorten them. We counted only
    [two tools](../../agents/stores.md#the-receipt).

## The login on a device

When port49d accepts a token, it saves a record of the login: who you are, your groups and what you may do there. The log calls it a context.
A device never says who typed a command, only the username, so port49d answers each command from this record.

- **A second login joins the first.** Log in again under the same username, and both sessions share one record.
- **The broker checks it again** every 5 minutes. If your access is gone from the policy or the directory, your next command is
  refused.
- **If the broker can't check it for 4 hours,** port49d refuses commands with `context_stale`
  ([`session.staleness_ceiling`](../../reference/config/port49d.md#session-staleness_ceiling)). They work again when the broker is
  back, without a new login.

!!! warning "port49 can refuse a command, but it can't close a session"
    Junos and SR Linux don't ask port49 about each command, so a session that is open there goes on after its time
    is over. [Revocation](revocation.md#what-revocation-cannot-do) says what to do.

Every case, for an agent or an investigation: [What the stores do](../../agents/stores.md#what-port49-keeps-for-one-login).
