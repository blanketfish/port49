---
title: A login was refused store_unavailable
description: Read the store_outcome of a refused login to find out why port49 could not reach its store.
---

# A login was refused store_unavailable {#a-login-was-refused-with-store_unavailable}

Use this page when a person says [`port49 token`](../reference/commands/port49.md#port49-token) or [`port49 ssh`](../reference/commands/port49.md#port49-ssh) refused a device with "port49 could not reach
its store in time", or when the decision log has a `mint` line with `verdict: deny` and
`reason: store_unavailable`. You will know why the store call failed, and what to do about it.

**Check:** find the decision log line for that time in the broker's [log](index.md#read-the-log). It says which call failed and
how it ended. On systemd:

```sh title="On the broker server"
sudo journalctl -u port49-broker -o cat | grep '"reason":"store_unavailable"' | grep '"event":"mint"'
```

On containers and Helm, take the broker's log from [Read port49's log](index.md#read-the-log) and pipe it into the same `grep`.

Read `store_outcome` first. It is the same word as the `outcome` label of [port49_store_calls_total](../reference/metrics.md), so you can look for the same word on the graph.

**Cause and fix:**

| `store_outcome` | What happened | What to do |
|---|---|---|
| `timeout` | etcd answered too slowly: the call hit [`etcd.call_timeout`](../reference/config/port49d.md#stores-session-etcd-call_timeout). | Look at etcd's disk latency and at `port49_store_call_seconds`. One of these in an otherwise healthy hour is a slow moment, and the person can try again. Raise `etcd.call_timeout` only once you know why the store is slow. |
| `circuit_open` | port49 had stopped sending this kind of call, because several in a row failed. It did not send this one. | The failures before it are the cause. Read the broker's standard error for the line from when port49 stopped sending these calls: it names the cause. See [port49_store_circuit_open](../reference/alerts.md#port49_store_circuit_open). |
| `unavailable` | etcd said it cannot serve: no leader, or a member is gone. Or etcd is full: the broker's standard error then says `etcd, the session store, is full` (or `the directory store`). | If it says full, [make room and disarm](etcd.md#etcd-make-room). Otherwise run [`port49d store-status`](../reference/commands/port49d.md#port49d-store-status) and check the etcd members. See [when the session store is down](etcd.md#when-the-session-store-is-the-one-that-is-down). |
| `refused` | etcd's access control refused port49's identity. This is configuration, not an outage. | Check the etcd role and the certificate or password port49 uses. |
| `saturated` | Every slot for this kind of call was busy for as long as the call could wait, so port49 never sent it. | The store is slow or the load is high. Look at `port49_store_call_seconds` and at how many logins ran at once. |
| `deadline_on_entry` | The request had already run out of time before this call began. | The store may be fine. Earlier steps used the time. Look at what else the request waited for. |
| `deadline` | The request ran out of time while the call waited for etcd. | The same as `timeout`: etcd was slow. |
| `canceled` | The person's client hung up first. | Check the client's own timeout. The store is not the cause. |
| `feed_behind` | The store answered with a record this broker had not yet received through its change feed. | See `port49_store_fence_timeouts_total`. If it keeps climbing while etcd answers, the contexts feed is lagging. |
| `error` | etcd answered, but not with something port49 could use: a record it can't read, or a request that was too large. | Run `port49d store-status`. If it keeps happening, the broker's standard error names the cause when port49 stops sending these calls. |

`store_call` says what the broker was doing, so you know which kind of call it was:

| `store_call` | What the broker was doing |
|---|---|
| `reserve_idempotency_key`, `hold_idempotency_key` | Taking or holding the request's `Idempotency-Key`, so that a retry cannot mint twice. |
| `read_supersede_mark` | Reading whether an earlier login for this device was ended. |
| `write_policy_blob` | Writing the compiled policy for the device. |
| `count_unused_tokens` | Counting the tokens this person still has unused for the device. |
| `write_token` | Writing the new token. |
| `read_revocations`, `read_logouts` | Checking, before it mints, that the person's session or credential was not revoked or logged out. |
| `record_oidc_owner` | Recording the person's session, so that a logout from the identity provider can find the token. |
| `check_second_factor` | Checking, or asking for, a second factor. |
| `confirm_no_revocation` | Checking, after it minted, that no revocation landed meanwhile. The tokens were not returned. |

## When a line has no `store_call`, or no `store_outcome`

Only a request for a token writes `store_call` and `store_outcome`, and the sign-in checks it shares with
other requests. On any other record they are never there, whatever the store did. With etcd down, the log is
full of `redeem`, `authorize_*` and accounting refusals without them. Their absence there says nothing.

**A `mint` record with `store_unavailable` and no `store_call`** means one of two things:

- The broker has just started, or its policy has just changed, and has not yet recorded what it serves.
  `port49_broker_mint_gate_closed` is 1. Wait: it ends by itself. This is not a store fault
  ([alert](../reference/alerts.md#port49_broker_mint_gate_closed)).
- The refusal came as the connection was made, before any request. The store may be the cause, because this
  refusal is `store_unavailable` exactly when the store did not answer. Run [`port49d store-status`](../reference/commands/port49d.md#port49d-store-status).

**A `store_call` with no `store_outcome`** means the call failed and port49 does not know how it ended. Run
`port49d store-status`. If it keeps happening, the broker's standard error names the cause when port49 stops
sending these calls.

## A mint that failed for another reason

A mint that failed for a reason that is no store call is not `store_unavailable`:

- A stored user name that a token cannot carry is `identity_unmapped`. The broker's standard error names the
  person, the device and the name. Fix that entry in the directory.
- A failure inside the broker, such as a failed read of random bytes, is the item error `broker_error`. The
  cause is on the broker's standard error.

The person's answer does not carry `store_call` or `store_outcome`. They see only that port49 could not reach
its store.
