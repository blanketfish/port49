---
title: What the stores do
description: What the directory store and the session store hold, what each does when it fails, and every rule for tokens, receipts, contexts and revocations.
---

# What the stores do

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

It explains what port49 keeps in its two stores, and what happens when one fails. It has no steps. To set
the stores up, see [Several regions](../install/several-regions.md) or [Run a trial without etcd](#run-a-trial-without-etcd). When a store is down now, go to
[etcd is down, full or damaged](../troubleshoot/etcd.md).

## The two roles

| Role | Config key | Holds |
|---|---|---|
| Directory | `stores.directory` | What every region must agree on: revocation marks, second factors, the enrollment mark, unlocks, the link from each principal to its directory entry, and back-channel logouts. |
| Session | `stores.session` | Everything else: tokens, receipts, contexts, OIDC owner records, attempt counts, and each process's encrypted copy of what it knows from the directory. |

Each has a `backend`: `memory` (one process, lost when it stops) or `etcd`. The keys are in the
[`port49d` reference](../reference/config/port49d.md#stores).

Every process loads the revocation marks before it serves, so a region that loses the directory keeps
serving.

## When a store fails

- **The session store fails.** [`port49d`](../reference/commands/port49d.md#port49d-running) closes its listeners after 5
  failed checks in a row, so devices use their local login. It opens them again by itself. The broker never
  closes anything: it answers 503 `store_unavailable`.
- **A region loses the directory store.** Devices notice nothing. port49 serves from the copy it last read until
  the directory is back. Someone revoked in another region keeps their access here, new logins too. Only a
  process that restarts meanwhile has a limit: it stops when its saved copy is
  [`session.stale_after`](../reference/config/port49d.md#session-stale_after) (4 hours) old.
- **etcd answers reads and takes no writes.** A token login fails at its write, so port49d closes its
  listeners as for a store that is down.

The timings and what to do are on [etcd is down, full or damaged](../troubleshoot/etcd.md).

## One set of encryption keys everywhere

Every region holds the same `encryption:` keys. The directory records in `meta/seal_keys` the key ids it
was last written under. What happens when a process lacks the current id depends on the layout:

- With a directory store of its own (a split), the process exits 1, naming the store and the id.
- With one shared store, the start goes on and `port49_crypt_store_key_unknown` is 1
  ([alert](../reference/alerts.md#port49_crypt_store_key_unknown)).

A process already running when the session store's key changes to one it lacks keeps running, and the same alert fires.

The rotation steps, in every region and in order, are on
[Rotate the encryption key](../operate/keys/encryption-key.md#the-encryption-key).

What each kind of record waits for during a rotation is on
[Keys, people and servers: every case](operate.md#rotation-waits).

## Moving from one etcd to one per region {#moving-to-several-regions}

[Several regions](../install/several-regions.md) has the steps. With `stores.session` left out, the session store is the directory store. A
`stores.session` that you name must reach a different cluster, or the same one with the same keys in both blocks. Two blocks that reach one cluster and
prefix under different names are refused at start. There is no migration of sessions from one store to two:

- **Revocations stay in force** when the install's etcd becomes the directory store.
- **Open sessions and tokens are not copied.** An open session's next command is refused (`context_missing`).
- **The single-site role is too wide.** port49d refuses to start while its etcd user can write the directory store: `a store identity
  reaches past its role`. Delete `port49_daemon`, port49d's role, before you run the directory section of `store-roles`, because a grant that isn't printed stays in force.
- **The new session store looks like a restored one.** port49d logs `the session store was restored from a snapshot`, the alert
  `port49_store_restore_detected` fires, and the broker purges the unspent tokens. Mints answer 503 until a broker has taken over the store's records. While the
  new store's revision is below the old one, a new token is refused `token_spent` for up to 5 minutes.

These were measured with two embedded etcd clusters on one host, not with regions.

At start each process scans every live context in the session store, 500 to a page, under `bulk_timeout` (30 seconds). That takes about contexts / 500
times the round trip to the session etcd, so keep that etcd in the region. The endpoint list is static: a member replaced at a new address needs
a config change and a restart. With one endpoint, a reboot of that member sends the region's devices to break-glass.

A token lives in the session etcd of the region that minted it. Another region's port49d finds none and answers `FAIL` (`token_not_found`).

## Logouts from your identity provider {#back-channel-logouts}

An identity provider's back-channel logout ends that session's mints and refreshes in every region, wherever
it arrives. When the region that receives it cannot reach the directory:

1. The region applies the logout at once and the provider still gets 200.
2. The logout stays pending. `port49_store_logouts_pending` and [`port49d store-status`](../reference/commands/port49d.md#port49d-store-status) count it
   (`N logouts pending`; [alert](../reference/alerts.md#port49_store_logouts_pending)).
3. When the link comes back, the process that forwards pending logouts sends it to the other regions.
4. To end the session in the other regions before then, run [`port49 revoke --principal <principal>`](../reference/commands/port49.md#port49-revoke) from a
   region that reaches the directory.

A region whose brokers are all down ends the session when one of them starts. `port49 revoke --principal` with another person's name doesn't wait for a
broker. `port49 revoke --mine`, `--device` and `--principal` with your own name reach only the region of the broker you are logged in to.

??? info "Retries and a person who signs in again"
    A region that cannot finish reaching a logout says `not every step finished (...)` and retries after a
    wait that doubles from 1 to 64 seconds, refusing the person's mints meanwhile. Look for the first line of
    the run: it carries the `port49 revoke` remedy, and later lines say `still not reached after N tries`.
    A logout the broker can never reach is not retried; the next time another process takes over that
    store's records for the region, it tries once more.

    A logout that arrives late still ends logins made after it was sent, so a person who signed in again
    may be logged out again. That is deliberate: ending logins by time would allow them under clock
    skew.

## What port49 keeps for one login

The short version is on [Tokens and sessions](../start/background/tokens-and-sessions.md).

### The session

The session is the person's sign-in. It lasts hours, stays with the agent and is never sent to a device.
The agent mints each device token from it, so nobody pastes a long-lived credential into a device. The
agent holds one mutual-TLS connection to the broker while the network is up. The broker does not close it
for being idle.

- The end time is fixed at login from [`max_session_age`](../reference/config/policy.md#roles-max_session_age). Reconnects do not move it.
- A dropped connection does not end the session. The agent dials again at its next request, with the same
  certificate, key and random session ID, so the broker sees one session.
- A reconnect is another use of the key, so a hardware key asks for its PIN or a touch again. The broker
  turns TLS session resumption off.
- Each new connection gets a fresh `auth_time`, and a context's end is `auth_time` plus [`max_session_age`](../reference/config/policy.md#roles-max_session_age).
  A context minted after a reconnect can outlast the end the agent states. So can a limit the device
  counts from it.
- The session ends at its end time, on a [revocation](../start/background/revocation.md), when the broker stops trusting the
  certificate, or when the agent exits.

### The token

A token is a handle: exactly 30 letters and digits, with no prefix and no separator, like
`xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx` (a stand-in, not a value). It carries no claims. The identity, the groups
and the device it is valid for live in the store, so deleting a token ends it at once.

- **One device.** The token is stored under `(device, username)`: the device and the device-facing username. port49d names the device from the connection's source address, through the
  inventory, never from anything the device sends. A token minted for another device is refused as
  `device_mismatch`. That does not happen in normal operation, so alert on it.
- **One use.** Redemption is an atomic match-and-delete. A cap on the set of tokens
  (`candidate_cap_reached`) refuses a mint, never a redemption.
- **Short life, set per subject.** [`token_ttl`](../reference/config/policy.md#subjects-token_ttl) is 30 to 900 seconds, set per subject in
  [policy](../reference/config/policy.md). A longer [`token_ttl`](../reference/config/policy.md#subjects-token_ttl) gives a thief more time with an unspent
  token. Size it to a run that visits many devices.
- **Encrypted at rest** with a key held by the broker and port49d, so a store dump alone yields no
  credential. See [Secrets](../install/secret-managers.md#how-port49-reads-secret-files).
- **Expiry is read on port49d's clock.** Keep every broker and port49d host on NTP. The
  [requirements](../reference/requirements.md#clocks) say what skew does.

An `enable` login gets a pair: a login token and an enable token. Both are bound to the device, both are
single use, and they share a TTL.

### The receipt

Devices retry. So when port49d redeems a token, it leaves a receipt: the decision and the context it
created, keyed by `(device, username, credential_sha256)`. The key holds a hash of what was presented: the
token for PAP and ASCII, the exchange for CHAP. A byte-identical retransmission gets the stored decision
(`receipt_replayed`) and the same context. A different password for the same user is judged on its own.

A receipt works as a window that a reused token keeps open:

1. A used token keeps working on that device for a while. Devices retry, and automation logs in many
   times per task.
2. Each reuse pushes the end of the window out by [`receipt_idle_ttl`](../reference/config/port49d.md#receipt_idle_ttl) (default 15 minutes), but never past
   [`receipt_max_age`](../reference/config/port49d.md#receipt_max_age) (default 2 hours) after the first use.
3. After that the token is refused like a wrong password, and the log says `token_spent`.
   [Reason codes](../reference/reason-codes.md) lists what else `token_spent` covers.
4. A person at a prompt uses a token once, so the window never matters to them.

!!! warning "A copied token works until the window closes"
    The window covers the whole device, not one line (tty) of it. A copied token that was already
    used works on that device over any transport until the window closes. Keep both settings short. They
    are in the [port49d configuration reference](../reference/config/port49d.md).

Client libraries differ in how often they authenticate, so one task can use several logins.

!!! warning "Unmeasured"
    We haven't tested every library or platform ([L15](lab-register.md#l15), open). Don't
    size [`receipt_idle_ttl`](../reference/config/port49d.md#receipt_idle_ttl) on a count you haven't measured for your own client. What we did measure:

    - Arista EOS, pyeapi: one authentication per task, 10 `authorize_session` records for ten tasks
      ([note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L15-clients-arista_eos.md)).
    - Cisco NX-OS, NAPALM's `nxos` driver: 23 for ten tasks, all in one context
      ([note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L15-clients-cisco_nxos.md)).

### The login context

A context is "this principal's authorization on this device". port49d creates it only when a token is
redeemed successfully, keyed `(device, username)`. A session port49 did not authenticate has no context, so it
is denied.

It records:

- the [principal](../reference/glossary.md) and the groups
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
- **It is sealed.** Every field the authorizer trusts is encrypted and bound to its `(device, username)` key.
  A store write cannot raise a privilege, undo a revocation or move a record to another device.

!!! warning "Protect write access to the store"
    A writer to the store can still put back a record port49 sealed earlier.

A context ends when any of these happens:

1. The session end passes: a role's [`max_session_age`](../reference/config/policy.md#roles-max_session_age), counted from the person's authentication.
2. It sits idle past [`context_idle_ttl`](../reference/config/port49d.md#context_idle_ttl).
3. It is [revoked](../start/background/revocation.md).

Past [`session.stale_after`](../reference/config/port49d.md#session-stale_after) (4 hours) a context does not end. It means the broker has been unreachable
that long, or it could not check the person's directory membership that long. Then:

1. port49d refuses the request, and the log says `context_stale`.
2. port49d keeps the context.
3. When the broker refreshes the context, it works again with no new login.

!!! warning "Session control stops at the device"
    TACACS+ has no way for a server to disconnect a device's session. port49 can stop authorizing. It
    can't close a connection. A platform that asks port49 only at login never asks again, so a session end
    or a revocation reaches a context nobody reads there. Junos is one, unless its
    `authorization-time-interval` is set. [Revocation](../start/background/revocation.md) has what was measured.

## What a revocation does

The short version is on [Revocation](../start/background/revocation.md).

### What happens, in order

1. The broker writes the mark first.
2. It closes the held connections the revocation names.
3. It deletes unspent tokens for the principal or certificate.
4. It marks every live context under it revoked, and deletes its receipts.
5. It reads and marks the contexts a second time, to catch a redemption that was in flight.

After that:

- The next mint by that principal is refused `credential_revoked`. That ends a person's agent session at
  its next request.
- A login with a token minted before the revocation is refused `credential_revoked` too.
- A device's retransmission of an earlier login is answered `token_not_found`, because the receipt is gone.

Each revocation is one `revoke` record in the [decision log](../reference/decision-log.md). It names what
the revoke reached and which live contexts it could not.

### Revoking a certificate also deletes tokens from the person's other certificate

A certificate revocation deletes the person's unspent tokens by certificate. Say Alice has a laptop
certificate and a desktop certificate. Revoking the laptop's also deletes the unspent tokens from the
desktop certificate for the same device and username. Alice mints again. port49 errs toward denying.

### Other things that revoke

Each of these marks the live context revoked. Its next authorization is denied `credential_revoked`. The
`refresh` record before the denial says which one it was.

- a certificate appearing on a CRL, or an OCSP answer that says revoked, when the certificate is used at the broker (the last answer is kept for up to an hour) or when the runner asks again, every `certificate_status.refresh_interval`, about each certificate with an open session or an unspent token (its leaf and issuer are kept, sealed, under `cc/`). A hold ends no session, and an answer that is missing, late, wrong or "unknown" ends none
- an OIDC back-channel logout, by `sid` or `sub`
- the broker's periodic refresh finding that the principal has no grant on the device any more
- the same refresh finding that the directory no longer maps the principal: the entry is gone, ambiguous,
  or renamed to a username another entry holds
- a subject's username changing, because the principal can no longer mint under the name the context is
  keyed by

A certificate that can't be checked at all, such as one with a stale CRL, is not a revocation. It is
`trust_domain_unresolved` at mint. [`broker.certificate_status.on_unavailable`](../reference/config/port49d.md#broker-certificate_status-on_unavailable) decides whether that refuses.

A workload certificate renews under the same SPIFFE ID, so a mark on one certificate does not follow the
renewal. Revoke the workload's principal ([`port49 revoke --principal spiffe://…`](../reference/commands/port49.md#port49-revoke)). Also revoke the
certificate at its CA, so it can't renew.

Who may revoke is policy. See [How to write a policy](../operate/policy/roles-scopes-grants.md).

## Run a trial without etcd

You can also run port49d alone, with everything in its memory. This is for tests only: when port49d stops, every session is gone.
You set it up through [`stores`](../reference/config/port49d.md#stores) and a `broker:` block in `port49d.yaml`.

Only revocations outlive a restart, in the file that
[`broker.revocations_file`](../reference/config/port49d.md#broker-revocations_file) names. Create it once, before the first start, with
[`port49d init-revocations`](../reference/commands/port49d.md#port49d-init-revocations):

```sh title="On the port49d server"
sudo -u port49d port49d init-revocations
```

!!! warning "Never run `init-revocations` from a unit's `ExecStartPre=`"
    port49d never creates `broker.revocations_file` itself, and won't start without it. Otherwise a lost file would come back
    empty, and everyone you had revoked could log in again.
