---
title: What the stores do
description: What the directory store and the session store hold, why there are two, and what each does when it fails.
---

# What the stores do

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

This page explains what port49 keeps in its two stores, and what happens when one fails. It has no steps. To set
the stores up, see [Several regions](../install/several-regions.md) or [Run a trial without etcd](../start/try-it.md#run-a-trial-without-etcd). When a store is down now, go to
[etcd is down, full or damaged](../fix/etcd.md).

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
- **A region loses the directory store.** Devices notice nothing. port49 serves from the copy it last read,
  for at most [`session.staleness_ceiling`](../reference/config/port49d.md#session-staleness_ceiling) (4 hours).
- **etcd answers reads and takes no writes.** A token login fails at its write, so port49d closes its
  listeners as for a store that is down.

The timings and what to do are on [etcd is down, full or damaged](../fix/etcd.md).

## One set of encryption keys everywhere

Every region holds the same `encryption:` keys. The directory records in `meta/seal_keys` the key ids it
was last written under. What happens when a process lacks the current id depends on the layout:

- With a directory store of its own (a split), the process exits 1, naming the store and the id.
- With one shared store, the start goes on and `port49_crypt_store_key_unknown` is 1
  ([alert](../reference/alerts.md#port49_crypt_store_key_unknown)).

A process already running when the session store's key changes to one it lacks keeps running, and the same alert fires.

The rotation steps, in every region and in order, are on
[Rotate the encryption key](../operate/keys/encryption-key.md#the-encryption-key).

## Moving from one etcd to one per region {#moving-to-several-regions}

[Several regions](../install/several-regions.md) has the steps. With `stores.session` left out, the session store is the directory store. A
`stores.session` that you name must reach a different cluster, or the same one with the same keys in both blocks. Two blocks that reach one cluster and
prefix under different names are refused at start. There is no migration of sessions from one store to two:

- **Revocations stay in force** when the install's etcd becomes the directory store.
- **Open sessions and tokens are not copied.** An open session's next command is refused (`context_missing`).
- **The single-site role is too wide.** port49d refuses to start while its etcd user can write the directory store: `a store identity
  reaches past its role`. Delete `port49_daemon` before you run the directory section of `store-roles`, because a grant that isn't printed stays in force.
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

??? info "Retries and a person who signs in again"
    A region that cannot finish reaching a logout says `not every step finished (...)` and retries after a
    wait that doubles from 1 to 64 seconds, refusing the person's mints meanwhile. Look for the first line of
    the run: it carries the `port49 revoke` remedy, and later lines say `still not reached after N tries`.
    A logout the broker can never reach is not retried; the next time another process takes over that
    store's records for the region, it tries once more.

    A logout that arrives late still ends logins made after it was sent, so a person who signed in again
    may be logged out again. That is deliberate: ending logins by time would allow them under clock
    skew.
