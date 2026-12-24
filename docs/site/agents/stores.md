---
title: What the stores do
description: What the directory store and the session store hold, why there are two, and what each does when it fails.
---

# What the stores do

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

It explains what port49 keeps in its two stores, and what happens when one fails. It has no steps. To set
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

### What still depends on the old key during a rotation {#rotation-waits}

port49 writes with `encryption.current`, and opens records under either key. After step 2 each kind of record leaves the old key in its own time:

| Record | When it no longer needs the old key |
|---|---|
| Tokens, and the records that make a repeated request safe | 20 minutes |
| Receipts | [`receipt_max_age`](../reference/config/port49d.md#receipt_max_age), 2 hours |
| Each process's copy of the directory | [`session.staleness_ceiling`](../reference/config/port49d.md#session-staleness_ceiling), 4 hours |
| Sessions (contexts) | [`session.max_session_age_default`](../reference/config/port49d.md#session-max_session_age_default) plus [`session.grace_window`](../reference/config/port49d.md#session-grace_window), 12 hours and 10 minutes |
| A person's group membership record | 24 hours. Every check reads this record before it writes it again, so one under the old key fails until it ends. |
| Second factors, and the mark of the enrollment store | One complete pass of the broker, every [`refresh_interval`](../reference/config/port49d.md#broker-refresh_interval), writes them under the new key. `the re-seal could not open N second factors` or `the re-seal of second factors stopped` mean that it isn't done. |
| Directory pins (the link from a principal to its directory entry; only with a directory store of its own) | The same pass. They never end by themselves, so check the metrics below. Its time limit is half of `refresh_interval`, so a large fleet can need several passes. |

The longest of these is the wait before step 3. The times are the defaults.

The broker that runs the store's upkeep (`port49_store_keyspace_held` is 1) reports the pins:

- The metrics are absent until the first complete pass after a start, and always on a single shared store. A broker that handed the work to another
  one keeps its last values until it restarts.
- `port49_directory_pins_sealed_previous`: pins still under the old key after the last complete pass. It must be 0 before step 3.
- `port49_directory_pins_reseal_last_complete_timestamp_seconds`: when that pass ended. A pass that ended before step 2's last restart proves nothing.
- `port49_directory_pins_unopenable`: pins that neither key opens. Those people can't sign in
  ([alert](../reference/alerts.md#port49_directory_pins_unopenable), [what to do](../reference/log-lines.md#a-directory-pin-is-not-re-sealed-or-does-not-open)).

While step 2 rolls out, regions with different `current` keys write the pins back and forth, so finish step 2 promptly.

If step 3 comes too early, tokens under the old key are dropped (`port49_crypt_open_failures_total{record="token"}`), sessions are denied
`store_unavailable`, and people can't sign in with a password, because a second factor that can't be read never counts as "not enrolled". Put the old key
back as `encryption.previous` and restart. Only if that key is gone, run
[`port49 directory reset-second-factor`](../reference/commands/port49.md#port49-directory-reset-second-factor) for each person.

There is one `previous` slot, so step 1 of the next rotation drops the key it held. Begin one only after the last one's step 3.

## Device keys in every case {#device-keys}

The steps are on [Rotate a device key](../operate/keys/device-key.md).

### What port49d does with a key version

- port49d reads each version's file once and keeps it. A version can never be given another `secret_ref`: port49d refuses such a policy.
- If a held file changes, port49d keeps the old bytes, logs `has changed since port49d read it` and sets
  [`port49_key_secret_files_changed`](../reference/alerts.md#port49_key_secret_files_changed) above 0. A restart would take the new bytes on that server
  alone. If the file is gone, a running port49d goes on, and a restart refuses to start.
- A policy that names a missing file is refused, and the policy in force stays. port49d tries again every 30 seconds, and at once on a SIGHUP. On
  Kubernetes this is normal for up to two minutes after you add a key to a Secret.
- `retire_after` is the last day (UTC) of an `accept` version. From midnight after it, a device's packet on that version is reset and counts as a
  strike, and its next connections wait (`held_refused`).
- An edit that removes a version, or moves it to `retired`, resets connections on it at their next packet, without a strike. port49 doesn't refuse
  such an edit, because it is right after a leak.
- `port49_key_version_devices{key_ref,version}` counts the devices on each version, and `port49_key_retirement_seconds` the time left. A key that
  only one device has is counted under `key_ref="single_device"`, `version="any"`, because a metric never names a device. That name is
  [reserved](../reference/config/inventory.md).

### What `port49 keys status` can't tell

[The report](../reference/commands/port49.md#port49-keys-status) takes the version from each device's last valid login. It needs every port49d's log
since before the rotation, rotated files too, and it stops at a compressed file.

- A live log's last line is often half written. Run the report again.
- `(set to TLS in the inventory)`: a login over TLS uses no key, so the mark stays while old logs are passed. A `device.transport: tls` record shows
  that the device has connected over TLS. A device set back to `tcp` needs a key that is still accepted.
- `refused by port49d`: no key group matches the device, or it is [quarantined](../start/background/identities.md#quarantine). The key it used last still
  counts as in use.

The log hides a part of a name that looks like a secret, so two names can read the same. The report then uses the address. Where that doesn't settle it, the
version counts as in use, and the report says why:

- `cannot be told apart in the log`: any of the devices listed may have sent it.
- `logged from its address under another name`: probably renamed.
- `logged from an address that is not theirs in the inventory`: probably given a new address.
- `logged by a device that was since removed, or renamed and given a new address`: it could be any device that the log never shows under its present name.

Log in once to each device it names, then run it again with the new log. It names ten at most. `--list` prints every one, one a line, for a script. That
list leaves out devices known to have the old key and devices port49d refuses, so an empty list doesn't mean that the rotation is done.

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
