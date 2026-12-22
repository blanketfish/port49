---
title: Before you remove the old encryption key
description: What to wait for before step 3 of an encryption key rotation, so no sealed record becomes unreadable.
---

# Before you remove the old encryption key {#before-step-3}

This page belongs to step 3 of [Rotating the encryption key](key-rotation-encryption.md). Don't remove `previous` until every
record sealed under the old key is gone or re-sealed. At the end you know it is safe to run step 3.

Second factors and pins are re-sealed by the broker's scheduled directory pass, every `refresh_interval`. Tokens, receipts and
contexts expire.

!!! warning "Step 3 is the only step that loses data"
    Records still under the old key after step 3 don't open. A token is dropped and counted in
    `port49_crypt_open_failures_total{record="token"}`. A session's context is denied `store_unavailable`. A second factor is
    never treated as "not enrolled", so its owner can't sign in with a password.

    To recover, put the old key back as `previous` and restart the broker. Only if the key is gone, run
    [`port49 directory reset-second-factor`](../reference/commands.md#port49-directory-reset-second-factor) for each person. That replaces the record for good.

## What to wait for

After step 2 has finished everywhere, check each kind of record:

| Record | Wait for |
|---|---|
| Second factors | One pass to complete after step 2 (below) |
| Tokens, receipts, contexts | The longest of the times below |
| Directory pins | A pass that ended after the last step-2 restart, with `port49_directory_pins_sealed_previous` at 0 |

??? info "Second factors"
    With directory password sign-in, second-factor records and the enrollment mark are re-sealed by the scheduled pass. Wait
    for a pass to complete after step 2. If the broker says `the re-seal could not open N second factors;
    encryption.previous cannot be retired while they are sealed under it`, do not run step 3.

??? info "Tokens, receipts and contexts"
    The scheduled pass doesn't re-seal these. After step 2 has finished everywhere, wait for the **largest** of:

    - [`session.max_session_age_default`](../reference/config/port49d.md#session-max_session_age_default) plus [`session.grace_window`](../reference/config/port49d.md#session-grace_window) (12 hours plus 10 minutes by default; a policy role can
      only lower it);
    - `receipt_max_age` (2 hours by default);
    - [`session.staleness_ceiling`](../reference/config/port49d.md#session-staleness_ceiling) (4 hours by default, the longest port49 will serve from a saved copy);
    - 20 minutes (a token lives at most 15, and the idempotency records that carry minted tokens are kept under 20);
    - the **directory membership lease** (24 hours: [`broker.directory.grace`](../reference/config/port49d.md#broker-directory-grace) is capped at 24 hours, and the lease is the
      larger of the two).

    The lease counts because every verify reads a principal's membership record before it rewrites it, so a record sealed
    under the old key keeps failing for that principal until its lease runs out. This holds on a single shared store too.
    Tokens are also purged at every start on etcd.

??? info "Directory pins"
    Pins (on a directory store of its own: a split, or more than one region) are re-sealed by the same pass. A pin has no
    expiry, so it never ages out. After step 2 has finished everywhere, wait for a pass that ended after the last step-2
    restart (`port49_directory_pins_reseal_last_complete_timestamp_seconds` later than that restart) **with
    `port49_directory_pins_sealed_previous` at 0.**

    - Read both on the replica that holds the store's records for its region (`port49_store_keyspace_held` 1). A replica
      that handed them to another process keeps its last pass's values until it restarts. Any region's holder will do.
    - The gauges are absent until the process that re-seals pins completes its first pass after it starts. They are also
      absent on a single shared store, where a membership record has a lease and there is no pin to re-seal.

    Its budget is half `refresh_interval`, so a large fleet can take several intervals to finish its first pass. While step 2
    rolls out, regions on different `current` keys move pins back and forth: finish step 2 promptly. The lines the pass prints
    are in the [3am index](../operate/troubleshooting/index.md#a-directory-pin-is-not-re-sealed-or-does-not-open).

??? info "A pin that opens under neither key"
    A key was retired while it still sealed pins: `port49_directory_pins_unopenable` counts them, and bind, mint and refresh
    fail for that principal. The fix is in the
    [3am index](../operate/troubleshooting/index.md#a-directory-pin-is-not-re-sealed-or-does-not-open).

## Rotating again {#rotating-again}

There is one `previous` slot, so a rotation's step 1 drops whatever key `previous` held. Begin a rotation only after the last
one's step 3. Only pins have a gauge. A second factor is under `current` once a pass has completed without the `could not
open N second factors` line and without `sign-in: the re-seal of second factors stopped`.

## Backups and exports need every key that sealed their records {#backups-and-exports-need-every-key-that-sealed-their-records}

Keep every old key file, offline, as long as any backup that holds its records is kept
([Backup and restore](../operate/backup-and-restore.md#what-to-back-up)).
