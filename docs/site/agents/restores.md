---
title: What a restore does
description: What happens to revocations and tokens when etcd goes back to a snapshot, and how port49 defends against it.
---

# What a restore does

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

This page explains what happens when etcd is restored from a snapshot, and why port49 refuses some tokens
afterwards. It has no steps. To restore, follow [Restore from a backup](../operate/servers/restore.md).

A restore puts the store back to the moment of its snapshot. Two things follow, and the steps below undo them:

- **Revocations made since the snapshot are gone, and lifts made since are undone.** A revoked principal or
  certificate is admitted again until the revocation is put back.
- **Every single-use token redeemed since the snapshot is back, unspent.** It can be redeemed again until it
  expires (a token lives at most 15 minutes).

port49 defends against both on its own. It still asks you for steps, because some restores it cannot see.
The steps keep an order: the token delete comes before anything reaches the store, and the revocations are
re-issued before any broker starts.

## Why a restored token is refused {#the-restore-floor}

An etcd restore can bring back a token that was redeemed after the snapshot. port49 refuses such a token in
three places, and the steps add a fourth, the delete.

!!! warning
    The delete is required in both cases where port49d cannot tell a restore: the restore also restored the
    spool directory or [`broker.state_dir`](../reference/config/port49d.md#broker-state_dir) (Velero, a volume snapshot), or port49d's spool directory is new or
    lost. A restored token is redeemed a second time with no line saying so.

??? info "How port49 refuses a restored token"
    1. **port49d's restore floor.** Every token records the store revision it was created at. port49d reads
       `meta/witness` once a second. When the witness or the store's revision is lower than its own record
       (`<accounting.spool_path>.restore.json`), the store was restored. The revision of that read becomes the
       floor: a token at or below it is refused with reason `token_spent`, once, and the user mints
       again. A token minted after the read is served. Each refusal adds one to
       `port49_redemption_restored_refused_total`.
    2. **The broker's purge.** The broker that currently owns the store's records for its region compares
       `meta/witness` with its own `broker.state_dir/witness.json`. A store below the record, or no record at
       all, makes it purge every unspent token and every once-only record (sign-in challenges, proofs, nonces).
    3. **The mint gate.** While a purge is owed, that broker mints nothing, so a token is not minted into a
       purge that would delete it.
    4. **The delete,** step 3 of the steps, before any port49d or broker reaches the restored store.

    port49d tells a restore only from a record that is newer than the restored store. A broker with no
    `witness.json` (an empty or new `broker.state_dir`) purges once the first time it takes over the store's
    records. That costs every user one new token, and is expected on a cold start of a whole fleet on new
    volumes.

??? info "When port49 cannot tell"
    A new or lost spool has no `restore.json`, so port49d takes the restored store's state as its first record. It logs
    `port49d: store: no restore record at <path>: a restore made before this port49d's first read of the store cannot be told; after a restore, delete the unspent tokens before this port49d reaches the store (step 3 of Restoring etcd from a snapshot)`.

## The revision bump and the 5-minute band

Restore an etcd snapshot with `--bump-revision`. It raises the restored store's revision by a billion
(eleven days of writes at a thousand a second), so etcd never reuses a revision for another write. The floor
then needs no band: nothing is refused but the old tokens.

Without `--bump-revision` (a Velero restore cannot use it) the restored store climbs through the revisions
the old timeline already used. So port49d also refuses, for **5 minutes after its read**, every token minted
at a revision up to the old high mark, `token_spent`. Users see a failed login, and so does every retry until
the window ends. Tell them to mint a new token after the window. Break-glass is unaffected.

??? info "The band's log line and a token minted inside it"
    The log line names the time:
    `a token minted until <time> (5 minutes after this read) at a revision up to <N> is refused until <time>; restore with --bump-revision (step 2 of Restoring etcd from a snapshot) to end that`.
    A token minted inside the window keeps its mint time, so it stays refused until the band ends, 20
    minutes after the read, and pasting the same token again keeps failing.

??? info "How we tested this"
    The `--bump-revision` restore was measured on vEOS with etcd 3.6.15
    ([L35-restore-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L35-restore-arista_eos.md)).
