---
title: Rotate the encryption key
description: Replace the key that seals port49's stored records, in three steps, without making any record unreadable.
---

# Rotate the encryption key {#the-encryption-key}

This page replaces the `encryption:` key. At the end every record is sealed under the new key and the old key is gone. It
takes three configuration changes, each followed by a restart, in every region.

port49 seals tokens, [receipts](../../reference/words-we-use.md), [contexts](../../reference/words-we-use.md), directory
memberships, directory pins (the record that ties a principal to its directory entry) and second-factor records at rest
under `encryption.current`. `encryption.previous` is an optional second key that records can still be opened with, which is
what makes rotation possible. Both are 32 bytes ([reference](../../reference/config/port49d.md#encryption)). Every region holds
the same set, and the key is the same value in port49d and in the broker.

!!! warning "Always give a new key a new id"
    The ids label every sealed record. port49 refuses a `previous` whose id equals `current`'s, but it can't see a new
    secret put under an old id. Records sealed earlier then fail to open, with no warning at the start.

## The three steps

Finish each step in every region, on every port49d and every port49-broker, before you begin the next.

1. **Add the new key as `previous`** everywhere. The old key stays `current`. Nothing is sealed under the new key yet, but
   every process can now open what either key seals.
2. **Swap.** The new key becomes `current` and the old key `previous`, everywhere. A process that hasn't swapped yet can
   still open the new records, because step 1 gave it the key.
3. **Remove `previous`** everywhere, only when [the waits](#before-step-3) are over.

The order can't change. In step 1 no process seals under the new key. In step 2 every process holds both keys, so the swap
can go one process at a time. Step 3 is the only step that makes records unreadable, so it is last.

!!! warning "Step 3 is the only step that loses data"
    Run early, a process that dropped `previous` can't open what a not-yet-swapped neighbor still seals under the old key.
    [What to wait for, and what breaks if you don't](#before-step-3).

## Do it

=== "systemd"

    Make the new key once, on one host: [`sudo port49d key sealing --id e2`](../../reference/commands/port49d.md#port49d-key-sealing) leaves `encryption-e2.key` and
    `broker-encryption-e2.key` beside the old, which it never touches. On every other host, install it with `--import` (see
    [Put the secrets in place](../../install/systemd.md)) and never run `key sealing` there.

    1. Add it to every `port49d.yaml` and `port49-broker.yaml` as `previous:` in every region.
    2. On one host after the other, run [`sudo -u port49d port49d check-config`](../../reference/commands/port49d.md#port49d-check-config), the same for the broker,
       `sudo systemctl restart port49d port49-broker`, and [`port49d healthcheck --ready && port49-broker healthcheck --ready`](../../reference/commands/port49d.md#port49d-healthcheck).
       The last must exit 0.
    3. For step 2, swap `current:` and `previous:` in both files. For step 3, remove `previous:` and the old file.

    Keep your saved copy of the old key:
    [backups made before the rotation need it](#backups-and-exports-need-every-key-that-sealed-their-records).

=== "Containers"

    One command makes the pair, in the setup image, from any directory (project `port49`; `docker compose -p` changes the
    volume prefix). It refuses a name that exists, never replaces one and leaves nothing behind on a failure.

    ```sh title="On the port49d server, in the Compose folder"
    docker run --rm -v port49_port49d-etc:/e -v port49_broker-etc:/b --entrypoint port49d port49-setup:dev \
      key sealing --id c2 --dir /e/secrets --broker-dir /b/secrets --daemon-user 65532 --broker-user 65532
    ```

    1. Add `previous: {id: c2, secret_ref: file:/etc/port49/secrets/encryption-c2.key}` to `config/port49d.yaml`, and the same
       with `file:/etc/port49/secrets/broker-encryption-c2.key` to `config/port49-broker.yaml`.
    2. Run `docker compose up -d` (setup copies the config files), then `docker compose restart port49d port49-broker`.
    3. Step 2: make `c2` `current:` and `c1` `previous:` in both files.
    4. Step 3: remove the old key from `local/secrets/` **first** (`encryption.key` and `broker-encryption.key` are the old
       key's), so an `up` in between can't install it again. Then remove it from the volumes, with the old file's name:

        ```sh title="On the port49d server, in the Compose folder"
        docker run --rm -v port49_port49d-etc:/e -v port49_broker-etc:/b alpine:3.22 rm /e/secrets/encryption.key /b/secrets/broker-encryption.key
        ```

    Setup skips a sealing key that is in neither place. Once the config no longer names the old file, every later `up` starts clean and the old key stays gone. Keep a saved copy of the old key off the host:
    [backups made before the rotation need it](#backups-and-exports-need-every-key-that-sealed-their-records).

=== "Helm"

    The Secret holds each key as its own file. The names below are those of the first rotation: `c1` in `encryption.key` is
    the old key, and `e2` in `encryption-e2` the new one. If you have rotated before, yours differ, and this shows them:

    ```sh title="Where you run kubectl and helm"
    helm get values port49 -n port49 --all | grep -A 6 '^encryption:'
    ```

    **Step 1.** Put `~/port49-secrets` from the install back from where you saved it, and make the new key there:

    Command reference: [`port49d key sealing`](../../reference/commands/port49d.md#port49d-key-sealing).

    ```sh title="Where you run kubectl and helm"
    port49d key sealing --id e2 --dir ~/port49-secrets --daemon-user "$(id -un)" --broker-user "$(id -un)"
    ```

    Add it to the Secret. This changes nothing else in the Secret. If `kubectl apply` or another tool writes the Secret, add
    the file there instead, or that tool takes it out again.

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-encryption --dry-run=client -o json \
      --from-file=encryption-e2="$HOME/port49-secrets/encryption-e2.key" \
      | kubectl -n port49 patch secret port49-encryption --patch-file /dev/stdin
    kubectl -n port49 describe secret port49-encryption
    ```

    Both `encryption.key` and `encryption-e2` must be listed, with 32 bytes each. If not, don't upgrade: the pods don't start
    while their config names a file that isn't there.

    Save `~/port49-secrets` again, and delete it here. Then upgrade, and wait for the pods:

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
      --set encryption.previous.id=e2 --set encryption.previous.key=encryption-e2
    kubectl -n port49 rollout status statefulset/port49-port49d
    kubectl -n port49 rollout status statefulset/port49-broker
    ```

    `helm upgrade` returns before the pods have restarted. Go on only when both `rollout status` commands say that the
    rollout is complete, in every region.

    **Step 2.** The two keys change places:

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
      --set encryption.id=e2 --set encryption.key=encryption-e2 \
      --set encryption.previous.id=c1 --set encryption.previous.key=encryption.key
    kubectl -n port49 rollout status statefulset/port49-port49d
    kubectl -n port49 rollout status statefulset/port49-broker
    ```

    The chart refuses a `previous` with no file, the same id, or the same file as `current`.

    **Step 3.** After [the waits](#before-step-3), empty both values. Nothing follows the `=`:

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
      --set encryption.previous.id= --set encryption.previous.key=
    kubectl -n port49 rollout status statefulset/port49-port49d
    kubectl -n port49 rollout status statefulset/port49-broker
    ```

    !!! warning "Don't use `--set encryption.previous=null`"
        With `--reuse-values` that upgrade succeeds and keeps the old key, with no warning.

    Check that port49 no longer uses the old key:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get configmap port49-port49d port49-broker -o yaml | grep /etc/port49/secrets/
    ```

    This prints one line for port49d and one for the broker. Both name the new file, `encryption-e2`. If you see
    `encryption.key` as well, the old key is still `previous`: run the upgrade of step 3 again.

    Only then remove the old file from the Secret. If `kubectl apply` or another tool writes the Secret, remove the file
    there instead.

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 patch secret port49-encryption --type=json \
      -p '[{"op": "remove", "path": "/data/encryption.key"}]'
    kubectl -n port49 describe secret port49-encryption
    ```

    `describe` lists the names and sizes of the files, never their contents. `encryption.key` must be gone and
    `encryption-e2` must be there. Don't roll back to an earlier Helm revision after this, or put the old file back first:
    that revision names it.

    If you upgrade with a values file of your own, make the same changes in it at each step, or the next upgrade brings the
    old key back. Keep your saved copy of the old key:
    [backups made before the rotation need it](#backups-and-exports-need-every-key-that-sealed-their-records).

A process whose keys lack the id the [directory store](../../reference/words-we-use.md) currently holds refuses to start,
naming the store and the id. See also [Stores](../../agents/stores.md#one-set-of-encryption-keys-everywhere).

## If a process lacks the session store's key

??? info "A process without the session store's key"
    If port49d or `port49-broker` starts without the key the session store was last written with, the start goes on. If a
    broker changes the store's key to one a running process lacks, that process keeps running and notices within seconds.
    Either way it says so once, sessions sealed under that key are denied `store_unavailable`, none is revoked, and
    `port49_crypt_store_key_unknown` is 1 ([alert](../../reference/alerts.md#port49_crypt_store_key_unknown)).

    The three steps in order never cause this. Step 2 before step 1 is done everywhere does, and so does step 3 before step 2
    is.

    The process that pages may be the one with the wrong key, so look before you add a key to it. Its log line names the
    store's key and its own. Compare its own with `encryption.current` on the other processes:

    - **One process has a wrong key:** correct it on that process and restart it. Do not add the other key as `previous`
      there instead. That clears the page, and every other process still refuses the sessions it saves.
    - **A rotation is under way, or step 3 came too early:** give every process both keys, one as `current` and the other as `previous`. Restart each one you change. Then go on from step 2.

    After you correct a key, port49d clears by itself. One `port49-broker` can keep paging: the one that took over the
    store's background work next, which may not be the one you corrected. Restart the broker that still pages. Sessions saved
    under the wrong key stay refused either way. Their users log in again.

    **The page can miss one case:** a standby broker or a port49d that already has the new key as `current`, while others do
    not hold it at all. The store doesn't name the new key until a broker that has it as `current` takes over. Until then the
    ticket [port49_crypt_context_open_failures](../../reference/alerts.md#port49_crypt_context_open_failures) fires on each
    process that refuses those sessions. Finish step 1 everywhere.

    Two store blocks reaching one etcd cluster at one prefix are refused.

## Before you remove the old encryption key {#before-step-3}

This page belongs to step 3 of [Rotate the encryption key](encryption-key.md). Don't remove `previous` until every
record sealed under the old key is gone or re-sealed. At the end you know it is safe to run step 3.

Second factors and pins are re-sealed by the broker's scheduled directory pass, every `refresh_interval`. Tokens, receipts and
contexts expire.

!!! warning "Step 3 is the only step that loses data"
    Records still under the old key after step 3 don't open. A token is dropped and counted in
    `port49_crypt_open_failures_total{record="token"}`. A session's context is denied `store_unavailable`. A second factor is
    never treated as "not enrolled", so its owner can't sign in with a password.

    To recover, put the old key back as `previous` and restart the broker. Only if the key is gone, run
    [`port49 directory reset-second-factor`](../../reference/commands/port49.md#port49-directory-reset-second-factor) for each person. That replaces the record for good.

### What to wait for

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

    - [`session.max_session_age_default`](../../reference/config/port49d.md#session-max_session_age_default) plus [`session.grace_window`](../../reference/config/port49d.md#session-grace_window) (12 hours plus 10 minutes by default; a policy role can
      only lower it);
    - `receipt_max_age` (2 hours by default);
    - [`session.staleness_ceiling`](../../reference/config/port49d.md#session-staleness_ceiling) (4 hours by default, the longest port49 will serve from a saved copy);
    - 20 minutes (a token lives at most 15, and the idempotency records that carry minted tokens are kept under 20);
    - the **directory membership lease** (24 hours: [`broker.directory.grace`](../../reference/config/port49d.md#broker-directory-grace) is capped at 24 hours, and the lease is the
      larger of the two).

    The lease counts because every verify reads a principal's membership record before it rewrites it. A record sealed under the old key keeps failing for that principal until its lease runs out. This holds on a single shared store too.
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
    are in the [log lines](../../reference/log-lines.md#a-directory-pin-is-not-re-sealed-or-does-not-open).

??? info "A pin that opens under neither key"
    A key was retired while it still sealed pins: `port49_directory_pins_unopenable` counts them, and bind, mint and refresh
    fail for that principal. The fix is in the
    [log lines](../../reference/log-lines.md#a-directory-pin-is-not-re-sealed-or-does-not-open).

### Rotating again {#rotating-again}

There is one `previous` slot, so a rotation's step 1 drops whatever key `previous` held. Begin a rotation only after the last
one's step 3. Only pins have a gauge. A second factor is under `current` once a pass has completed without the `could not
open N second factors` line and without `sign-in: the re-seal of second factors stopped`.

### Backups and exports need every key that sealed their records {#backups-and-exports-need-every-key-that-sealed-their-records}

Keep every old key file, offline, as long as any backup that holds its records is kept
([Backup and restore](../../install/backups.md#what-to-back-up)).
