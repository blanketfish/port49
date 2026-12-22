---
title: Stores
description: The directory and session stores port49 keeps state in, how to set them up for one site or several regions, and how to repair a full etcd.
---

# Stores

port49 keeps its state in two stores: the [directory store and the session store](../concepts/index.md#glossary).
This page says what each holds, how to set them up for one site or several regions, and how to repair etcd.
If a store is down now, go to [When a store is down](store-outages.md).

## The two roles

| Role | Config key | Holds |
|---|---|---|
| Directory | `stores.directory` | What every region must agree on: revocation marks, second factors, the enrollment mark, unlocks, the link from each principal to its directory entry, and back-channel logouts. |
| Session | `stores.session` | Everything else: tokens, receipts, contexts, OIDC owner records, attempt counts, and each process's encrypted copy of what it knows from the directory. |

Each has a `backend`: `memory` (one process, lost when it stops) or `etcd`. The keys are in the
[`port49d` reference](../reference/config/port49d.md#stores).

Every process loads the revocation marks before it serves, so a region that loses the directory keeps
serving.

## The memory store

The memory store is for a trial. It lives in one process's RAM and is lost when that process stops.
Revocations must survive a restart, so port49d saves them to `broker.revocations_file` and reads that file at
start.

1. Create the file once, on the server, before the first start:

    ```sh
    port49d init-revocations --config /etc/port49/port49d.yaml
    ```

2. After that, port49d reads the file at every start. It never creates `broker.revocations_file` itself.
3. A missing or unreadable file stops the start. A fresh empty file would quietly undo every revocation.
4. `init-revocations` refuses when the file exists, so a second run changes nothing.

!!! warning "Never run `init-revocations` from the unit's `ExecStartPre=`"
    If the file is lost, `ExecStartPre=` would create an empty one at the next start and hide the loss. Every
    person you had revoked could then log in. Run it once, by hand.

An etcd install sets no `broker.revocations_file` and does not run the command.

## Single site

Leave `stores.session` out. The session store is then the directory store: one etcd, and its records live
under one prefix:

```yaml
stores:
  directory:
    backend: etcd
    etcd:
      endpoints:
        - https://etcd-1.example.net:2379
        - https://etcd-2.example.net:2379
        - https://etcd-3.example.net:2379
      ca_file: /etc/port49/etcd-ca.pem
      daemon:
        cert_file: /etc/port49/etcd-daemon.pem
        key_file: /etc/port49/etcd-daemon-key.pem
```

A `stores.session` you do name must reach a different cluster, or the same one with the same keys in both
blocks. Two blocks that reach one cluster and prefix under different names are refused at start. The disk
and clock the etcd members need are in [Requirements](../reference/requirements.md).

## Several regions

Stretch one directory etcd across the regions, one member in each, and give each region a session etcd of
its own. Each region runs its own port49d and port49-broker.

```yaml
stores:
  directory:
    backend: etcd
    etcd:
      endpoints: [https://etcd-dir-a.example.net:2379, https://etcd-dir-b.example.net:2379, https://etcd-dir-c.example.net:2379]
      ca_file: /etc/port49/etcd-ca.pem
      daemon: {cert_file: /etc/port49/etcd-daemon.pem, key_file: /etc/port49/etcd-daemon-key.pem}
  session:
    backend: etcd
    etcd:
      endpoints: [https://etcd-sess-a.example.net:2379, https://etcd-sess-b.example.net:2379, https://etcd-sess-c.example.net:2379]
      ca_file: /etc/port49/etcd-ca.pem
      prefix: /port49/
      daemon: {cert_file: /etc/port49/etcd-daemon.pem, key_file: /etc/port49/etcd-daemon-key.pem}
```

Rules for several regions:

- **List every member.** The list is static: there is no member discovery, so a member replaced at a new
  address needs a config change and a restart. With one endpoint, a reboot of that member sends the region's
  devices to break-glass.
- **Put the port49d of one region only in a device's server list.** A token lives in the session etcd of the
  region that minted it, so another region's port49d finds none and answers `FAIL` (`token_not_found`). Most
  devices do not go on to break-glass after a `FAIL` ([why](troubleshooting/break-glass.md#no-token-way-in)).
- **Never mix backends.** A split starts on fresh stores: there is no migration from one store to two.
- **Keep the session etcd in the region.** At start each process scans every live context, 500 to a page,
  under `bulk_timeout` (30 seconds). That takes about contexts / 500 times the round trip to the session etcd.

## One set of encryption keys everywhere

Every region holds the same `encryption:` keys. The directory records in `meta/seal_keys` the key ids it
was last written under. What happens when a process lacks the current id depends on the layout:

- With a directory store of its own (a split), the process exits 1, naming the store and the id.
- With one shared store, the start goes on and `port49_crypt_store_key_unknown` is 1
  ([alert](../reference/alerts.md#port49_crypt_store_key_unknown)).

A process already running when the session store's key changes to one it lacks keeps running, and the same alert fires.

The rotation steps, in every region and in order, are on
[Key rotation](../admin/key-rotation.md#the-encryption-key).

## When a store is down

What port49 does, what you see and what to do are on [When a store is down](store-outages.md):

- <a id="a-cut-region-at-3am"></a>[A region loses the directory](store-outages.md#a-cut-region-at-3am)
- <a id="when-the-session-store-is-the-one-that-is-down"></a>[The session store is down](store-outages.md#when-the-session-store-is-the-one-that-is-down)
- <a id="etcd-takes-no-writes"></a>[etcd answers reads and takes no writes](store-outages.md#etcd-takes-no-writes)
- <a id="grants-missing"></a>[port49d's role lacks a read](store-outages.md#grants-missing)
- <a id="port49d-stays-open"></a>[port49d stays open although a store has trouble](store-outages.md#port49d-stays-open)

## Make room in a full etcd {#etcd-make-room}

Use this when etcd is full (alarm `NOSPACE`) and port49d has closed its listeners. You will end with etcd
taking writes again, and port49d opening by itself about a minute later. Do not restart port49d.

Run this on an etcd member, as etcd's root, with `ETCDCTL_ENDPOINTS=https://127.0.0.1:2379` and
`ETCDCTL_CACERT`, `ETCDCTL_CERT` and `ETCDCTL_KEY` set to root's identity (the same flags as in
[backup and restore](backup-and-restore.md)). It works on etcd 3.5 and 3.6, for one member or several.

```sh
etcdctl alarm list                          # NOSPACE is the one to fix; for CORRUPT, stop and see below
rev=$(etcdctl endpoint status -w json | grep -o '"revision":[0-9]*' | head -1 | cut -d: -f2)
etcdctl --command-timeout=10m compact --physical "$rev"  # drops old history, waits until it is gone; run once
etcdctl --command-timeout=10m defrag --cluster            # gives the space back, one member after the other
etcdctl endpoint status --cluster -w table  # DB SIZE must now be well under the quota
etcdctl alarm disarm                        # last, and only when the size is down; run once
```

- **Keep the order.** A bare `alarm disarm` changes nothing: etcd is still over its quota and raises the
  alarm again at the next write.
- **Expect a wait.** A member that defragments answers nothing until it is done. The members go one after the
  other, so with three members the other two keep answering. port49d is already closed, so nothing is lost.
  On a full 2 GB etcd the defrag alone took 44 seconds. The long `--command-timeout` is there for that: let it
  finish.
- **If a member's advertised address is not reachable** from where you run this, run
  `ETCDCTL_ENDPOINTS=https://<that member>:2379 etcdctl --command-timeout=10m defrag` on that member instead
  of using `--cluster`.
- **If DB SIZE is still near the quota,** run the `defrag` line once more, then check again. A compact without
  `--physical` returns before the old data is gone, and a defrag right after it frees nothing.
- **If DB SIZE stays near the quota after that,** live data fills it and compacting frees nothing. On etcd 3.6
  the table shows it: IN USE is close to DB SIZE (etcd 3.5 has no such column). Raise `quota-backend-bytes` on
  every member and restart it one at a time, then run `etcdctl alarm disarm`. See also
  [if you run your own etcd](#your-own-etcd).

## etcd reports corruption {#etcd-corrupt}

An etcd member found that its data differs from the other members' and raised the `CORRUPT` alarm. etcd then
refuses every write on the whole cluster. Compacting does not help.

port49 has no tested repair for this. Follow etcd's own guide for a corrupt member. port49d stays closed until
etcd takes writes again.

If the repair restores etcd from a snapshot, the rules for a restored session store apply: see
[backup and restore](backup-and-restore.md) and
[the session store was restored from a snapshot](troubleshooting/log-lines.md#the-session-store-was-restored-from-a-snapshot).

## If you run your own etcd {#your-own-etcd}

An etcd that never cleans up its history fills its quota. port49 cannot see from its side whether cleanup is on.

1. Turn on auto-compaction. The shipped examples use `auto-compaction-mode: periodic` with
   `auto-compaction-retention: "10m"`.
2. Set the quota. The shipped examples use `quota-backend-bytes: 8589934592` (8 GiB). etcd's default is 2 GiB.
3. Load the shipped alert [etcd_db_nearly_full](../reference/alerts.md#etcd_db_nearly_full). It opens a ticket
   at 80% of the quota, before anything is refused.

port49d and the broker also check at each start. They say so on stderr when a member has a 2 GiB size limit,
etcd's default, or when a member's database uses more than 80% of its limit. They name the members, and the
start goes on. A member that gave no answer is left out.

Fix it before etcd is full: a full etcd refuses every write, and then no login by token works. Set
`quota-backend-bytes`, turn on auto-compaction (`auto-compaction-mode` and `auto-compaction-retention`), then
[compact and defragment](#etcd-make-room). A 2 GiB limit set on purpose gets the line too.

etcd before 3.6 does not report its size limit (3.5.21 was checked; 3.6 reports it). For such a member
port49d says how big its database is, only when that is more than 80% of etcd's 2 GiB default, and says it
cannot see the member's limit. Check `--quota-backend-bytes` on the member first:

- If the database is under 80% of it, there is nothing to do.
- If not, raise it, then [compact and defragment](#etcd-make-room).

Below that size port49d says nothing.

## `port49d store-status` {#port49d-store-status}

Run this on the server, where port49d runs: it asks that process for the state of each store.
Run it to see which store is down and how old port49d's copy of the directory is.

=== "systemd"

    ```sh
    port49d store-status
    ```

=== "Containers"

    ```sh
    docker compose exec port49d port49d store-status
    ```

=== "Helm"

    ```sh
    kubectl -n port49 exec <pod> -- port49d store-status
    ```

It asks port49d on `127.0.0.1:9049`. On a broker, run `port49-broker store-status`, which asks
`127.0.0.1:9050`. For another address, give that process's `metrics_listen` address with `--metrics`.

It prints one line per store. Look for the backend, the etcd members answering out of those listed, whether the
store is reachable, and the directory's cache age. Exit 0 means every store answers, 3 means one does not, and
1 means the process does not answer.

??? info "Reading the output"
    ```text
    directory  etcd    3/3 members  reachable  cache 0.4s
    session    etcd    1/1 members  reachable
    directory  etcd    ?/? members  unreachable  cache 41.2s  1 logouts pending
               <why the store did not answer, on a line of its own>
    ```

    `feeds down:` lists a feed whose watch has stopped. A session store that is the directory store prints
    `shares the directory store`, and the memory backend prints `in process`.

## When someone's directory entry is re-created {#forgetting-a-directory-membership}

port49 ties each principal to the directory entry it first saw for them. If an administrator deletes and
re-creates a person's directory entry, port49 refuses them until you tell it the new entry is the same
person.

1. You see the person refused, with `directory: user:... is pinned to entry ... and is now claimed by ...`
   in the log.
2. Confirm the new entry belongs to the same person.
3. From a region that reaches the directory, as an admin with a key press, run on a workstation:

    ```sh
    port49 directory forget <principal>
    ```

4. Every region picks it up at the next time it verifies that person. Look for the person logging in again.

!!! warning "Run it again after an etcd restore"
    A restore from a backup older than the forget brings the old link back. Run
    `port49 directory forget` again after the restore. port49d tells a restore from its own record of the
    store's last state, with or without etcd's `--bump-revision`, and says so in
    [port49_store_restore_detected](../reference/alerts.md#port49_store_restore_detected). The steps are on
    [backup and restore](backup-and-restore.md).

??? info "A region that cannot reach the directory"
    In that region the command is refused (`store_unavailable`). Run it from one that reaches the directory.
    A region that could not reach the directory when you ran it keeps refusing the re-created entry until its link comes back.
    A person already tied to an entry is served meanwhile from the copy that region last read.

## Logouts from your identity provider {#back-channel-logouts}

An identity provider's back-channel logout ends that session's mints and refreshes in every region, wherever
it arrives. When the region that receives it cannot reach the directory:

1. The region applies the logout at once and the provider still gets 200.
2. The logout stays pending. `port49_store_logouts_pending` and `port49d store-status` count it
   (`N logouts pending`; [alert](../reference/alerts.md#port49_store_logouts_pending)).
3. When the link comes back, the process that forwards pending logouts sends it to the other regions.
4. To end the session in the other regions before then, run `port49 revoke --principal <principal>` from a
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
