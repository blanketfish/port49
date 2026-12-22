---
title: Stores
description: The directory and session stores port49 keeps state in, the single-site and multi-region recipes, and what each looks like when a store is down.
---

# Stores

port49 keeps its state in two stores: the [directory store and the session store](../concepts/index.md#glossary).
The part to read before you need it is [a region loses the directory at 3am](#a-cut-region-at-3am).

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

The memory store is for a trial: it lives in one process's RAM and is lost when that process stops. Revocations
must survive a restart, so port49d saves them to `broker.revocations_file` and reads that file at start.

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

List every member. The list is static: there is no member discovery, so a member replaced at a new address
needs a config change and a restart. With one endpoint, a reboot of that member sends the region's devices
to break-glass.

Put the port49d of one region only in a device's server list. A token lives in the session etcd of the region
that minted it, so another region's port49d finds none and answers `FAIL` (`token_not_found`), and most devices
do not go on to break-glass after a `FAIL` ([why](troubleshooting/index.md#no-token-way-in)).

Never mix backends. A split starts on fresh stores: there is no migration from one store to two.

At start each process scans every live context, 500 to a page, under `bulk_timeout` (30 seconds). That
takes about contexts / 500 times the round trip to the session etcd, so keep it in the region.

## One set of encryption keys everywhere

Every region holds the same `encryption:` keys. The directory records in `meta/seal_keys` the key ids it
was last written under. What happens when a process lacks the current id depends on the layout:

- With a directory store of its own (a split), the process exits 1, naming the store and the id.
- With one shared store, the start goes on and `port49_crypt_store_key_unknown` is 1
  ([alert](../reference/alerts.md#port49_crypt_store_key_unknown)).

A process already running when the session store's key changes to one it lacks keeps running, and the same alert fires.

The rotation steps, in every region and in order, are on
[Key rotation](../admin/key-rotation.md#the-encryption-key).

## A region loses the directory at 3am {#a-cut-region-at-3am}

This section is about the directory store only: a region that cannot reach the directory etcd. Its session
store still answers. When the session store is the one that is down, see
[the next section](#when-the-session-store-is-the-one-that-is-down).

| What happened | What you see | What to do |
|---|---|---|
| The link to the directory goes down | Devices notice nothing. The line `directory store: not answering (...): serving from the cache`. `port49_store_directory_reachable` is 0, and `port49d store-status` prints `unreachable` and exits 3. Alerts [port49_store_directory_unreachable](../reference/alerts.md#port49_store_directory_unreachable), then [port49_store_directory_stale](../reference/alerts.md#port49_store_directory_stale). | Restore the link. The marks catch up when it comes back. |
| Someone is revoked in region A while C cannot reach the directory | A and B deny the next command. C does not: open sessions keep working, and earlier tokens still log in. | Remove the person's grants from the policy file C loads (live within two watch intervals), or stop C's port49d. |
| A lift made in A while C could not reach the directory for a long time | When the link comes back, C's broker logs `... in broker.state_dir/marks.json were missing from the store (...) and are put back`. | Lift it again in any region (`port49 revoke --lift`). |
| A password and TOTP sign-in in the region that lost the directory | 503 `store_unavailable`. | Use a certificate, OIDC or a hardware key, or break-glass. Password sign-in refuses, so that one code never signs in twice across regions. |
| `port49 revoke`, `port49 directory unlock`, `reset-second-factor` or `import` in that region | It fails with "the directory store did not answer, so nothing changed". | Run it from a region that reaches the directory. |
| `port49-broker init-enrollments` on a broker host in that region | It exits 1 with "init-enrollments failed, so nothing was created", or "directory store:" when it cannot open the store. | Run it on a broker host in a region that reaches the directory. |
| A restart while the directory is unreachable | It serves from a saved copy, and `port49d store-status` shows `cache <age> (snapshot)`. | Nothing, while the copy is younger than `session.staleness_ceiling` (4 hours). |
| A restarted process whose saved copy is older than that, or that finds no copy younger than that | port49d closes its listeners (`past session.staleness_ceiling`, or `no snapshot in the session store is younger than session.staleness_ceiling`), so devices use their local login. port49-broker answers every mint and sign-in 503 `store_unavailable`. A cold start exits 1 after `start_timeout`. Processes that never restarted keep serving. | Restore the link, or raise `session.staleness_ceiling` and restart if you know the copy is current. |

??? info "How a restarted process keeps its revocations while the directory is unreachable"
    This applies when the session store is separate from the directory store.

    1. Once a minute, while its copy of the directory is confirmed current, each process saves an encrypted
       copy of what it knows (revocation marks, and for a broker the logouts and directory links) to the
       session store.
    2. A process that restarts while the directory is unreachable loads every saved copy younger than
       `session.staleness_ceiling` (4 hours) and combines their revocations. It never uses the newest alone,
       so deleting or replaying one copy cannot undo a revocation.
    3. The 4 hours count from the moment the process that saved the copy last confirmed it against the
       directory. A restart does not start them again.
    4. `port49d store-status` shows `(snapshot)` until the process reads the directory again.
    5. When the link comes back and the process reads the directory, a key it lacks or another cluster's
       directory ends it with exit 1. Fix its `encryption:` or `stores:` block.

### When the session store is down {#when-the-session-store-is-the-one-that-is-down}

This is the other store: the one that holds tokens, contexts and receipts.

**port49d:**

1. Once a second (`etcd.health.interval`) it checks the session store.
2. After 5 failed checks in a row (`etcd.health.close_after`) it closes every listener. That is about 5
   seconds, and 5.5 seconds at the defaults when the last check has to time out (`etcd.call_timeout`, 500 ms).
   Devices then use their local login.
3. After 3 passing checks in a row (`etcd.health.open_after`) it opens them again.
4. While the listeners are closed, its `/readyz` answers 503 `waiting for the store`
   ([Health checks](../reference/health-checks.md)).

**port49-broker** never closes anything. It answers 503 `store_unavailable`, and its `/readyz` stays 200
through a store outage.

Alert on [port49_store_health_failures_close](../reference/alerts.md#port49_store_health_failures_close), not
on the broker's `/readyz`, because the broker's `/readyz` never shows a store outage.

!!! warning "Some devices refuse break-glass in the first seconds"
    Before port49d closes its listeners, it answers `ERROR`. IOS XE and Junos with `authentication-order tacplus` alone treat that as final and
    refuse the local account until the listener closes. On IOS XE the console is no way in as its file ships
    ([The console](../admin/devices/cisco-ios-xe.md#the-console)): wait, or stop port49d. See
    [IOS XE and a down store](tls.md#ios-xe-and-a-down-store).

    IOS XR refuses break-glass too, over SSH ([L93](../reference/lab-register.md#l93)) and
    [on its console](../admin/devices/cisco-ios-xr.md#break-glass-while-port49d-answers), until port49d stops listening.
    The console is no way in there: wait, or stop port49d.

??? info "When port49d stops asking the store"
    When one kind of request to the store keeps failing, port49d stops sending that kind for a short while,
    refuses those requests at once, and tries one again after a pause. It does this per kind:

    | Kind | Used for | If it stays stopped |
    |---|---|---|
    | Token | minting and redeeming tokens | After `etcd.hold_ttl` (15 seconds), port49d closes its listeners without waiting for the checks. |
    | Context | authorizing commands | The same. |
    | Bulk | scans | port49d raises an alarm and closes nothing. |

    - Watch [port49_store_circuit_open](../reference/alerts.md#port49_store_circuit_open): it says which kind
      was stopped. `port49_store_health_failures` counts the failed checks.
    - A call whose deadline had already passed when port49d started it is counted as
      `outcome="deadline_on_entry"` on `port49_store_calls_total`. The request's time ran out before this call
      began. It does not count toward stopping a kind, so a rising count alone does not mean the store is
      unhealthy.

### When etcd answers reads and takes no writes {#etcd-takes-no-writes}

The checks above only read. etcd can answer every read and still take no write. A token login then fails at its
write, and a typed password that is no token, break-glass included, is refused with `FAIL`. So port49d also asks
the session store to write, and to read what every token login reads, every 10 seconds, and at once after etcd refused a login's write. The question writes
nothing. When the answer is no, port49d closes every listener, as it does for a store that is down.

| What is wrong | When port49d closes its listeners | What to do |
|---|---|---|
| etcd is full (alarm `NOSPACE`) | At once when a request's write is refused, otherwise at the next question: within about 10 seconds. | [Make room, then disarm](#etcd-make-room). |
| etcd reports corruption (alarm `CORRUPT`) | The same. | See [etcd reports corruption](#etcd-corrupt). |
| port49d's etcd role may not write, or may not read what every token login reads (`t/`, `r/`, `c/`, `x/`, `meta/witness`, and in a single store `rv/`) | After 5 questions in a row were refused: about 50 seconds. | Run the etcdctl line port49d prints, or give the role the grants `port49d store-roles` prints. |
| Writes hang while reads answer | After 5 questions in a row got no answer: about 50 seconds. An etcd that answers nothing is left to the checks above and their settings. | Check that every etcd member is healthy and that its disk keeps up. |

- **Break-glass.** For a full etcd or corruption, if break-glass is refused, try again after about 10 seconds. On IOS XE
  ([L104](../reference/lab-register.md#l104)) a login started 0.3 seconds after etcd filled was refused once, port49d closed 3 seconds after the fill, and
  the same SSH login was in after 4.8 seconds. A login after the close was in after 0.8 seconds. For
  a role that may not write, or for writes that hang, closing takes about 50 seconds. If break-glass is still
  refused after a minute, stop every port49d the device uses.
- **What you see.** port49d says the cause on stderr. `port49d healthcheck --ready` fails with the same sentence,
  and `port49_store_writable` is 0. The alert
  [port49_store_refuses_writes](../reference/alerts.md#port49_store_refuses_writes) pages on it.
  For a role or for hanging writes, the first line names the time the listeners will close.
  The broker says it once on its stderr (`port49-broker: store: etcd, the session store, is full ...`), and again when etcd takes its writes. Its `/readyz` stays 200, because every broker shares that etcd.
- **Opening again.** port49d goes on asking. It opens its listeners by itself after 5 questions in a row were
  accepted, about a minute after etcd takes writes again (56 seconds on IOS XE, [L104](../reference/lab-register.md#l104)). You do not restart it.
  The first token login after that worked.
- **Disarming is not enough.** `etcdctl alarm disarm` without [making room](#etcd-make-room) leaves etcd over its
  quota. etcd raises the alarm again at the next write, and port49d stays closed. If etcd is only a few
  kilobytes under its quota, it can take small writes for a while: port49d then opens after about a minute and
  closes again at the next refused write.
- **A login or command that meets the full etcd may be cut off.** The write it makes is refused and port49d
  closes at once, so that request can end in a dropped connection instead of an answer. A command that needs no
  write is still answered until port49d closes. On IOS XE ([L104](../reference/lab-register.md#l104)) the first token login after the fill was refused with
  `store_unavailable`, and port49d closed 90 milliseconds later.
- **Open sessions end.** Closing cuts every open session off from port49d. IOS XE then refuses their commands.
  NX-OS and EOS decide locally, so in a session that was already open they allow commands port49 would deny
  ([L41](../reference/lab-register.md#l41)). It is the same when the store is down. On IOS XE a session opened before the
  fill worked until port49d closed, was refused with `% Authorization failed.` while it was closed, and worked again after
  it opened, with no new login ([L104](../reference/lab-register.md#l104)).
- **Several port49d.** The quota and the alarms belong to the whole etcd cluster. Every port49d on that etcd
  closes within about 10 seconds. A region with its own session etcd is not affected.
- **A start.** A port49d that starts on such an etcd does not open its listeners. It says the cause, and a
  first start ends after `etcd.start_timeout`.
- **A full directory store** does not close port49d: port49d does not write it.

Each question is one entry in etcd's log: 8,640 a day for each port49d. It adds no revision and no data.

#### Make room in a full etcd {#etcd-make-room}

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

- **Order matters.** A bare `alarm disarm` changes nothing: etcd is still over its quota and raises the alarm again at the next write.
- **While it runs.** A member that defragments answers nothing until it is done. The members go one after the other, so with three members the other two keep answering.
  port49d is already closed, so nothing is lost. If a member's advertised address is not reachable from
  where you run this, run `ETCDCTL_ENDPOINTS=https://<that member>:2379 etcdctl --command-timeout=10m defrag` on that member instead of using `--cluster`.
- **It can take a minute or so.** On a full 2 GB etcd the defrag alone took 44 seconds. The long
  `--command-timeout` is there for that: let it finish.
- **If DB SIZE is still near the quota,** run the `defrag` line once more, then check again. A compact without
  `--physical` returns before the old data is gone, and a defrag right after it frees nothing.
- **If DB SIZE stays near the quota after that,** live data fills it and compacting frees nothing. On etcd 3.6 the
  table shows it: IN USE is close to DB SIZE (etcd 3.5 has no such column). Raise `quota-backend-bytes` on every
  member and restart it one at a time, then run `etcdctl alarm disarm`. See also
  [if you run your own etcd](#your-own-etcd).
- **After the disarm** port49d opens by itself, about a minute later. Do not restart it.

#### etcd reports corruption {#etcd-corrupt}

An etcd member found that its data differs from the other members' and raised the `CORRUPT` alarm. etcd then
refuses every write on the whole cluster. Compacting does not help.

port49 has no tested repair for this. Follow etcd's own guide for a corrupt member. port49d stays closed until
etcd takes writes again.

If the repair restores etcd from a snapshot, the rules for a restored session store apply: see
[backup and restore](backup-and-restore.md) and
[the session store was restored from a snapshot](troubleshooting/index.md#the-session-store-was-restored-from-a-snapshot).

#### If you run your own etcd {#your-own-etcd}

An etcd that never cleans up its history fills its quota. port49 cannot see from its side whether cleanup is on.

- Turn on auto-compaction. The shipped examples use `auto-compaction-mode: periodic` with
  `auto-compaction-retention: "10m"`.
- Set the quota. The shipped examples use `quota-backend-bytes: 8589934592` (8 GiB). etcd's default is 2 GiB.
- port49d and the broker check at each start. They say so on stderr when a member has a 2 GiB size limit, etcd's
  default, or when a member's database uses more than 80% of its limit. They name the members, and the start goes on.
  A member that gave no answer is left out. Fix it before etcd is full: a full etcd refuses every write, and then no
  login by token works. Set `quota-backend-bytes`, turn on auto-compaction (`auto-compaction-mode` and
  `auto-compaction-retention`), then [compact and defragment](#etcd-make-room). A 2 GiB limit set on purpose gets the line too.
- etcd before 3.6 does not report its size limit (3.5.21 was checked; 3.6 reports it). For such a member port49d says
  how big its database is, only when that is more than 80% of etcd's 2 GiB default, and says it cannot see the member's
  limit. Check `--quota-backend-bytes` on the member first: if the database is under 80% of it, there is nothing to do. If
  not, raise it, then [compact and defragment](#etcd-make-room). Below that size port49d says nothing.
- Load the shipped alert [etcd_db_nearly_full](../reference/alerts.md#etcd_db_nearly_full). It opens a ticket at
  80% of the quota, before anything is refused.

### When port49d's role lacks a read some logins need {#grants-missing}

port49d also reads one key in each of `ip/`, `is/`, `ic/` and `b/` every 10 seconds. If its
role may not read one, port49d keeps its listeners open, because most logins still work. It
says which grant is missing and the etcdctl command that adds it, and
`port49_store_grants_missing` counts the missing ones. The alert
[port49_store_grants_missing](../reference/alerts.md#port49_store_grants_missing) opens a ticket
after 5 minutes.

| Missing read | What fails |
|---|---|
| `ic/` | A login repeated with the same certificate-based token gets `ERROR`. A job that reuses its token fails every login after its first. |
| `is/` | The same, for tokens from a sign-in. |
| `ip/` | The same, for tokens with neither. |
| `b/` | Commands fail in sessions whose policy this port49d has not loaded yet. |

Fix it before port49d restarts: it does not start while its role lacks a grant.

### When port49d stays open although a store has trouble {#port49d-stays-open}

At the defaults, port49d closes its listeners when 5 checks in a row fail, or when its token or command requests keep
failing for 15 seconds. In the cases below it goes on answering, so a device that refuses break-glass while port49d
answers goes on refusing it. To use break-glass there, stop every port49d in that device's server list. Until you start
them again, nobody can log in with a token on any device that uses them.

| What is wrong | Why port49d stays open |
|---|---|
| etcd fails on and off | Each passing check starts the count again. |
| etcd is full: it answers reads and refuses writes | It stays open only until port49d's next write question, about 10 seconds. Then port49d closes its listeners, and opens them by itself once etcd has room. See [when etcd takes no writes](#etcd-takes-no-writes). |
| port49d's etcd role can't read `meta/witness` | The checks read another key. Every login gets an `ERROR`. See [port49_redemption_restore_unjudged](../reference/alerts.md#port49_redemption_restore_unjudged). |
| The directory store is down and the session store answers | The checks are on the session store. A port49d that was not restarted goes on serving token logins. |
| You use the memory store | It runs inside port49d: there is no outside store to fail, and no checks. |

This table comes from port49d's code, not from a test.

## `port49d store-status`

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

## What the lab measured

The three-region runs are in
[L74](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L74-regions.md) and
[L75](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L75-regions.md). With one region
unable to reach the directory, its open session's command was permitted. A revocation made elsewhere reached
it 11 seconds after the link came back, and a logout posted to it reached another region after 5.
