---
title: When a store is down
description: What port49d and the broker do when the directory store or the session store fails, what you see, and what to do.
---

# When a store is down

This page says what you will see when one of port49's [two stores](stores.md) fails, what port49 does by
itself, and what you do. Start with the section for the store that is down. If etcd is full, go straight to
[make room in a full etcd](stores.md#etcd-make-room).

| What is wrong | Go to |
|---|---|
| A region cannot reach the directory store | [A region loses the directory](#a-cut-region-at-3am) |
| The session store does not answer | [When the session store is down](#when-the-session-store-is-the-one-that-is-down) |
| etcd answers but is full, corrupt, or takes no writes | [When etcd takes no writes](#etcd-takes-no-writes) |
| A warning says port49d's etcd role lacks a read | [A missing read](#grants-missing) |
| A store has trouble and port49d keeps answering | [When port49d stays open](#port49d-stays-open) |

## A region loses the directory {#a-cut-region-at-3am}

This is about the directory store only: a region that cannot reach the directory etcd. Its session store still
answers. Devices notice nothing, and port49 serves from the copy it last read.

1. Run `port49d store-status` on the server. It prints `unreachable` and exits 3 for the directory.
2. Restore the link to the directory. The revocation marks catch up when it comes back.
3. Until then, run admin commands from a region that reaches the directory.

What else you can see while the link is down:

| What happened | What you see | What to do |
|---|---|---|
| The link to the directory goes down | The line `directory store: not answering (...): serving from the cache`. `port49_store_directory_reachable` is 0. Alerts [port49_store_directory_unreachable](../reference/alerts.md#port49_store_directory_unreachable), then [port49_store_directory_stale](../reference/alerts.md#port49_store_directory_stale). | Restore the link. |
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
       copy of what it knows to the session store. That is the revocation marks, and for a broker the logouts
       and directory links.
    2. A process that restarts while the directory is unreachable loads every saved copy younger than
       `session.staleness_ceiling` (4 hours) and combines their revocations. It never uses the newest alone,
       so deleting or replaying one copy cannot undo a revocation.
    3. The 4 hours count from the moment the process that saved the copy last confirmed it against the
       directory. A restart does not start them again.
    4. `port49d store-status` shows `(snapshot)` until the process reads the directory again.
    5. When the link comes back and the process reads the directory, a key it lacks or another cluster's
       directory ends it with exit 1. Fix its `encryption:` or `stores:` block.

## When the session store is down {#when-the-session-store-is-the-one-that-is-down}

The session store holds tokens, contexts and receipts. When it stops answering:

1. Once a second (`etcd.health.interval`) port49d checks it.
2. After 5 failed checks in a row (`etcd.health.close_after`) port49d closes every listener. That is about 5
   seconds, and 5.5 seconds at the defaults when the last check has to time out (`etcd.call_timeout`, 500 ms).
   Devices then use their local login.
3. After 3 passing checks in a row (`etcd.health.open_after`) it opens them again.
4. While the listeners are closed, its `/readyz` answers 503 `waiting for the store`
   ([Health checks](../reference/health-checks.md)).

You do not restart anything. Fix the store, and port49d opens by itself.

**port49-broker** never closes anything. It answers 503 `store_unavailable`, and its `/readyz` stays 200
through a store outage. Alert on
[port49_store_health_failures_close](../reference/alerts.md#port49_store_health_failures_close), because the
broker's `/readyz` never shows a store outage.

!!! warning "Some devices refuse break-glass in the first seconds"
    Before port49d closes its listeners, it answers `ERROR`. IOS XE and Junos with
    `authentication-order tacplus` alone treat that as final and refuse the local account until the listener
    closes. IOS XE and IOS XR consoles are no way in as their files ship: wait, or stop port49d. IOS XR also
    refuses break-glass over SSH until port49d stops listening. See
    [A device refuses its local login](troubleshooting/break-glass.md),
    [The IOS XE console](../admin/devices/cisco-ios-xe.md#the-console) and
    [IOS XE and a down store](tls.md#ios-xe-and-a-down-store).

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

## When etcd takes no writes {#etcd-takes-no-writes}

etcd can answer every read and still take no write. A token login then fails at its write, and a typed
password that is no token, break-glass included, is refused with `FAIL`. So port49d also asks the session
store whether it can write, and read what every token login reads. It asks every 10 seconds, and at once after
etcd refused a login's write. The question writes nothing. When the answer is no, port49d closes every
listener, as it does for a store that is down.

| What is wrong | When port49d closes its listeners | What to do |
|---|---|---|
| etcd is full (alarm `NOSPACE`) | At once when a request's write is refused, otherwise at the next question: within about 10 seconds. | [Make room, then disarm](stores.md#etcd-make-room). |
| etcd reports corruption (alarm `CORRUPT`) | The same. | See [etcd reports corruption](stores.md#etcd-corrupt). |
| port49d's etcd role may not write, or may not read what every token login reads (`t/`, `r/`, `c/`, `x/`, `meta/witness`, and in a single store `rv/`) | After 5 questions in a row were refused: about 50 seconds. | Run the etcdctl line port49d prints, or give the role the grants `port49d store-roles` prints. |
| Writes hang while reads answer | After 5 questions in a row got no answer: about 50 seconds. An etcd that answers nothing is left to the checks above and their settings. | Check that every etcd member is healthy and that its disk keeps up. |

What you see:

- port49d says the cause on stderr. `port49d healthcheck --ready` fails with the same sentence, and
  `port49_store_writable` is 0.
- The alert [port49_store_refuses_writes](../reference/alerts.md#port49_store_refuses_writes) pages.
- For a role or for hanging writes, the first line names the time the listeners will close.
- The broker says it too, once, on its stderr (`port49-broker: store: etcd, the session store, is full ...`),
  when its first write is refused. It says when etcd takes writes again, but not for a role. Its `/readyz`
  stays 200, because every broker shares that etcd.

What to expect:

- **Break-glass.** For a full etcd or corruption, if break-glass is refused, try again after about 10 seconds.
  For a role that may not write, or for writes that hang, closing takes about 50 seconds. If break-glass is
  still refused after a minute, stop every port49d the device uses.
- **Opening again.** port49d goes on asking. It opens its listeners by itself after 5 questions in a row were
  accepted, about a minute after etcd takes writes again. You do not restart it.
- **Disarming is not enough.** `etcdctl alarm disarm` without [making room](stores.md#etcd-make-room) leaves
  etcd over its quota. etcd raises the alarm again at the next write, and port49d stays closed. If etcd is only
  a few kilobytes under its quota, it can take small writes for a while: port49d then opens after about a
  minute and closes again at the next refused write.
- **A login or command that meets the full etcd may be cut off.** The write it makes is refused and port49d
  closes at once, so that request can end in a dropped connection instead of an answer. A command that needs
  no write is still answered until port49d closes.
- **Open sessions end.** Closing cuts every open session off from port49d. IOS XE then refuses their commands.
  NX-OS and EOS decide locally, so in a session that was already open they allow commands port49 would deny.
  It is the same when the store is down. Once port49d opens again, a session on IOS XE goes on without a new
  login.
- **Several port49d.** The quota and the alarms belong to the whole etcd cluster. Every port49d on that etcd
  closes within about 10 seconds. A region with its own session etcd is not affected.
- **A start.** A port49d that starts on such an etcd does not open its listeners. It says the cause, and a
  first start ends after `etcd.start_timeout`.
- **A full directory store** does not close port49d: port49d does not write it.

Each question is one entry in etcd's log: 8,640 a day for each port49d. It adds no revision and no data.

## When port49d's role lacks a read some logins need {#grants-missing}

port49d also reads one key in each of `ip/`, `is/`, `ic/` and `b/` every 10 seconds. If its role may not read
one, port49d keeps its listeners open, because most logins still work. It says which grant is missing and the
etcdctl command that adds it, and `port49_store_grants_missing` counts the missing ones. The alert
[port49_store_grants_missing](../reference/alerts.md#port49_store_grants_missing) opens a ticket after 5
minutes.

| Missing read | What fails |
|---|---|
| `ic/` | A login repeated with the same certificate-based token gets `ERROR`. A job that reuses its token fails every login after its first. |
| `is/` | The same, for tokens from a sign-in. |
| `ip/` | The same, for tokens with neither. |
| `b/` | Commands fail in sessions whose policy this port49d has not loaded yet. |

Add the grant before port49d restarts: it does not start while its role lacks a grant.

## When port49d stays open although a store has trouble {#port49d-stays-open}

At the defaults, port49d closes its listeners when 5 checks in a row fail, or when its token or command
requests keep failing for 15 seconds. In the cases below it goes on answering, so a device that refuses
break-glass while port49d answers goes on refusing it. To use break-glass there, stop every port49d in that
device's server list. Until you start them again, nobody can log in with a token on any device that uses them.

| What is wrong | Why port49d stays open |
|---|---|
| etcd fails on and off | Each passing check starts the count again. |
| etcd is full: it answers reads and refuses writes | It stays open only until a request's write is refused or port49d asks again, within about 10 seconds. Then port49d closes its listeners, and opens them by itself once etcd has room. See [when etcd takes no writes](#etcd-takes-no-writes). |
| port49d's etcd role can't read `meta/witness` | The checks read another key. Every login gets an `ERROR`. See [port49_redemption_restore_unjudged](../reference/alerts.md#port49_redemption_restore_unjudged). |
| The directory store is down and the session store answers | The checks are on the session store. A port49d that was not restarted goes on serving token logins. |
| You use the memory store | It runs inside port49d: there is no outside store to fail, and no checks. |

This table comes from port49d's code, not from a test.

??? info "How we tested this"
    - A full etcd, the 10-second and 56-second timings, and commands answered until port49d closes:
      [L104](../reference/lab-register.md#l104).
    - IOS XR refuses break-glass over SSH after an `ERROR`: [L93](../reference/lab-register.md#l93).
    - NX-OS and EOS decide commands locally when port49 is gone: [L41](../reference/lab-register.md#l41).
    - The three-region runs, where a region that could not reach the directory permitted an open session's
      command, are in
      [L74](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L74-regions.md) and
      [L75](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L75-regions.md). A revocation made
      elsewhere reached that region 11 seconds after the link came back, and a logout posted to it reached
      another region after 5.
