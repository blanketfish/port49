---
title: etcd is down, full or damaged
description: What to do when a store does not answer, is full, is corrupt or takes no writes, and what port49 does meanwhile.
---

# etcd is down, full or damaged

Use this page when a store does not answer, or etcd answers but is full, corrupt or takes no writes. You will
find what port49 does by itself, and what you do. If etcd is full, go straight to
[make room](#etcd-make-room).

| What is wrong | Go to |
|---|---|
| etcd is full (alarm `NOSPACE`) | [Make room in a full etcd](#etcd-make-room) |
| etcd reports corruption (alarm `CORRUPT`) | [etcd reports corruption](#etcd-corrupt) |
| A region cannot reach the directory store | [A region loses the directory](#a-region-loses-the-directory) |
| The session store does not answer | [When the session store is down](#when-the-session-store-is-the-one-that-is-down) |
| etcd answers reads and takes no writes | [When etcd takes no writes](#etcd-takes-no-writes) |
| A warning says port49d's etcd role lacks a read | [A missing read](#grants-missing) |
| A store has trouble and port49d keeps answering | [When port49d stays open](#port49d-stays-open) |

## Make room in a full etcd {#etcd-make-room}

Use this when etcd is full (alarm `NOSPACE`) and port49d has closed its listeners. You will end with etcd
taking writes again, and port49d opening by itself about a minute later. Do not restart port49d.

**On systemd,** run this on an etcd member, as etcd's root, with `ETCDCTL_ENDPOINTS=https://127.0.0.1:2379` and
`ETCDCTL_CACERT`, `ETCDCTL_CERT` and `ETCDCTL_KEY` set to root's identity (the same flags as in
[backup and restore](../operate/servers/restore.md)). **On containers or Helm,** first open a shell that has root's
identity: [how](#make-room-containers-helm), then run the same lines in it. The lines work on etcd 3.5 and 3.6, for one
member or several.

```sh title="On an etcd server"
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
  On our test machine, with a full 2 GB etcd, the defrag alone took 44 seconds. The long `--command-timeout` is there for that: let it
  finish.
- **If a member's advertised address is not reachable** from where you run this, run
  `ETCDCTL_ENDPOINTS=https://<that member>:2379 etcdctl --command-timeout=10m defrag` on that member instead
  of using `--cluster`.
- **If DB SIZE is still near the quota,** run the `defrag` line once more, then check again. A compact without
  `--physical` returns before the old data is gone, and a defrag right after it frees nothing.
- **If DB SIZE stays near the quota after that,** live data fills it and compacting frees nothing. On etcd 3.6
  the table shows it: IN USE is close to DB SIZE (etcd 3.5 has no such column). Raise `quota-backend-bytes` in etcd's own
  configuration on every member (the systemd examples set `quota-backend-bytes` in `etcd-N.yaml`; the Compose and Helm examples set `ETCD_QUOTA_BACKEND_BYTES` in etcd's environment) and
  restart them one at a time, then run `etcdctl alarm disarm`. See also
  [if you run your own etcd](../operate/servers/etcd.md#your-own-etcd).

### Open an etcdctl as root on containers or Helm {#make-room-containers-helm}

Run the lines above inside the shell these open. On containers we tested them on a small etcd, filled to the alarm, without port49d and the broker running. **We haven't tested the Helm steps.** They come from the shipped files.

=== "systemd"

    Nothing to open. On an etcd server, set the four `ETCDCTL_` variables above to root's identity and run the lines.

=== "Containers"

    The stack's etcd containers have no root certificate. The `etcd-init` service does: it mounts root's identity. Open a shell
    in it, with the settings its script uses:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose run --rm --no-deps \
      -e ETCDCTL_ENDPOINTS=https://etcd-1:2379,https://etcd-2:2379,https://etcd-3:2379 \
      -e ETCDCTL_CACERT=/etcd-root/ca.pem -e ETCDCTL_CERT=/etcd-root/root.pem -e ETCDCTL_KEY=/etcd-root/root-key.pem \
      --entrypoint sh etcd-init
    ```

=== "Helm"

    This is for the example etcd of the chart (namespace `port49-etcd`, Secret `port49-etcd-root`). The etcd image has no
    shell, so this pod installs etcdctl from the Alpine mirror and needs egress to it. Your own etcd: use your own way to
    get root's identity.

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49-etcd apply -f - <<'EOF'
    apiVersion: v1
    kind: Pod
    metadata: {name: etcd-root-shell}
    spec:
      automountServiceAccountToken: false
      restartPolicy: Never
      containers:
        - name: shell
          image: alpine:3.22
          command: [sh, -c, "apk add --no-cache etcd-ctl >/dev/null && sleep 3600"]
          env:
            - {name: ETCDCTL_ENDPOINTS, value: "https://etcd-0.etcd.port49-etcd.svc:2379,https://etcd-1.etcd.port49-etcd.svc:2379,https://etcd-2.etcd.port49-etcd.svc:2379"}
            - {name: ETCDCTL_CACERT, value: /etcd-root/ca.crt}
            - {name: ETCDCTL_CERT, value: /etcd-root/tls.crt}
            - {name: ETCDCTL_KEY, value: /etcd-root/tls.key}
          volumeMounts:
            - {name: etcd-root, mountPath: /etcd-root, readOnly: true}
      volumes:
        - name: etcd-root
          secret: {secretName: port49-etcd-root, defaultMode: 0400}
    EOF
    kubectl -n port49-etcd wait --for=condition=Ready pod/etcd-root-shell --timeout=2m
    kubectl -n port49-etcd exec -it etcd-root-shell -- sh
    ```

    When you are done, delete the pod: `kubectl -n port49-etcd delete pod etcd-root-shell`.

## etcd reports corruption {#etcd-corrupt}

An etcd member found that its data differs from the other members' and raised the `CORRUPT` alarm. etcd then
refuses every write on the whole cluster. Compacting does not help.

port49 has no tested repair for this. Follow etcd's own guide for a corrupt member. port49d stays closed until
etcd takes writes again.

If the repair restores etcd from a snapshot, the rules for a restored session store apply: see
[backup and restore](../operate/servers/restore.md) and
[the session store was restored from a snapshot](../reference/log-lines.md#the-session-store-was-restored-from-a-snapshot).

## A region loses the directory

This is about the directory store only: a region that cannot reach the directory etcd. Its session store still
answers. Devices notice nothing, and port49 serves from the copy it last read.

1. Run [`port49d store-status`](../reference/commands/port49d.md#port49d-store-status) on the server. It prints `unreachable` and exits 3 for the directory.
2. Restore the link to the directory. The revocation marks catch up when it comes back.
3. Until then, run admin commands from a region that reaches the directory.

What else you can see while the link is down:

| What happened | What you see | What to do |
|---|---|---|
| The link to the directory goes down | The line `directory store: not answering (...): serving from the cache`. `port49_store_directory_reachable` is 0. Alerts [port49_store_directory_unreachable](../reference/alerts.md#port49_store_directory_unreachable), then [port49_store_directory_stale](../reference/alerts.md#port49_store_directory_stale). | Restore the link. |
| Someone is revoked in region A while C cannot reach the directory | A and B deny the next command. C does not: open sessions keep working, and earlier tokens still log in. | Remove the person's grants from the policy file C loads (live within two watch intervals), or stop C's port49d. |
| A lift made in A while C could not reach the directory for a long time | When the link comes back, C's broker logs `... in broker.state_dir/marks.json were missing from the store (...) and are put back`. | Lift it again in any region ([`port49 revoke --lift`](../reference/commands/port49.md#port49-revoke)). |
| A password and TOTP sign-in in the region that lost the directory | 503 `store_unavailable`. | Use a certificate, OIDC or a hardware key, or break-glass. Password sign-in refuses, so that one code never signs in twice across regions. |
| `port49 revoke`, [`port49 directory unlock`](../reference/commands/port49.md#port49-directory-unlock), `reset-second-factor` or `import` in that region | It fails with "the directory store did not answer, so nothing changed". | Run it from a region that reaches the directory. |
| [`port49-broker init-enrollments`](../reference/commands/port49-broker.md#port49-broker-init-enrollments) on a broker host in that region | It exits 1 with "init-enrollments failed, so nothing was created", or "directory store:" when it cannot open the store. | Run it on a broker host in a region that reaches the directory. |
| A restart while the directory is unreachable | It serves from a saved copy, and `port49d store-status` shows `cache <age> (snapshot)`. | Nothing, while the copy is younger than [`session.staleness_ceiling`](../reference/config/port49d.md#session-staleness_ceiling) (4 hours). |
| A restarted process whose saved copy is older than that, or that finds no copy younger than that | port49d closes its listeners (`past session.staleness_ceiling`, or `no snapshot in the session store is younger than session.staleness_ceiling`), so devices use their local login. port49-broker answers every mint and sign-in 503 `store_unavailable`. A cold start exits 1 after [`start_timeout`](../reference/config/port49d.md#stores-session-etcd-start_timeout). Processes that never restarted keep serving. | Restore the link, or raise `session.staleness_ceiling` and restart if you know the copy is current. |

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

1. Once a second ([`etcd.health.interval`](../reference/config/port49d.md#stores-session-etcd-health-interval)) port49d checks it.
2. After 5 failed checks in a row ([`etcd.health.close_after`](../reference/config/port49d.md#stores-session-etcd-health-close_after)) port49d closes every listener. That is about 5
   seconds, and 5.5 seconds at the defaults when the last check has to time out ([`etcd.call_timeout`](../reference/config/port49d.md#stores-session-etcd-call_timeout), 500 ms).
   Devices then use their local login.
3. After 3 passing checks in a row ([`etcd.health.open_after`](../reference/config/port49d.md#stores-session-etcd-health-open_after)) it opens them again.
4. While the listeners are closed, its `/readyz` answers 503 `waiting for the store`
   ([Health checks](../reference/health-checks.md)).

You do not restart anything. Fix the store, and port49d opens by itself.

**port49-broker** never closes anything. It answers 503 `store_unavailable`, and its `/readyz` stays 200
through a store outage. Alert on
[port49_store_health_failures_close](../reference/alerts.md#port49_store_health_failures_close), because the
broker's `/readyz` never shows a store outage.

!!! warning "Some devices refuse break-glass in the first seconds"
    Before port49d closes its listeners, it tells devices it has a problem. IOS XE and Junos with
    `authentication-order tacplus` alone treat that as final and refuse the local account until the listener
    closes.

    IOS XE and IOS XR consoles are no way in as their files ship: wait, or stop port49d. IOS XR also refuses
    break-glass over SSH until port49d stops listening. See
    [A device refuses its local login](break-glass.md),
    [The IOS XE console](../agents/platforms/cisco-ios-xe.md#the-console) and
    [IOS XE and a down store](tls.md#ios-xe-and-a-down-store).

??? info "When port49d stops asking the store"
    When one kind of request to the store keeps failing, port49d stops sending that kind for a short while,
    refuses those requests at once, and tries one again after a pause. It does this per kind:

    | Kind | Used for | If it stays stopped |
    |---|---|---|
    | Token | minting and redeeming tokens | After [`etcd.hold_ttl`](../reference/config/port49d.md#stores-session-etcd-hold_ttl) (15 seconds), port49d closes its listeners without waiting for the checks. |
    | Context | authorizing commands | The same. |
    | Bulk | scans | port49d raises an alarm and closes nothing. |

    - Watch [port49_store_circuit_open](../reference/alerts.md#port49_store_circuit_open): it says which kind
      was stopped. `port49_store_health_failures` counts the failed checks.
    - A call whose deadline had already passed when port49d started it is counted as
      `outcome="deadline_on_entry"` on `port49_store_calls_total`. The request's time ran out before this call
      began. It does not count toward stopping a kind, so a rising count alone does not mean the store is
      unhealthy.

## When etcd takes no writes {#etcd-takes-no-writes}

etcd can answer every read and still take no write. A token login then fails at its write. A typed password
that is no token, break-glass included, is refused.

So port49d also asks the session store whether it can write, and read what every token login reads. It asks
every 10 seconds, and at once after etcd refused a login's write. The question writes nothing. When the answer
is no, port49d closes every listener, as it does for a store that is down.

| What is wrong | When port49d closes its listeners | What to do |
|---|---|---|
| etcd is full (alarm `NOSPACE`) | At once when a request's write is refused, otherwise at the next question: within about 10 seconds. | [Make room, then disarm](#etcd-make-room). |
| etcd reports corruption (alarm `CORRUPT`) | The same. | See [etcd reports corruption](#etcd-corrupt). |
| port49d's etcd role may not write, or may not read what every token login reads (`t/`, `r/`, `c/`, `x/`, `meta/witness`, and in a single store `rv/`) | After 5 questions in a row were refused: about a minute. | Run the etcdctl line port49d prints, or give the role the grants [`port49d store-roles`](../reference/commands/port49d.md#port49d-store-roles) prints. |
| Writes hang while reads answer | After 5 questions in a row got no answer: about a minute. An etcd that answers nothing is left to the checks above and their settings. | Check that every etcd member is healthy and that its disk keeps up. |

What you see:

- port49d says the cause on stderr, which is in [its log](index.md#read-the-log).
  [`port49d healthcheck --ready`](../reference/commands/port49d.md#port49d-healthcheck) fails with the same sentence, and
  `port49_store_writable` is 0. Run it where port49d runs: on the port49d server, in the Compose folder with
  `docker compose exec port49d port49d healthcheck --ready`, or with `kubectl -n port49 exec port49-port49d-0 -- port49d healthcheck --ready`.
- The alert [port49_store_refuses_writes](../reference/alerts.md#port49_store_refuses_writes) pages.
- For a role or for hanging writes, the first line names the time the listeners will close.
- The broker says it too, once, on its stderr (`port49-broker: store: etcd, the session store, is full ...`),
  when its first write is refused. It says when etcd takes writes again, but not for a role. Its `/readyz`
  stays 200, because every broker shares that etcd.

What to expect:

- **Break-glass.** For a full etcd or corruption, if break-glass is refused, try again after about 10 seconds.
  For a role that may not write, or for writes that hang, closing takes about a minute. If break-glass is
  still refused after a minute, stop every port49d the device uses.
- **Opening again.** port49d goes on asking. It opens its listeners by itself after 5 questions in a row were
  accepted, about a minute after etcd takes writes again. You do not restart it.
- **Disarming is not enough.** `etcdctl alarm disarm` without [making room](#etcd-make-room) leaves
  etcd over its quota. etcd raises the alarm again at the next write, and port49d stays closed. If etcd is only
  a few kilobytes under its quota, it can take small writes for a while: port49d then opens after about a
  minute and closes again at the next refused write.
- **A login or command that meets the full etcd may be cut off.** Its write is refused and port49d closes at
  once, so the request can end in a dropped connection. A command that needs no write is still answered until
  port49d closes.
- **Open sessions end.** Closing cuts every open session off from port49d. IOS XE then refuses their commands.
  On NX-OS and EOS, commands in open sessions run without port49 being asked, so port49's policy doesn't stop anyone there
  (measured with a permitted command).
  It is the same when the store is down. Once port49d opens again, a session on IOS XE goes on without a new
  login.
- **Several port49d.** The quota and the alarms belong to the whole etcd cluster. Every port49d on that etcd
  closes within about 10 seconds. A region with its own session etcd is not affected.
- **A start.** A port49d that starts on such an etcd does not open its listeners. It says the cause, and a
  first start ends after [`etcd.start_timeout`](../reference/config/port49d.md#stores-session-etcd-start_timeout).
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
| `ic/` | A login repeated with the same certificate-based token gets an error. A job that reuses its token fails every login after its first. |
| `is/` | The same, for tokens from a sign-in. |
| `ip/` | The same, for tokens with neither. |
| `b/` | Commands fail in sessions whose policy this port49d has not loaded yet. |

Add the grant before port49d restarts: it does not start while its role lacks a grant.

## When port49d stays open although a store has trouble {#port49d-stays-open}

At the defaults, port49d closes its listeners when 5 checks in a row fail, or when its token or command
requests keep failing for 15 seconds. In the cases below it goes on answering, so a device that refuses
break-glass while port49d answers goes on refusing it.

To use break-glass there, stop every port49d in that device's server list. Until you start them again, nobody
can log in with a token on any device that uses them.

| What is wrong | Why port49d stays open |
|---|---|
| etcd fails on and off | Each passing check starts the count again. |
| etcd is full: it answers reads and refuses writes | It stays open only until a request's write is refused or port49d asks again, within about 10 seconds. Then port49d closes its listeners, and opens them by itself once etcd has room. See [when etcd takes no writes](#etcd-takes-no-writes). |
| port49d's etcd role can't read `meta/witness` | The checks read another key. Every token login gets an error. See [port49_redemption_restore_unjudged](../reference/alerts.md#port49_redemption_restore_unjudged). |
| The directory store is down and the session store answers | The checks are on the session store. A port49d that was not restarted goes on serving token logins. |
| You use the memory store | It runs inside port49d: there is no outside store to fail, and no checks. |

This table comes from port49d's code, not from a test.

??? info "How we tested this"
    - A full etcd, the 10-second and 56-second timings, and commands answered until port49d closes:
      [L104](../agents/lab-register.md#l104).
    - IOS XR refuses break-glass over SSH while port49d reports a problem: [L93](../agents/lab-register.md#l93).
    - NX-OS and EOS run commands in open sessions without asking port49, measured with a permitted command: [L41](../agents/lab-register.md#l41).
    - The three-region runs, where a region that could not reach the directory permitted an open session's
      command, are in
      [L74](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L74-regions.md) and
      [L75](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L75-regions.md). A revocation made
      elsewhere reached that region 11 seconds after the link came back, and a logout posted to it reached
      another region after 5.

## A login was refused store_unavailable {#a-login-was-refused-with-store_unavailable}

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
| `unavailable` | etcd said it cannot serve: no leader, or a member is gone. Or etcd is full: the broker's standard error then says `etcd, the session store, is full` (or `the directory store`). | If it says full, [make room and disarm](#etcd-make-room). Otherwise run [`port49d store-status`](../reference/commands/port49d.md#port49d-store-status) and check the etcd members. See [when the session store is down](#when-the-session-store-is-the-one-that-is-down). |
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

### When a line has no `store_call`, or no `store_outcome`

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

### A mint that failed for another reason

A mint that failed for a reason that is no store call is not `store_unavailable`:

- A stored user name that a token cannot carry is `identity_unmapped`. The broker's standard error names the
  person, the device and the name. Fix that entry in the directory.
- A failure inside the broker, such as a failed read of random bytes, is the item error `broker_error`. The
  cause is on the broker's standard error.

The person's answer does not carry `store_call` or `store_outcome`. They see only that port49 could not reach
its store.
