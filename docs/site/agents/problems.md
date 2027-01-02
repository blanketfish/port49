---
title: "Problems: every case"
description: The timings, rare cases and tests behind the Troubleshoot pages, for break-glass, etcd, store_unavailable and TLS.
---

# Problems: every case

This page is for AI agents and for anyone who needs every case. To fix a problem, start at
[Troubleshoot](../troubleshoot/index.md). What a device does when a part of port49 is down is in the
[failure matrix](failure-matrix.md).

It has [break-glass per platform](#break-glass-timings),
[the session store](#session-store), [an etcd that takes no writes](#writes), [a role that lacks a read](#grants-missing),
[when port49d stays open](#stays-open), [a region without the directory](#region), [`store_outcome`](#store-outcome) and
[TLS](#tls).

## Break-glass: what each platform does {#break-glass-timings}

The steps are on [Get in with break-glass](../troubleshoot/break-glass.md). While a port49d answers, every platform refuses break-glass. A
port49d whose store is failing closes its listeners after about 5 seconds (at most 11), and that is the wait in the middle column.

| Platform | How you get in once port49d no longer answers | On the console |
|---|---|---|
| IOS XE | At once when port49d is stopped. After about 5 seconds when its store is failing. | Refused while port49d answers or its store is failing. Works at level 15 once port49d is stopped. |
| NX-OS | At once when port49d is stopped. After about a second when its store is failing. | Refused while port49d is healthy. Works when port49d is stopped or its store is failing. |
| EOS | At once when port49d is stopped. After about 5 seconds when its store is failing. Full control. | With the console lines off, it can't log in while port49d runs. Once port49d is stopped or its store is failing it logs in at level 1 only, and `enable` is refused. Turn the console lines on, and it gives full control at all times. |
| IOS XR | At once when port49d is stopped. After about 6 seconds when its store is failing. If it is still refused after 15 seconds, stop port49d. | Refused while port49d answers or its store is failing. Works once port49d is stopped. After the listeners close: not tested. |
| Junos | At once when port49d is stopped. After about 7 seconds when its store is failing (at most 11). | Not tested. Test it before you rely on it. |
| SR Linux | At once when port49d is stopped. After about 2 seconds when its store is failing. | Not tested. Test it before you rely on it. |

Notes:

- **NX-OS and EOS while port49d's store is failing:** NX-OS lets you log in over SSH and refuses every command.
  EOS lets you in, then throws you out.
- **Junos** with `authentication-order tacplus password` accepts the local password after port49d says no. The file as shipped doesn't do that, and must not: with `tacplus` alone, a refusal is final.
- **With the console lines on,** any local account's password works there. port49 is not asked, so it decides and records nothing,
  though the device's own accounting may still log the session
  (see [IOS XE](platforms/cisco-ios-xe.md#the-console), [IOS XR](platforms/cisco-ios-xr.md#console-lines) and [EOS](platforms/arista-eos.md#turn-on-the-console-lines)).

!!! warning "IOS XR accepts any local password during its window"
    While IOS XR answers locally after failures, it accepts the password of any local account, including one
    port49 denies. Keep only break-glass accounts local on XR.

### If no port49d answers at all {#timings-no-answer}

A power cut, a dead link or a firewall that drops packets gives the device no answer. A stopped port49d
refuses the connection at once. Break-glass got in on every platform we measured, after the waits below. On IOS
XE give a login two minutes before you decide it does not work. We haven't tested SR Linux, the TLS files, or
the console this way, except on XRd.

| Platform | Login | Each command after it |
|---|---|---|
| IOS XE | 10 to 80 seconds | about 10 seconds |
| NX-OS | about 13 seconds | about 11 seconds |
| EOS | about 26 seconds | about 10 seconds |
| Junos (vSRX) | about 6 seconds | no wait |
| IOS XR | under 1 second, if the device had already marked both servers dead | no wait |

IOS XR skips servers it has marked dead. How long it keeps skipping them is not measured.

### If one port49d is silent and one is healthy {#one-silent}

Break-glass is refused, because a port49d answered. A person with a token gets in. The times are what you see
before the refusal:

| Platform | A token login | Each command | Break-glass is refused after |
|---|---|---|---|
| IOS XE | under 1 second | no wait | about 6 seconds |
| NX-OS | 6 to 10 seconds | about 6 seconds | about 13 seconds |
| EOS | under 1 second | no wait | at once |
| Junos (vSRX) | about 3 seconds | no wait | about 13 seconds |
| IOS XR | about 1 second | no wait | about 2 seconds |

### Just after port49d came back {#just-came-back}

For a while the device refuses token logins before it asks port49d again. Break-glass works meanwhile.
IOS XE: about 17 to 39 seconds over TCP, and 57 to 67 seconds over TLS (measured once). IOS XR: 24 to 51 seconds
after a stop ([L88](lab-register.md#l88)), about 26 seconds after a silent server ([L103](lab-register.md#l103)). EOS: a token login got in after about 6 seconds, NX-OS after about 8.

### How we tested this
- Helm: in our kind test (a NodePort service with `externalTrafficPolicy: Local`) the device's connection was
  refused at once after the scale to 0, with and without `autoscaling.enabled`. With the autoscaler on, the
  HorizontalPodAutoscaler stops adjusting a target set to 0, so it does not start the pods again. The chart's
  PodDisruptionBudget limits evictions, and a scale to 0 is not one. Behind your own load balancer, and on
  SR Linux, we haven't tested it. Break-glass worked in both cases on IOS XE, NX-OS, EOS, Junos and IOS XR.
- Break-glass once port49d stopped or closed its listeners: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_eos.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_nxos.md), [Junos vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vsrx.md), [vJunos](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vjunos-router.md), [SR Linux](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux.md).
- A refusal or a login while port49d reports a problem: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_nxos.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-arista_eos.md), [vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-juniper_vsrx.md).
- The consoles: [EOS, lines off](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md), [EOS, lines on](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L97-arista_eos.md), [EOS, device removed](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-arista_eos.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), [IOS XR, lines on](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [IOS XE, lines on](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe.md).
- Taking the device out of the inventory (each time by restarting port49d with the device removed): [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-arista_eos.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md).
- The waits when no port49d answers: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_nxos.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-arista_eos.md), [vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-juniper_vsrx.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_xrd.md). One silent, one healthy, and just after port49d came back: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_iosxe.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-arista_eos.md), [vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-juniper_vsrx.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_xrd.md). The 57 to 67 seconds over TLS is from [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md).

## The session store is down {#session-store}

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

### When port49d stops asking the store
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

## etcd answers reads and takes no writes {#writes}

A token login fails at its write. A typed password that is no token, break-glass included, is refused.

So port49d also asks the session store whether it can write, and read what every token login reads. It asks
every 10 seconds, and at once after etcd refused a login's write. The question writes nothing. When the answer
is no, port49d closes every listener, as it does for a store that is down.

| What is wrong | When port49d closes its listeners | What to do |
|---|---|---|
| etcd is full (alarm `NOSPACE`) | At once when a request's write is refused, otherwise at the next question: within about 10 seconds. | [Make room, then disarm](../troubleshoot/etcd.md#etcd-make-room). |
| etcd reports corruption (alarm `CORRUPT`) | The same. | See [etcd reports corruption](../troubleshoot/etcd.md#etcd-corrupt). |
| port49d's etcd role may not write, or may not read what every token login reads (`t/`, `r/`, `c/`, `x/`, `meta/witness`, and in a single store `rv/`) | After 5 questions in a row were refused: about a minute. | Run the etcdctl line port49d prints, or give the role the grants [`port49d store-roles`](../reference/commands/port49d.md#port49d-store-roles) prints. |
| Writes hang while reads answer | After 5 questions in a row got no answer: about a minute. An etcd that answers nothing is left to the checks above and their settings. | Check that every etcd member is healthy and that its disk keeps up. |

What you see:

- port49d says the cause on stderr, which is in [its log](../troubleshoot/index.md#read-the-log).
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
- **Disarming is not enough.** `etcdctl alarm disarm` without [making room](../troubleshoot/etcd.md#etcd-make-room) leaves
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

## port49d's role lacks a read some logins need {#grants-missing}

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

## port49d stays open although a store has trouble {#stays-open}

At the defaults, port49d closes its listeners when 5 checks in a row fail, or when its token or command
requests keep failing for 15 seconds. In the cases below it goes on answering, so a device that refuses
break-glass while port49d answers goes on refusing it.

To use break-glass there, stop every port49d in that device's server list. Until you start them again, nobody
can log in with a token on any device that uses them.

| What is wrong | Why port49d stays open |
|---|---|
| etcd fails on and off | Each passing check starts the count again. |
| etcd is full: it answers reads and refuses writes | It stays open only until a request's write is refused or port49d asks again, within about 10 seconds. Then port49d closes its listeners, and opens them by itself once etcd has room. See [when etcd takes no writes](#writes). |
| The directory store is down and the session store answers | The checks are on the session store. A port49d that was not restarted goes on serving token logins. |
| You use the memory store | It runs inside port49d: there is no outside store to fail, and no checks. |

This table comes from port49d's code, not from a test.

### How we tested this
- A full etcd, the 10-second and 56-second timings, and commands answered until port49d closes:
  [L104](lab-register.md#l104).
- IOS XR refuses break-glass over SSH while port49d reports a problem: [L93](lab-register.md#l93).
- NX-OS and EOS run commands in open sessions without asking port49, measured with a permitted command: [L41](lab-register.md#l41).
- The three-region runs, where a region that could not reach the directory permitted an open session's
  command, are in
  [L74](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L74-regions.md) and
  [L75](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L75-regions.md). A revocation made
  elsewhere reached that region 11 seconds after the link came back, and a logout posted to it reached
  another region after 5.

## A region that can't reach the directory {#region}

| What happened | What you see | What to do |
|---|---|---|
| The link to the directory goes down | The line `directory store: not answering (...): serving from the cache`. `port49_store_directory_reachable` is 0. Alerts [port49_store_directory_unreachable](../reference/alerts.md#port49_store_directory_unreachable), then [port49_store_directory_stale](../reference/alerts.md#port49_store_directory_stale). | Restore the link. |
| Someone is revoked in region A while C cannot reach the directory | A and B deny the next command. C does not: open sessions keep working, and the person gets new tokens and new logins. | [End the access by hand](#end-access-by-hand): remove the person's grants from the policy file of every broker and port49d in C (live within two watch intervals), or stop C's port49d. |
| `port49 revoke` in C, while C cannot reach the directory | It exits 1 with "may not have been recorded". The person's open sessions in C end, and that broker gives them no token. The other brokers of C still do. A restart of that broker forgets the revocation. | Run it again from a region that reaches the directory, and [end the access by hand](#end-access-by-hand) in C. |
| An undo made in A while C could not reach the directory for a long time | When the link comes back, C's broker logs `... in broker.state_dir/marks.json were missing from the store (...) and are put back`. | Undo it again in any region ([`port49 revoke --undo`](../reference/commands/port49.md#port49-revoke)). |
| `port49 revoke --undo` in a region where no `port49-broker` ran while the revocation stood | The answer says that the person's old sessions there work again. The undo first ends the person's old sessions in its own region, for at most 10 seconds, and then deletes the mark whether or not that finished. The answer says when it did not. | In each other such region, end each old session with `port49 revoke --device NAME --username NAME`, or start a broker there before the undo. |
| A password and TOTP sign-in in the region that lost the directory | 503 `store_unavailable`. | Use a certificate, OIDC or a hardware key, or break-glass. Password sign-in refuses, so that one code never signs in twice across regions. |
| [`port49 directory unlock`](../reference/commands/port49.md#port49-directory-unlock), `reset-second-factor` or `import` in that region | It fails with "did not answer, so nothing changed". | Run it from a region that reaches the directory. |
| [`port49-broker init-enrollments`](../reference/commands/port49-broker.md#port49-broker-init-enrollments) on a broker host in that region | It exits 1 with "init-enrollments failed, so nothing was created", or "directory store:" when it cannot open the store. | Run it on a broker host in a region that reaches the directory. |
| A restart while the directory is unreachable | It serves from a saved copy, and `port49d store-status` shows `cache <age> (snapshot)`. | Nothing, while the copy is younger than [`session.stale_after`](../reference/config/port49d.md#session-stale_after) (4 hours). |
| A restarted process whose saved copy is older than that, or that finds no copy younger than that | port49d closes its listeners (`past session.stale_after`, or `no snapshot in the session store is younger than session.stale_after`), so devices use their local login. port49-broker answers every mint and sign-in 503 `store_unavailable`. A cold start exits 1 after [`start_timeout`](../reference/config/port49d.md#stores-session-etcd-start_timeout). Processes that never restarted keep serving. | Restore the link, or raise `session.stale_after` and restart if you know the copy is current. |

### End somebody's access by hand {#end-access-by-hand}

Use this in a region that can't reach the directory etcd, for a person revoked in another region. `port49 revoke` in that region ends the person's
open sessions and tokens at the one broker that answers: the region's other brokers still give tokens. `port49-broker revoke --offline` and a mark
written into the region's session etcd change nothing there.

1. On **each broker server and each port49d server of the region**, open the [`policy_file`](../reference/config/port49d.md#policy_file) and list every
   grant that reaches the person: a grant to their own subject, and a grant to a subject with a `group:` whose directory group they belong to.
   Run [`port49 access review`](../reference/commands/port49.md#port49-access-review) for the person to see them all.
2. Take out the grants to their own subject. Access through a `group:` grant isn't in the person's name: take that grant out too, which also
   takes it from everyone else in the group, or stop port49d in the region.
3. Wait two [`policy_watch_interval`](../reference/config/port49d.md#policy_watch_interval)s (10 seconds by default), or send SIGHUP to the process to
   reload the file at once.
4. On **your computer**, check it with [`port49 explain`](../reference/commands/port49.md#port49-explain) against the edited policy file and a device of
   the region: it must say that the person may not use the device. The person's next command on a device of the region is refused, and they get no new token.
5. When the link is back, revoke the person from a region that reaches the directory, and put the grants back if they should stand.

Stopping port49d in the region also ends the access, for everybody.

### How a restarted process keeps its revocations while the directory is unreachable
This applies when the session store is separate from the directory store.

1. Once a minute, while its copy of the directory is confirmed current, each process saves an encrypted
   copy of what it knows to the session store. That is the revocation marks, and for a broker the logouts
   and directory links.
2. A process that restarts while the directory is unreachable loads every saved copy younger than
   `session.stale_after` (4 hours) and combines their revocations. It never uses the newest alone,
   so deleting or replaying one copy cannot undo a revocation. port49d also adds the revocations it keeps in
   `<accounting.spool_path>.revocations.json` on its own disk, so putting back every copy cannot undo one either.
   The file is written when the revocations change. A start ignores it when it is missing, older than
   `session.stale_after`, from the future or from another etcd prefix. A file that is damaged, unreadable or
   larger than 8 MiB is said in one line. The start goes by the copies alone then, and is never stopped.
3. The 4 hours count from the moment the process that saved the copy last confirmed it against the
   directory. A restart does not start them again.
4. `port49d store-status` shows `(snapshot)` until the process reads the directory again.
5. When the link comes back and the process reads the directory, a key it lacks or another cluster's
   directory ends it with exit 1. Fix its `encryption:` or `stores:` block.

## What `store_outcome` and `store_call` mean {#store-outcome}

A broker's `mint` record with `verdict: deny` and `reason: store_unavailable` says which store call failed and how it ended.

Read `store_outcome` first. It is the same word as the `outcome` label of [port49_store_calls_total](../reference/metrics.md), so you can look for the same word on the graph.

**Cause and fix:**

| `store_outcome` | What happened | What to do |
|---|---|---|
| `timeout` | etcd answered too slowly: the call hit [`etcd.call_timeout`](../reference/config/port49d.md#stores-session-etcd-call_timeout). | Look at etcd's disk latency and at `port49_store_call_seconds`. One of these in an otherwise healthy hour is a slow moment, and the person can try again. Raise `etcd.call_timeout` only once you know why the store is slow. |
| `circuit_open` | port49 had stopped sending this kind of call, because several in a row failed. It did not send this one. | The failures before it are the cause. Read the broker's standard error for the line from when port49 stopped sending these calls: it names the cause. See [port49_store_circuit_open](../reference/alerts.md#port49_store_circuit_open). |
| `unavailable` | etcd said it cannot serve: no leader, or a member is gone. Or etcd is full: the broker's standard error then says `etcd, the session store, is full` (or `the directory store`). | If it says full, [make room and disarm](../troubleshoot/etcd.md#etcd-make-room). Otherwise run [`port49d store-status`](../reference/commands/port49d.md#port49d-store-status) and check the etcd members. See [when the session store is down](#session-store). |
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
| `record_certificate` | Keeping the person's certificate in the store, so that port49 can ask its CA again whether it was revoked. Nothing was minted. |

### When a line has no `store_call`, or no `store_outcome`

Only a request for a token writes `store_call` and `store_outcome`, and the sign-in checks it shares with
other requests. On any other record they are never there, whatever the store did. With etcd down, the log is
full of `redeem`, `authorize_*` and accounting refusals without them. Their absence there says nothing.

**A `mint` record with `store_unavailable` and no `store_call`** means one of two things:

- The broker has just started, or its policy has just changed, and has not yet recorded what it serves.
  `port49_broker_minting_paused` is 1. This is not a store fault, and it usually ends by itself in about a minute.
  If it stays, one of the other brokers holds the upkeep and has not judged this broker's policy and devices:
  restart the others one at a time ([alert](../reference/alerts.md#port49_broker_minting_paused)).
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

## Every TLS case {#tls}

The common ones are on [TLS problems](../troubleshoot/tls.md).

| You see | What it means | What to do |
|---|---|---|
| A device's certificate expired | `tls_refused` with `certificate_expired`, naming the device; `port49_tls_handshakes_total{outcome="certificate_expired"}`. Before it expired, `port49_tls_device_certificate_lifetime_left_ratio` below 0.33. | Renew it on the device. |
| A device stopped renewing a short-lived certificate | One line a day naming it, in the last third of its life. | Fix its enrolment. |
| The device CA rotated | `unknown_ca` per device once [`client_ca_file`](../reference/config/port49d.md#tls_listener-client_ca_file) lost the old CA. Open connections close at their next packet. | In `port49d.yaml`, keep both CAs in `tls_listener.client_ca_file` until every device has re-enrolled and `outcome="unknown_ca"` is at zero. |
| The CRL is unreachable | After `nextUpdate`: `tls_listener: certificate status: CRL ...` lines and `status_unavailable` records. `port49_cert_status_unavailable_total{component="tls_listener"}`. | Restore the CRL source. A failed source is retried from 30 seconds, doubling up to `refresh_interval`. |
| A device speaks TLS 1.2 only | `version_refused`: "the device offered no TLS 1.3, which RFC 9887 requires". | Upgrade it, or set it back to `transport: tcp`. |
| A device on the wrong port or transport | `transport_mismatch` naming the device and its record's transport. | Correct the server port or the record's `transport`. |
| SNI mismatch | `sni_mismatch`, "asked for server name X". A decline, no strike. | Correct the device's server name, or `server_names`. |
| A device probes the port and hangs up | No record and no strike; `port49_connection_events_total{event="closed_before_hello"}` counts it. IOS XR does this to test the server. | None. A connection that stays open and silent is still `handshake_timeout`. |
| The certificate names another device | `identity_mismatch`, naming what the certificate carried and what was wanted. | Reissue it, or fix the inventory name or address. |
| port49d's own certificate expired | "server certificate ... expired"; `port49_tls_server_certificate_lifetime_left_ratio` below 0. Every handshake is recorded `handshake_failed` and struck. | Replace `cert_file`; it is picked up within `reload_interval`. The strikes lapse on their own. |
