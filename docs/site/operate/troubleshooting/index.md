---
title: Troubleshooting
description: Where to start when port49 or a device login is not working.
---

# Troubleshooting

Find your symptom, then follow its link. Every entry has the same parts, in the same order:

1. **You see:** the symptom.
2. **Check:** what to run, and what to look for.
3. **Cause and fix:** what the check tells you, and what to do about it.
4. **Don't:** what makes it worse.

| You see | Go to |
|---|---|
| One person cannot log in, or one device fails | [Cannot log in to one device](#i-cannot-log-in-to-one-device) |
| Every login fails, or devices ask for a local password | [Cannot log in to any device](#i-cannot-log-in-to-any-device) |
| A local account is refused on a device | [Device break-glass does not work](#break-glass-does-not-work) |
| A session ended early | [A session ended early](#my-session-ended-early) |
| `port49 token` or `port49 ssh` says the principal was revoked | [The principal was revoked](#it-says-the-principal-was-revoked-at) |
| `port49 revoke`, `port49 directory` or another admin command is refused | [An admin command is refused](#an-admin-command-is-refused) |
| `port49 ssh` sends the device an empty password | [`port49 ssh` sends an empty password](#port49-ssh-sends-an-empty-password) |
| An alert fired | [Alerts](#an-alert-fired) |
| A line in port49's log you do not recognise | [Log lines](#a-log-line-says) |
| A process will not start | [systemd](../systemd/troubleshoot.md), [containers](../containers/troubleshoot.md) or [Helm](../helm/troubleshoot.md) |
| What each device does when a part of port49 is down | [Failure matrix](failure-matrix.md) |

## First checks {#first-checks}

These three answer most first questions.

1. **Is port49d serving?** Run `curl <port49d-host>:9049/readyz`. A `200` means it is serving. A `503` with
   `waiting for the store` means its store is failing and it has closed its TACACS+ listener.
2. **Does each store answer?** On the server, where port49d runs, run `port49d store-status`. It prints
   each store's state and exits 3 when one does not answer
   ([how to run it per deployment](../stores.md#port49d-store-status)).
3. **What would port49 do for this person on this device?** Have the person run
   `port49 explain --device <device>`. It asks the broker, through their agent, and names the grant and the
   reason.

## Login and access problems {#a-person-tells-you}

### Cannot log in to one device {#i-cannot-log-in-to-one-device}

**You see:** one person, or everyone, fails on one device. The same logins work on other devices.

**Check:**

1. Have the person run `port49 explain --device <device>`. Look for the grant it names, or the reason none
   applies.
2. Find the attempt in the decision log, by `device.nas`, or by source address for an `unvalidated` record.
   Look at its [reason](../../reference/reason-codes.md).

**Cause and fix:**

| The record says | Cause | Fix |
|---|---|---|
| `no_grants_matched` | No grant of theirs selects this device. | Fix the grant or the device's inventory entry. |
| `token_not_found` or `token_spent` | The token expired, was already used, or was minted for another device ([tokens, receipts and contexts](../../how-it-works/tokens-receipts-contexts.md)). | The person [mints](../../start/words-we-use.md) a new one with `port49 token`. |
| `unvalidated`, `diagnosis: no_known_key_matches` or `matches_retired` | The device sends with a wrong or retired key. Its connection is reset with no reply. | Give the device the current key (`port49 keys show`). |
| `unvalidated`, `diagnosis: unadmitted_source` | The source address is not in the inventory. `unvalidated.source` names it. A device whose address changed looks like this. | Fix the device's address in the inventory. |
| `unvalidated`, `diagnosis: transport_mismatch` | The device reached the listener for the other transport (TCP or TLS). | Point the device at the right port. |
| `unvalidated`, `diagnosis: device_quarantined` or `admission_refused` | port49d is refusing this device on purpose. | See the diagnosis in [reason codes](../../reference/reason-codes.md). |

**Don't:**

- Restart port49d or the broker. It does not cure a fault confined to one device.
- Widen the policy to "see if it works".

### Cannot log in to any device {#i-cannot-log-in-to-any-device}

**You see:** logins fail everywhere, or devices ask for a local password. One of these alerts may be firing:
[port49_target_down](../../reference/alerts.md#port49_target_down),
[port49_target_absent](../../reference/alerts.md#port49_target_absent),
[port49_store_health_failures_close](../../reference/alerts.md#port49_store_health_failures_close),
[port49_redemption_restore_unjudged](../../reference/alerts.md#port49_redemption_restore_unjudged).

**Check:**

1. Run `curl <port49d-host>:9049/readyz` and `port49d store-status` ([First checks](#first-checks)).
2. Read the first alert that fired.

**Cause and fix:**

| What you find | Cause | Fix |
|---|---|---|
| `/readyz` does not answer | port49d is down or unreachable. Devices find TCP 49 refused, or get no answer and [wait before each login and command](../../admin/devices/index.md#no-answer), up to 80 seconds for a login on IOS XE, and use their local login. | Start port49d. Use break-glass meanwhile. |
| `/readyz` says `waiting for the store` | The store is failing. port49d answers a token login `ERROR` `store_unavailable` and every command `FAIL` `store_unavailable`, then closes its listeners after 5.5 seconds (the default), and devices use their local login. | Fix the store: [when the session store is down](../stores.md#when-the-session-store-is-the-one-that-is-down). |
| `/readyz` says etcd `is full`, `reports corruption`, `refuses port49d's writes` or `does not finish port49d's writes` | etcd answers reads and takes no writes. port49d has closed its listeners, and devices use their local login. | Do what the line says: [when etcd takes no writes](../stores.md#etcd-takes-no-writes). If etcd is full, [make room and disarm](../stores.md#etcd-make-room). |
| The start of port49d or the broker says etcd has "a 2 GiB size limit, etcd's default", "uses more than 80% of its size limit", or "more than 80% of etcd's 2 GiB default size limit. This etcd version does not report its own limit" | Nothing is wrong yet, and the start went on. At the limit etcd refuses every write, and then no login by token works. | For the last line, first check `--quota-backend-bytes` on the member: if the database is under 80% of it, there is nothing to do. Otherwise set `quota-backend-bytes` on every member, turn on auto-compaction, then compact and defragment: [if you run your own etcd](../stores.md#your-own-etcd). |
| Logins with a held token work; `port49 token` fails | The broker is down. No new token can be minted. Open sessions continue. | Start the broker. If that takes long and nobody holds a token, see [Nobody can get a token](#nobody-can-get-a-token). |
| `port49 token` fails because the identity provider or the directory is down, so nobody can sign in | No new token can be minted. Held tokens still work. | Restore the provider or the directory. If that takes long and nobody holds a token, see [Nobody can get a token](#nobody-can-get-a-token). |
| `port49_redemption_restore_unjudged` is firing | port49d cannot read `meta/witness` after a restore, so it refuses every token login until a read answers. | See [the session store was restored](#the-session-store-was-restored-from-a-snapshot). |

The [failure matrix](failure-matrix.md#at-3am) says what each device does in each case.

**Don't:**

- Restart port49d in a loop to "wake it". While the store is down it waits with its listener closed and comes
  back by itself.
- Change the devices' AAA configuration. They already use their local login.

### A login was refused with store_unavailable {#a-login-was-refused-with-store_unavailable}

**You see:** a person says `port49 token` or `port49 ssh` refused a device at a certain time, with "port49 could not reach its store in time", or a `mint` line in the decision log with `verdict: deny` and `reason: store_unavailable`.

**Check:** find the line for that time. It says which call failed and how it ended:

```bash
grep '"reason":"store_unavailable"' <your decision log> | grep '"event":"mint"'
```

Read `store_outcome` first. It is the same word as the `outcome` label of [port49_store_calls_total](../../reference/metrics.md), so you can look for the same word on the graph.

**Cause and fix:**

| `store_outcome` | What happened | What to do |
|---|---|---|
| `timeout` | etcd answered too slowly: the call hit `etcd.call_timeout`. | Look at etcd's disk latency and at `port49_store_call_seconds`. One of these in an otherwise healthy hour is a slow moment, and the person can try again. Raise `etcd.call_timeout` only once you know why the store is slow. |
| `circuit_open` | port49 had stopped sending this kind of call, because several in a row failed. It did not send this one. | The failures before it are the cause. Read the broker's standard error for the line from when port49 stopped sending these calls: it names the cause. See [port49_store_circuit_open](../../reference/alerts.md#port49_store_circuit_open). |
| `unavailable` | etcd said it cannot serve: no leader, or a member is gone. Or etcd is full: the broker's standard error then says `etcd, the session store, is full` (or `the directory store`). | If it says full, [make room and disarm](../stores.md#etcd-make-room). Otherwise run `port49d store-status` and check the etcd members. See [when the session store is down](../stores.md#when-the-session-store-is-the-one-that-is-down). |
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

**`store_unavailable` with no `store_call`:** only a request for a token writes the two fields, and the sign-in checks it shares with other requests. On any other record they are never there, whatever the store did: with etcd down, the log is full of `redeem`, `authorize_*` and accounting refusals without them. Their absence there says nothing. On a `mint` record it means one of these:

- The broker has just started, or its policy has just changed, and has not yet recorded what it serves. `port49_broker_mint_gate_closed` is 1. Wait: it ends by itself. See [port49_broker_mint_gate_closed](../../reference/alerts.md#port49_broker_mint_gate_closed). This is not a store fault.
- The refusal came as the connection was made, before any request. The store may be the cause: this refusal is `store_unavailable` exactly when the store did not answer. Run `port49d store-status`.

**`store_call` with no `store_outcome`:** the call failed, but port49 does not know how it ended: the error did not come through the store's guard. Run `port49d store-status`. If it keeps happening, the broker's standard error names the cause when port49 stops sending these calls.

A mint that failed for a reason that is no store call is not `store_unavailable`. A stored user name that a token cannot carry is `identity_unmapped`, and the broker's standard error names the person, the device and the name: fix that entry in the directory. A failure inside the broker, such as a failed read of random bytes, is the item error `broker_error`, with the cause on the broker's standard error.

The person's answer does not carry these two fields. They see only that port49 could not reach its store.

### Device break-glass does not work {#break-glass-does-not-work}

**You see:** a device refuses a local account. This is the device's own
[break-glass](../../start/words-we-use.md) login. The offline revoke is a different thing, in
[Revoking access](../../admin/revocation.md).

Break-glass is for when port49 can't answer, so a refusal while port49 works is
[what port49 intends](../../admin/devices/index.md#break-glass).

**The commonest case is a healthy port49d.** It answers a password it does not know with `FAIL`, and most
platforms treat that as final. Break-glass is refused there until port49d stops listening or the device is out of
the inventory. First see which case you are in.

**Check:**

1. Run `curl <port49d-host>:9049/readyz`. If it answers 200, port49d is healthy: go to the first table. If it says
   `waiting for the store`, port49d is answering `ERROR`: go to the second table. If it says that etcd is full,
   reports corruption or takes no writes, port49d has closed its listeners: try break-glass again, and see
   [when etcd takes no writes](../stores.md#etcd-takes-no-writes). If etcd is full, [make room and disarm](../stores.md#etcd-make-room).
2. Find the device's platform in the table.

**While port49d is healthy:**

| Platform | What it does | To reach break-glass |
|---|---|---|
| IOS XE, NX-OS, EOS | A `FAIL` never falls through to the local account ([IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-cisco_iosxe.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-cisco_nxos.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-arista_eos.md)). On EOS break-glass over SSH works only while port49d is stopped or the switch is out of the inventory ([L96](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md)). On EOS, and on IOS XE if you turned the console's own lists on, the console takes break-glass ([Enable and the console](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md)). As its file ships, the IOS XE console refuses break-glass while port49d answers ([The console](../../admin/devices/cisco-ios-xe-details.md#the-console)). The NX-OS console refuses it too while port49d is healthy ([L100](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md)). | [Stop every port49d in its server list, or take the device out of the inventory](#no-token-way-in). |
| IOS XR | It refuses break-glass over SSH and [on its console](../../admin/devices/cisco-ios-xr-details.md#break-glass-while-port49d-answers) while port49d answers ([L100](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md)). | [Stop every port49d in its server list](#no-token-way-in). |
| SR Linux | With `exit-on-reject true` it is refused while port49 is up ([L76](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md)). | [Stop every port49d in its server list](#no-token-way-in). |
| Junos | With `authentication-order tacplus` alone, which is what the shipped file sets, a `FAIL` is final and break-glass is refused. With `[ tacplus password ]` the device accepts the local password after the `FAIL` ([vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-juniper_vsrx.md), [vJunos-router](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-juniper_vjunos-router.md)). | With `tacplus` alone, [stop every port49d in its server list](#no-token-way-in). |

**When port49d answers `ERROR`, or just came back or failed over:**

| Platform | What it does | To reach break-glass |
|---|---|---|
| IOS XE, Junos with `authentication-order tacplus` alone | An `ERROR` from port49d is final: the device refuses the local account. | Stop port49d. The device then finds TCP 49 refused and uses its local login. Or wait about 5.5 seconds for port49d to close its listener. |
| IOS XR | It refuses break-glass over SSH and [on its console](../../admin/devices/cisco-ios-xr-details.md#break-glass-while-port49d-answers) until port49d stops listening, whether port49d is healthy or answers `ERROR`. | Stop every port49d in its server list. If the store is down, port49d usually stops listening by itself after about 5.5 seconds. |
| NX-OS | With port49d healthy, break-glass is refused over SSH and [on the console](../../admin/devices/cisco-nx-os-details.md#break-glass-on-the-console). On an `ERROR` the console works; over SSH the login works but every command is refused. | Store down: use the console. Otherwise stop every port49d the switch uses. |
| IOS XE, IOS XR, just after port49d came back or failed over | The device answers locally for a while and sends port49 nothing. Break-glass works; a token login is refused. | Wait for the window to end (about a minute or less). |
| Others | See the [failure matrix](failure-matrix.md) and the [device page](../../admin/devices/index.md). | |

!!! warning "IOS XR accepts any local password during its window"
    While IOS XR answers locally, it accepts any local account's password, including one port49 denies. Keep
    only break-glass accounts local on XR.

On IOS XE the console refuses break-glass while port49d answers, as its file ships, and takes it at level 15 once
port49d is stopped ([The console](../../admin/devices/cisco-ios-xe-details.md#the-console)). On IOS XR the console
[refuses break-glass too](../../admin/devices/cisco-ios-xr-details.md#break-glass-while-port49d-answers) while port49d answers, and so does the [NX-OS console](../../admin/devices/cisco-nx-os-details.md#break-glass-on-the-console) while port49d is healthy, so know
how to stop every port49d in its server list. Test break-glass on each platform before you need it.

**Don't:**

- Try to shorten the window with `deadtime` on IOS XE. It does not accept the command.
- Leave local accounts on XR beyond break-glass ones.

??? info "Measured windows and sources"
    - IOS XR over plain TCP: after an `ERROR`, break-glass over SSH is refused until port49d stops
      listening ([L93](../../reference/lab-register.md#l93), closed).
    - IOS XE: 30 to 39 seconds over TCP
      ([note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md)), and about
      a minute over TLS on one release, measured once.
    - IOS XR: 24 to 46 seconds
      ([note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md)). Expect the
      window after port49d returns from a stop.
    - Every cell is in
      [`deploy/device-aaa/README.md`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md).

### Nobody can get a token {#nobody-can-get-a-token}

**You see:** the broker, the directory or the identity provider is down, and nobody holds a valid token. port49d is
healthy. A typed break-glass password is no token, so port49d answers `FAIL`, and the device refuses the local
account too (see the table above for your platform).

**Fix first:** bring the broker, the directory or the provider back. Held tokens keep working meanwhile. Open
sessions run on, but port49d denies their commands with `context_stale` once the broker has not re-checked them for
`session.staleness_ceiling` (4 hours by default). The time counts from each session's last re-check, so some
sessions stop sooner than others.

#### To get in with break-glass {#no-token-way-in}

If that takes too long, use the first of these that your platform allows. They are in order of what they cost.

1. **The console, only where you turned the console lines on: EOS, or IOS XE.** Break-glass works there while port49d
   runs, and no other device loses anything ([Enable and the console](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md)). As their files ship, IOS XE, XR and NX-OS do not allow it: their consoles refuse break-glass while
   port49d is healthy.
2. **Take the device out of the inventory** on every port49d it uses. It is measured on IOS XE, EOS and NX-OS
   ([IOS XE and EOS](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L31-cisco_nxos.md)); on
   other platforms it is not measured, so try it. If the inventory is synced from NetBox or Nautobot, change it
   there, or the next sync puts the device back. Wait for `inventory reloaded` in each port49d's log, then log in
   with break-glass after 1 minute over TCP or 2 minutes over TLS. In a fleet of fewer than ten devices the 10%
   limit refuses the removal: [raise it for this change](../../admin/inventory-removals.md#a-deliberate-large-removal).
   port49d never accepts an empty inventory, so a fleet of one device needs step 3.
3. **Stop every port49d in that device's server list**, and log in with break-glass. If every port49d host in the list is down and
   gives no answer at all, break-glass works too, but [each login and command waits](../../admin/devices/index.md#no-answer): on IOS XE give a login two minutes. On each port49d host (systemd, Containers), or in every cluster the device uses (Helm):

    === "systemd"

        ```sh
        sudo systemctl stop port49d
        ```

    === "Containers"

        ```sh
        docker compose stop port49d
        ```

    === "Helm"

        `<release>` is your Helm release name and `port49` the namespace of the chart. Do this in every cluster
        the device's server list uses.

        **First, if Argo CD or Flux manages the release, pause its sync**, or it starts the pods again. The
        commands are in the [Velero restore steps](https://github.com/blanketfish/port49/blob/main/deploy/helm/port49/examples/velero/README.md)
        (the part on a GitOps controller); they are the controllers' documented ones and are not measured here.

        Then write down how many replicas run, so that you can put them back, and stop them:

        ```sh
        kubectl -n port49 get statefulset/<release>-port49d -o jsonpath='{.spec.replicas}{"\n"}'
        kubectl -n port49 scale statefulset/<release>-port49d --replicas=0
        kubectl -n port49 wait --for=delete pod -l app.kubernetes.io/name=port49,app.kubernetes.io/instance=<release>,app.kubernetes.io/component=port49d --timeout=3m
        ```

        port49d still answers for about 15 seconds after the scale (`port49d.preStopSeconds`) and refuses
        break-glass meanwhile: log in only when the third command has returned.

        To start them again, with the number you wrote down in place of `<replicas>`:

        ```sh
        kubectl -n port49 scale statefulset/<release>-port49d --replicas=<replicas>
        kubectl -n port49 rollout status statefulset/<release>-port49d --timeout=10m
        ```

        With `autoscaling.enabled`, the HorizontalPodAutoscaler `<release>-port49d` stops adjusting a
        target set to 0 until you set it above 0 again ([Kubernetes](https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/)),
        so it does not start the pods again. The chart's PodDisruptionBudget limits evictions; a scale to 0 is
        not one.

        Depending on your load balancer, the device's connection is refused or gets no answer. Break-glass works
        in both cases on IOS XE, NX-OS, EOS, Junos and IOS XR. With no answer,
        [each login and command waits](../../admin/devices/index.md#no-answer), up to 80 seconds for a login on IOS XE.
        SR Linux is not measured for this. In our kind test (a NodePort, `externalTrafficPolicy: Local`) the connection was refused at once, with and without the autoscaler. Behind your own load balancer it is not measured.

Then do what you came for, and put things back. Start port49d again (`sudo systemctl start port49d`,
`docker compose start port49d`, or the second block of the Helm tab, and then turn the GitOps sync on again as the Velero steps' step 11 says), or put the device back in the inventory and lower the 10% limit again if you
raised it. After
port49d starts again, IOS XE and XR refuse token logins for up to about a minute with nothing sent to port49
([IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md)). That is the device's window, not a new fault.

**What it costs:** step 3 reaches every device that uses those port49d, not only the one you want. While they are
stopped, people with a valid token cannot log in on any of those devices, and commands in open sessions are decided
as each platform does when port49 is gone: IOS XE refuses them, EOS and NX-OS decide them locally, so a command
port49 would deny is then allowed ([IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-cisco_iosxe.md),
[EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-arista_eos.md),
[NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-cisco_nxos.md)). Step 2 costs only
that device.

**Don't:** stop every port49d of the fleet to reach one device if step 1 or 2 works.

### A session ended early {#my-session-ended-early}

**You see:** `port49 ssh` exits 255, the agent says the session ended, or a command is denied
`context_stale` or `credential_revoked`.

**Check:** read the person's last records in the decision log. The `refresh` or `revoke` record just before
the denial names the cause.

**Cause and fix:**

| Cause | Fix |
|---|---|
| The session reached `max_session_age`, or a token ran past `receipt_idle_ttl` or `receipt_max_age` (`token_spent`). | Expected. The person signs in again. |
| An administrator [revoked](../../start/words-we-use.md) the person ([how revocation works](../../how-it-works/revocation.md)). | Read the `revoke` record: it says who and why. |
| An OIDC back-channel logout ended it. | Expected. The person signs in again. |
| A policy change withdrew their grant, or the directory no longer maps them. | Fix the policy or the directory entry, if it was a mistake. |
| `context_stale`: no directory refresh verified them for `session.staleness_ceiling` (4 hours by default). [port49_directory_refresh_half_ceiling](../../reference/alerts.md#port49_directory_refresh_half_ceiling) pages at half of that. | Restore the directory servers. The person signs in again once a refresh passes. |

**Don't:**

- Lift a revocation before reading its `revoke` record.
- Set `session.staleness_ceiling` to `0s` to quiet `context_stale`. That removes the limit on how old a
  verification may be.

### "The principal was revoked" {#it-says-the-principal-was-revoked-at}

**You see:** `port49 token` or `port49 ssh` prints `this principal was revoked at <time>; nothing is minted
for it until an operator lifts the revocation (port49 revoke --lift)`. For a certificate revoked at its CA:
`this certificate was revoked at its CA (<origin>) and marked at <time>; nothing is minted for it; request a
new certificate`.

**Check:** run `port49 revoke --list`. It shows every revocation mark in force. A mark does not expire, and
the person is refused `credential_revoked` at every mint while it stands.

**Cause and fix:**

| Cause | Fix |
|---|---|
| The revocation was a mistake. | `port49 revoke --principal <principal> --lift`. |
| The certificate's CA revoked it. | The person requests a new certificate. A lift does not help. |

**Don't:**

- Undo a revocation by restoring the store from a snapshot. A restore is the one routine operation that can
  let a revoked person back in.
- Lift a mark you have not read.

### An admin command is refused {#an-admin-command-is-refused}

**You see:** `port49 revoke`, `port49 directory ...` or another admin command fails with a status and a
reason.

**Check:** did it fail before asking for a key touch?

**Cause and fix:**

| When it failed | Cause | Fix |
|---|---|---|
| Before any key touch | Your subject lacks the right in the policy's `api:` list (`revoke_others`, `lift_revocations`). | [Admin access](../../admin/admin-access.md). |
| After the touch prompt | The key's attestation does not verify, there are no attestation roots, or the touch timed out. | The troubleshoot page for [systemd](../systemd/troubleshoot.md), [containers](../containers/troubleshoot.md) or [Helm](../helm/troubleshoot.md). |
| Every broker is down | No broker can take the call. | The offline revoke in [Revoking access](../../admin/revocation.md). |

**Don't:** retry a refused touch in a loop.
[port49_admin_touch_refused](../../reference/alerts.md#port49_admin_touch_refused) pages on a run of them.

### `port49 ssh` sends an empty password {#port49-ssh-sends-an-empty-password}

**You see:** `port49 ssh` connects and the login fails as though the password were empty.

**Check:**

1. `ls -l $(command -v port49)`: look for mode `-rwxr-xr-x` and no setgid bit.
2. `getcap $(command -v port49)`: look for no output.

**Cause and fix:** `ssh` could not run `port49` as its password helper, because the binary is setgid or has
file capabilities. Reinstall it with mode `0755`, owned by root: [Install the client](../../use/install-client.md).

**Don't:** work around it with `sshpass` or a password in a script.

## Alerts {#an-alert-fired}

Every alert's `runbook_url` opens its own section of the [alerts reference](../../reference/alerts.md). A
`page` alert means port49 is refusing devices or losing records now. A `ticket` alert costs nothing yet.

| Family | What to do |
|---|---|
| Scrape and process | [Do and don't](../../reference/alerts.md#scrape-and-process) |
| Connections | [Do and don't](../../reference/alerts.md#connections), and [Shedding](#shedding) |
| Keys and the issuing CA | [Do and don't](../../reference/alerts.md#keys-and-the-issuing-ca) |
| Policy, mint and admin calls | [Do and don't](../../reference/alerts.md#policy-mint-and-admin-calls) |
| Stores | [Do and don't](../../reference/alerts.md#stores), and [a region loses the directory at 3am](../stores.md#a-cut-region-at-3am) |
| TLS (RFC 9887) | [Do and don't](../../reference/alerts.md#tls-rfc-9887), and [what you see at 3am](../tls.md#what-you-see-at-3am) |
| Identity providers and restores | [Do and don't](../../reference/alerts.md#identity-providers-and-restores) |
| Directory and password sign-in | [Do and don't](../../reference/alerts.md#directory-and-password-sign-in) |
| Accounting and the decision log | [Do and don't](../../reference/alerts.md#accounting-and-the-decision-log) |
| Inventory | [Do and don't](../../reference/alerts.md#inventory) |
| etcd | [Do and don't](../../reference/alerts.md#etcd) |

??? info "Which family an alert belongs to"
    | Family | Page alerts | Ticket alerts |
    |---|---|---|
    | Scrape and process | [port49_target_down](../../reference/alerts.md#port49_target_down), [port49_target_absent](../../reference/alerts.md#port49_target_absent) | [port49_broker_target_absent](../../reference/alerts.md#port49_broker_target_absent) |
    | Connections | [port49_global_cap_shedding](../../reference/alerts.md#port49_global_cap_shedding) | [port49_connections_near_cap](../../reference/alerts.md#port49_connections_near_cap), [port49_unadmitted_source](../../reference/alerts.md#port49_unadmitted_source) |
    | Keys and the issuing CA | [port49_issuing_ca_missing](../../reference/alerts.md#port49_issuing_ca_missing), [port49_key_retirement_within_1d](../../reference/alerts.md#port49_key_retirement_within_1d) | [port49_key_secret_files_changed](../../reference/alerts.md#port49_key_secret_files_changed), [port49_issuing_ca_expiring](../../reference/alerts.md#port49_issuing_ca_expiring), [port49_key_retirement_within_7d](../../reference/alerts.md#port49_key_retirement_within_7d) |
    | Policy, mint and admin calls | [port49_admin_touch_refused](../../reference/alerts.md#port49_admin_touch_refused), [port49_per_login_mfa_refused](../../reference/alerts.md#port49_per_login_mfa_refused) | [port49_policy_fail_closed_compositions](../../reference/alerts.md#port49_policy_fail_closed_compositions), [port49_policy_file_refused](../../reference/alerts.md#port49_policy_file_refused), [port49_policy_refresh_pending](../../reference/alerts.md#port49_policy_refresh_pending), [port49_policy_bundle_mismatch](../../reference/alerts.md#port49_policy_bundle_mismatch), [port49_broker_mint_gate_closed](../../reference/alerts.md#port49_broker_mint_gate_closed), [port49_devices_generic_platform](../../reference/alerts.md#port49_devices_generic_platform), [port49_context_refreshes_failed](../../reference/alerts.md#port49_context_refreshes_failed) |
    | Stores | [port49_store_directory_unreachable](../../reference/alerts.md#port49_store_directory_unreachable), [port49_store_marks_feed_down](../../reference/alerts.md#port49_store_marks_feed_down), [port49_store_calls_refused](../../reference/alerts.md#port49_store_calls_refused), [port49_crypt_store_key_unknown](../../reference/alerts.md#port49_crypt_store_key_unknown), [port49_store_health_failures_close](../../reference/alerts.md#port49_store_health_failures_close), [port49_store_refuses_writes](../../reference/alerts.md#port49_store_refuses_writes) | [port49_store_directory_stale](../../reference/alerts.md#port49_store_directory_stale), [port49_store_logouts_pending](../../reference/alerts.md#port49_store_logouts_pending), [port49_store_feed_down](../../reference/alerts.md#port49_store_feed_down), [port49_store_feed_legs_colocated](../../reference/alerts.md#port49_store_feed_legs_colocated), [port49_store_circuit_open](../../reference/alerts.md#port49_store_circuit_open), [port49_contexts_reindexed](../../reference/alerts.md#port49_contexts_reindexed), [port49_contexts_reindex_failures](../../reference/alerts.md#port49_contexts_reindex_failures), [port49_store_keyspace_unheld](../../reference/alerts.md#port49_store_keyspace_unheld), [port49_store_client_cert_expiring](../../reference/alerts.md#port49_store_client_cert_expiring), [port49_crypt_context_open_failures](../../reference/alerts.md#port49_crypt_context_open_failures), [port49_crypt_token_open_failures](../../reference/alerts.md#port49_crypt_token_open_failures), [port49_directory_pins_unopenable](../../reference/alerts.md#port49_directory_pins_unopenable), [port49_store_feed_rescans](../../reference/alerts.md#port49_store_feed_rescans), [port49_ledger_pending](../../reference/alerts.md#port49_ledger_pending), [port49_ledger_behind](../../reference/alerts.md#port49_ledger_behind), [port49_store_health_check_failing](../../reference/alerts.md#port49_store_health_check_failing), [port49_context_cache_stale](../../reference/alerts.md#port49_context_cache_stale), [port49_store_grants_missing](../../reference/alerts.md#port49_store_grants_missing) |
    | TLS (RFC 9887) | [port49_tls_server_certificate_expired](../../reference/alerts.md#port49_tls_server_certificate_expired) | [port49_tls_handshake_failures](../../reference/alerts.md#port49_tls_handshake_failures), [port49_tls_device_certificate_renewal_late](../../reference/alerts.md#port49_tls_device_certificate_renewal_late), [port49_tls_server_certificate_renewal_late](../../reference/alerts.md#port49_tls_server_certificate_renewal_late), [port49_tls_cert_status_unavailable](../../reference/alerts.md#port49_tls_cert_status_unavailable), [port49_crl_next_update_passed](../../reference/alerts.md#port49_crl_next_update_passed), [port49_inventory_transport_changed](../../reference/alerts.md#port49_inventory_transport_changed) |
    | Identity providers and restores | [port49_redemption_restore_unjudged](../../reference/alerts.md#port49_redemption_restore_unjudged) | [port49_store_restore_detected](../../reference/alerts.md#port49_store_restore_detected), [port49_oidc_keys_stale](../../reference/alerts.md#port49_oidc_keys_stale), [port49_oidc_logouts_failing](../../reference/alerts.md#port49_oidc_logouts_failing), [port49_oidc_tokens_unavailable](../../reference/alerts.md#port49_oidc_tokens_unavailable), [port49_workload_certificates_renewal_late](../../reference/alerts.md#port49_workload_certificates_renewal_late) |
    | Directory and password sign-in | [port49_directory_refresh_half_ceiling](../../reference/alerts.md#port49_directory_refresh_half_ceiling), [port49_directory_enrollment_store_lost](../../reference/alerts.md#port49_directory_enrollment_store_lost), [port49_sign_ins_enrollment_store_lost](../../reference/alerts.md#port49_sign_ins_enrollment_store_lost) | [port49_directory_refresh_stale](../../reference/alerts.md#port49_directory_refresh_stale), [port49_directory_lookups_ambiguous](../../reference/alerts.md#port49_directory_lookups_ambiguous), [port49_directory_server_down](../../reference/alerts.md#port49_directory_server_down), [port49_directory_group_names_ambiguous](../../reference/alerts.md#port49_directory_group_names_ambiguous), [port49_sign_ins_throttled](../../reference/alerts.md#port49_sign_ins_throttled) |
    | Accounting and the decision log | [port49_accounting_spool_drops](../../reference/alerts.md#port49_accounting_spool_drops), [port49_decision_log_write_failures](../../reference/alerts.md#port49_decision_log_write_failures), [port49_accounting_foreign](../../reference/alerts.md#port49_accounting_foreign) | [port49_accounting_spool_disk_slow](../../reference/alerts.md#port49_accounting_spool_disk_slow) |
    | Inventory | [port49_inventory_address_moved](../../reference/alerts.md#port49_inventory_address_moved), [port49_inventory_held_address_claimed](../../reference/alerts.md#port49_inventory_held_address_claimed) | [port49_inventory_sync_failing](../../reference/alerts.md#port49_inventory_sync_failing), [port49_inventory_sync_refused](../../reference/alerts.md#port49_inventory_sync_refused), [port49_inventory_changes_held](../../reference/alerts.md#port49_inventory_changes_held), [port49_inventory_bundle_refused](../../reference/alerts.md#port49_inventory_bundle_refused), [port49_inventory_file_refused](../../reference/alerts.md#port49_inventory_file_refused), [port49_connection_changes_unconfirmed](../../reference/alerts.md#port49_connection_changes_unconfirmed), [port49_start_took_refused_file](../../reference/alerts.md#port49_start_took_refused_file), [port49_start_took_unchecked_inventory](../../reference/alerts.md#port49_start_took_unchecked_inventory), [port49_inventory_mirror_behind](../../reference/alerts.md#port49_inventory_mirror_behind), [port49_inventory_server_cert_expiring](../../reference/alerts.md#port49_inventory_server_cert_expiring), [port49_inventory_persist_failed](../../reference/alerts.md#port49_inventory_persist_failed), [port49_inventory_snapshot_stale](../../reference/alerts.md#port49_inventory_snapshot_stale), [port49_inventory_policy_mismatch](../../reference/alerts.md#port49_inventory_policy_mismatch), [port49_inventory_privilege_changes](../../reference/alerts.md#port49_inventory_privilege_changes), [port49_inventory_devices_hidden](../../reference/alerts.md#port49_inventory_devices_hidden), [port49_inventory_served_device_lost](../../reference/alerts.md#port49_inventory_served_device_lost) |
    | etcd | [etcd_no_leader](../../reference/alerts.md#etcd_no_leader) | [etcd_db_nearly_full](../../reference/alerts.md#etcd_db_nearly_full), [etcd_disk_slow](../../reference/alerts.md#etcd_disk_slow), [etcd_leader_changes](../../reference/alerts.md#etcd_leader_changes) |

## Log lines {#a-log-line-says}

Each **You see** is the line as port49 writes it, with `<…>` for the part that varies.

| Line | Go to |
|---|---|
| `serving <principal>'s cached directory membership ...` | [Cached directory membership](#cached-directory-membership) |
| `the logout queue is full ...` | [The logout queue is full](#the-logout-queue-is-full) |
| `a logout token from <issuer> could not be applied ...` | [A logout did not land](#a-logout-did-not-land) |
| `the session store was restored from a snapshot` | [The session store was restored](#the-session-store-was-restored-from-a-snapshot) |
| `clock: a token was minted <N> ahead ...` | [A token was minted ahead of this host's clock](#a-token-was-minted-ahead-of-this-hosts-clock) |
| `shedding: all <N> TACACS+ connection slots ...` | [Shedding](#shedding) |
| `directory store: <principal>'s pin does not open` | [A saved directory entry does not open](#a-directory-pin-is-not-re-sealed-or-does-not-open) |
| `two verifiers of <iss> accept it, so neither does (decision 39)` | [Two identity entries accept one token](#two-identity-entries-accept-one-token) |
| `<path> is mode <mode>, writable by others than its owner` | [A secret's directory is writable](#a-secrets-directory-is-writable) |
| `identity_unmapped` or `no_grants_matched` after a long directory outage | [A directory outage past 24 hours](#a-directory-outage-past-24-hours) |
| `port49_revocations_file_failed` at 1 | [Revocations file failed](#revocations-file-failed) |

### Cached directory membership {#cached-directory-membership}

**You see:** `serving <principal>'s cached directory membership (its pin as this region last read it)`

**It means:** this region cannot reach the directory store, so port49 answered for that principal from the
copy it last read. A forget made in another region has not arrived here yet.

**Do this:**

1. Restore the link to the directory store. `port49d store-status` shows which store is down, and
   [port49_store_directory_unreachable](../../reference/alerts.md#port49_store_directory_unreachable) fires.
2. Nothing else. When the link comes back, the forget reaches the region by itself
   ([stores](../stores.md#forgetting-a-directory-membership)).

**Don't:**

- Run `port49 directory forget` in the region that cannot reach the directory. It is refused there. Run it from a region that reaches the
  directory.
- Size the outage by counting these lines.

??? info "The full line"
    The line begins `directory store: not answering:` and ends `a forget made elsewhere reaches this region
    when the directory answers`. It is said once per principal per 10 minutes, so on a fleet past 65,536
    principals it can repeat.

### The logout queue is full {#the-logout-queue-is-full}

**You see:** `the logout queue is full; a pass over the whole logout set follows`

**It means:** the broker received more back-channel logouts from another region than its queue holds. None is
lost: a pass over the whole set delivers them. `port49_broker_logouts_queue_full_total` counts each logout that
found the queue full.

**Do this:** nothing at once. If the counter keeps rising, the broker is behind: look for a store alert.

**Don't:** restart the broker to empty the queue. The pass is what delivers the logouts.

### A logout did not land {#a-logout-did-not-land}

**You see:** `a logout token from <issuer> could not be applied: the store did not answer; answered 503 so the provider may retry`

**It means:** an identity provider's back-channel logout reached the broker while its store was down. The
broker answered 503 so the provider may retry, and the provider's event log shows the 503. If it does not
retry, the line ends with the commands to run, in one of two forms.

**Do this:** both forms run through your agent and need the `revoke_others` and `lift_revocations` rights
([Revoking access](../../admin/revocation.md)).

| Form | How you tell | Steps |
|---|---|---|
| 1 | The decision log has a `revoke` record with origin `backchannel_logout` for the principal just before the line. The logout wrote its record and a later step failed. | 1. `port49 revoke --principal <principal>` ends its contexts. 2. `port49 revoke --lift --principal <principal>`. 3. `port49 revoke --list` shows no mark for it. |
| 2 | No such record. Nothing was written, so nothing refuses the held ID token or issued certificate. | 1. `port49 revoke --principal <principal>`. 2. Lift it only after the time the line prints, when that token or certificate has expired. |

For a token that names only a `sid`, the line first offers `port49 revoke --sid <sid> --sid-issuer <issuer>`.
That ends the one session and leaves no mark to lift.

**Don't:** lift a Form 2 revocation early. The held token can mint again.

### The session store was restored from a snapshot {#the-session-store-was-restored-from-a-snapshot}

**You see:** `the session store was restored from a snapshot`

**It means:** port49d read `meta/witness` and found the store went back to an earlier moment. The full line
names the floor revision.

- Tokens minted before the restore are refused `token_spent` once, and users mint again.
- Revocations and lifts made after the snapshot are lost.

**Do this:** follow [backup and restore](../backup-and-restore.md), from the revocations step. Users run
`port49 token` again.

**Don't:**

- Restart port49d to clear the line, or lift anything, before the runbook says to.
- Assume a revoked person is still revoked until the revocations are re-issued.

Other signs of a restore:

| You see | It means | Do this |
|---|---|---|
| `port49_store_restore_detected_timestamp_seconds` above 0, and [port49_store_restore_detected](../../reference/alerts.md#port49_store_restore_detected) | The same event, as a metric. | Follow the runbook, as above. |
| A login fails and `port49_redemption_restored_refused_total` rises | The token is from before the restore. | The user runs `port49 token`. |
| A broker says `runner: <why>; every unspent token is purged and must be minted again (port49 token)` | The broker purged the tokens. | Nothing. Every user mints again. |
| A broker says `runner: N revocation(s) in broker.state_dir/marks.json were missing from the store ... and are put back` | The broker put back revocations from its own copy. | Lift again, with `port49 revoke --lift`, any that were lifted on purpose before the snapshot. |
| A broker says `broker.state_dir had no marks.json at this start` | The broker put back nothing. | If no broker's `state_dir` survived, re-issue every revocation made since the snapshot (step 4 of the runbook). |
| `port49_broker_mint_gate_closed` at 1, and `POST /v1/token` answers `503 store_unavailable` with `Retry-After: 5` | A broker owes the purge and mints nothing until it is done. | Wait. If it stays at 1 for more than a minute ([port49_broker_mint_gate_closed](../../reference/alerts.md#port49_broker_mint_gate_closed)), check that exactly one broker holds the region's records (`port49_store_keyspace_held` summed over the brokers is 1) and read its stderr for a purge that failed. The next broker to take over tries the purge again. |
| `port49_redemption_restore_unjudged` at 1, and `port49d: store: reading meta/witness, to tell whether the store was restored: ...; token redemptions are refused (store_unavailable)` | port49d cannot read `meta/witness`, so it refuses every token login. [port49_redemption_restore_unjudged](../../reference/alerts.md#port49_redemption_restore_unjudged) pages after 2 minutes. | Fix the store, or the daemon role's read of `meta/witness`. Do not delete `restore.json` to clear it. |

!!! warning "Break-glass during an unjudged restore"
    While port49d cannot read `meta/witness`, a device whose authentication `ERROR` is final (IOS XE, and
    Junos under `tacplus` alone) refuses break-glass until the read answers or port49d is stopped.

### A token was minted ahead of this host's clock {#a-token-was-minted-ahead-of-this-hosts-clock}

**You see:** `clock: a token was minted <N> ahead of this host's clock`, at most once every ten minutes, and
`port49_token_minted_ahead_total` rising. The ticket
[port49_token_clock_skew](../../reference/alerts.md#port49_token_clock_skew) fires on it.

**It means:** the broker that minted the token has a clock `N` ahead of this port49d's, so its tokens live
`N` longer here.

**Do this:**

1. Put every broker host and every port49d host on NTP.
2. Check with `chronyc tracking` or `timedatectl` on each host. Look for clocks that agree to well under the
   smallest `token_ttl`.
3. Alert on the hosts' own NTP sync, since port49 cannot see a broker that is behind
   ([Requirements](../../reference/requirements.md#clocks)).

**Don't:** lengthen `token_ttl` to cover the skew. It gives an unused token longer to be replayed, and leaves
the clocks wrong for everything else.

!!! note "A broker behind shows no warning"
    A broker `N` behind shortens each token. Past a `token_ttl`, its tokens are dead on arrival, and every
    login with one fails `token_not_found` with no other sign. If logins from one broker fail
    `token_not_found` right after minting, compare the clocks first.

### Shedding {#shedding}

**You see:** `shedding: all <N> TACACS+ connection slots (limits.max_connections) are in use`

**It means:** port49d's connection limit is full. Each new connection is reset as it arrives, so the device
tries its next server. While it lasts, port49d says once a minute
`still shedding: <N> connections reset at Accept in the last minute; <N> of <N> slots in use`.

**Do this:** raise `limits.max_connections` or add replicas ([monitoring](../monitoring.md#shedding)). The
alerts are under [Connections](../../reference/alerts.md#connections).

**Don't:** treat it as an outage. Devices are sent to their next server on purpose.

### A saved directory entry does not open {#a-directory-pin-is-not-re-sealed-or-does-not-open}

**You see:** `directory store: <principal>'s pin does not open` and the alert
[port49_directory_pins_unopenable](../../reference/alerts.md#port49_directory_pins_unopenable), on the one
broker that owns the store's records for its region (`port49_store_keyspace_held` 1).

**It means:** port49 ties each principal to the directory entry it first saw (its "pin"), and stores that
entry encrypted under the `encryption:` key. The broker could not open the stored entry for this principal.
Sign-in, mint and refresh fail for that principal.

**Do this:**

| The line says | Fix |
|---|---|
| An unknown key (`ErrUnknownKey`) | A key was retired while it still encrypted the pin. Put the retired key back as `previous` and restart. This deletes nothing, and the next pass re-encrypts the pin. |
| The record does not match its seal | It was changed outside port49, and no key helps. Run `port49 directory forget <principal>`. |
| The key is gone | Run `port49 directory forget <principal>`. The person's next sign-in pins them again. Confirm that the person who signs in is the same person ([Stores](../stores.md)). |

Any admin with `forget_principals` whose own pin opens can run `forget`. There is no offline forget on
`port49-broker`.

**Don't:** remove `encryption.previous` while `port49_directory_pins_sealed_previous` is above 0
([Key rotation](../../admin/key-rotation-encryption.md#the-encryption-key)).

??? info "How the re-seal pass works"
    From the code (not measured), sessions already open are denied `context_stale` once
    `session.staleness_ceiling` has passed. Each pass tries the pin again, so
    `port49_crypt_open_failures_total{record="membership"}` rises at least once per pass for each such pin. The
    pass never deletes or rewrites it, and says the line once an hour for at most 20 principals a pass
    (the first 20 in sorted order). The count's line says how many more are not named.

    Other lines of the same pass, each once an hour, with no gauge change:

    - `directory store: the re-seal sealed N pins under the current key; M are left under encryption.previous`:
      expected during step 2 of a rotation. No action.
    - `directory store: the re-seal of pins stopped: <error>; the next pass starts again`: the directory store
      stopped answering or refused the broker's identity.
    - `directory store: <principal>'s pin could not be written under the current key (...)`: that pin is
      counted in `port49_directory_pins_sealed_previous`, and the pass goes on.
    - `directory store: the re-seal of pins ran out of its <budget> budget after sealing N pins (M did not open); the next pass goes on from there`.

### Two identity entries accept one token {#two-identity-entries-accept-one-token}

**You see:** `two verifiers of <iss> accept it, so neither does (decision 39)`, and the person or workload is refused with reason `invalid`.

**It means:** two of your identity entries for the same provider (`<iss>`) both accept this token. port49 refuses
rather than guess whether it belongs to a person or to a workload. Only a configuration mistake causes it.

**Do this:**

1. On the broker host, open `broker.identity` in the broker's config. Find the `humans` and `machines`
   entries that name this provider.
2. Tighten the one that should not match the token. It is usually a `machines` entry whose client list is
   too broad, or two entries that share an audience.
3. Apply the change (the [reference](../../reference/config/port49d.md) says which settings need a restart),
   then have the person or workload try again. Look for the line to stop.

**Don't:** widen either entry to make the login pass.

### A secret's directory is writable {#a-secrets-directory-is-writable}

**You see:** `<path> is mode <mode>, writable by others than its owner`, for example
`the directory /etc/port49 is mode drwxrwxr-x, writable by others than its owner`.

**It means:** port49 refuses to read a key or secret file when the file, or any directory above it, can be
written by a group or by other users, because they could replace the file
([the secret-file rule](../secrets.md#the-secret-file-rule)). The line names the path.

**Do this:**

1. On the server, remove the extra write bit from the path the line names, for example
   `chmod go-w /etc/port49`.
2. Restart the process that refused. It re-reads the file at start.
3. Look for the refusal to be gone from its log.

**Don't:** loosen the file's own mode to get past it. The check is about who can replace the file.

### A directory outage past 24 hours {#a-directory-outage-past-24-hours}

**You see:** `identity_unmapped` (or `no_grants_matched`, if `broker.directory.grace` is shorter than 24 hours)
for people who held sessions, right after a broker restart or a policy reload, during or just after a long
directory outage.

**It means:** a person's directory membership is stored for 24 hours from its last check
(`broker.directory.grace` cannot exceed 24 hours), and nothing renews it during an outage. Past 24 hours, a
broker restart or any policy reload finds no membership and ends every directory session, whatever
`session.staleness_ceiling` is, including `0s`. Before 24 hours, sessions continue until the ceiling.

**Do this:** bring the directory back before 24 hours. Once it is back, people sign in again.

**Don't:**

- Restart a broker or edit the policy during a directory outage that is approaching 24 hours.
- Raise `staleness_ceiling`. It does not help.

### Revocations file failed {#revocations-file-failed}

**You see:** `port49_revocations_file_failed` at 1.

**It means:** the last write of `broker.revocations_file` failed, on a hung or full disk or mount. The
revocation itself is in the store and in force, but the file is behind, so a restart would forget a mark the
file does not hold. `port49 revoke` exits 3 for this.

**Do this:**

1. Fix the disk or mount the file lives on.
2. Run the revoke again. It rewrites the file with every mark in force, and the gauge falls to 0. Only a
   revoke or a lift writes the file, so nothing retries on its own.

After a hung mount returns, the write in flight may finish the catch-up itself. Run the revoke anyway if the
gauge has not fallen.

**Don't:** restart the broker or port49d while it is at 1.
