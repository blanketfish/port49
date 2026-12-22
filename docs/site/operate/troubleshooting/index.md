---
title: Troubleshooting
description: Where to start when port49 or a device login is not working.
---

# Troubleshooting

Find what you see, run the check, and do the fix. If nobody can log in, start with
[First checks](#first-checks).

| You see | Go to |
|---|---|
| Every login fails, or devices ask for a local password | [Cannot log in to any device](#i-cannot-log-in-to-any-device) |
| One person cannot log in, or one device fails | [Cannot log in to one device](#i-cannot-log-in-to-one-device) |
| A device refuses its local account | [Break-glass does not work](#break-glass-does-not-work) |
| A login was refused `store_unavailable` | [store_unavailable](store-unavailable.md) |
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
| `/readyz` does not answer | port49d is down or unreachable. Devices get TCP 49 refused, or no answer, and use their local login. With no answer they [wait before each login and command](../../admin/devices/index.md#no-answer), up to 80 seconds for a login on IOS XE. | Start port49d. Use break-glass meanwhile. |
| `/readyz` says `waiting for the store` | The store is failing. port49d answers a token login `ERROR` `store_unavailable` and every command `FAIL` `store_unavailable`. After 5.5 seconds (the default) it closes its listeners, and devices use their local login. | Fix the store: [when the session store is down](../stores.md#when-the-session-store-is-the-one-that-is-down). |
| `/readyz` says etcd `is full`, `reports corruption`, `refuses port49d's writes` or `does not finish port49d's writes` | etcd answers reads and takes no writes. port49d has closed its listeners, and devices use their local login. | Do what the line says: [when etcd takes no writes](../stores.md#etcd-takes-no-writes). If etcd is full, [make room and disarm](../stores.md#etcd-make-room). |
| The start of port49d or the broker says etcd has "a 2 GiB size limit, etcd's default", "uses more than 80% of its size limit", or "more than 80% of etcd's 2 GiB default size limit. This etcd version does not report its own limit" | Nothing is wrong yet, and the start went on. At the limit etcd refuses every write, and then no login by token works. | For the last line, first check `--quota-backend-bytes` on the member. If the database is under 80% of it, do nothing. Otherwise set `quota-backend-bytes` on every member, turn on auto-compaction, then compact and defragment: [if you run your own etcd](../stores.md#your-own-etcd). |
| Logins with a held token work, and `port49 token` fails | The broker is down. No new token can be minted. Open sessions continue. | Start the broker. If that takes long and nobody holds a token, see [Nobody can get a token](#nobody-can-get-a-token). |
| `port49 token` fails because the identity provider or the directory is down | No new token can be minted. Held tokens still work. | Restore the provider or the directory. If that takes long and nobody holds a token, see [Nobody can get a token](#nobody-can-get-a-token). |
| `port49_redemption_restore_unjudged` is firing | port49d cannot read `meta/witness` after a restore, so it refuses every token login until a read answers. | See [the session store was restored](#the-session-store-was-restored-from-a-snapshot). |

The [failure matrix](failure-matrix.md#at-3am) says what each device does in each case.

**Don't:**

- Restart port49d in a loop to "wake it". While the store is down it waits with its listener closed and
  comes back by itself.
- Change the devices' AAA configuration. They already use their local login.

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
| `token_not_found` or `token_spent` | The token expired, was already used, or was minted for another device ([tokens, receipts and contexts](../../concepts/tokens-receipts-contexts.md)). | The person [mints](../../concepts/index.md#glossary) a new one with `port49 token`. |
| `unvalidated`, `diagnosis: no_known_key_matches` or `matches_retired` | The device sends with a wrong or retired key. Its connection is reset with no reply. | Give the device the current key (`port49 keys show`). |
| `unvalidated`, `diagnosis: unadmitted_source` | The source address is not in the inventory. `unvalidated.source` names it. A device whose address changed looks like this. | Fix the device's address in the inventory. |
| `unvalidated`, `diagnosis: transport_mismatch` | The device reached the listener for the other transport (TCP or TLS). | Point the device at the right port. |
| `unvalidated`, `diagnosis: device_quarantined` or `admission_refused` | port49d is refusing this device on purpose. | See the diagnosis in [reason codes](../../reference/reason-codes.md). |

**Don't:**

- Restart port49d or the broker. It does not cure a fault confined to one device.
- Widen the policy to "see if it works".

### A login was refused with store_unavailable {#a-login-was-refused-with-store_unavailable}

A person says port49 could not reach its store in time, or the decision log has a `mint` line with
`reason: store_unavailable`. Read `store_outcome` on that line: [store_unavailable](store-unavailable.md).

### Break-glass does not work {#break-glass-does-not-work}

**You see:** a device refuses its local account.

**Check:** run `curl <port49d-host>:9049/readyz`. A healthy port49d answers a password it does not know with
`FAIL`, and most platforms treat that as final.

**Fix:** the table for your platform, and the three ways in, are on
[A device refuses its local login](break-glass.md).

<a id="nobody-can-get-a-token"></a><a id="no-token-way-in"></a>

**Nobody holds a token and the broker, the directory or the identity provider is down:** a typed password is
no token, so the device refuses the local account too. See
[Nobody can get a token](break-glass.md#nobody-can-get-a-token) and the
[ways in](break-glass.md#no-token-way-in).

**Don't:** stop every port49d of the fleet to reach one device if a cheaper way in works.

### A session ended early {#my-session-ended-early}

**You see:** `port49 ssh` exits 255, the agent says the session ended, or a command is denied
`context_stale` or `credential_revoked`.

**Check:** read the person's last records in the decision log. The `refresh` or `revoke` record just before
the denial names the cause.

**Cause and fix:**

| Cause | Fix |
|---|---|
| The session reached `max_session_age`, or a token ran past `receipt_idle_ttl` or `receipt_max_age` (`token_spent`). | Expected. The person signs in again. |
| An administrator [revoked](../../concepts/index.md#glossary) the person ([how revocation works](../../concepts/revocation.md)). | Read the `revoke` record: it says who and why. |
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

An alert fired. Find its family in [Alerts](alerts.md): each family has a short do and don't, and every
alert links to its section of the [alerts reference](../../reference/alerts.md). A `page` alert means port49
is refusing devices or losing records now. A `ticket` alert costs nothing yet.

For a connection-limit alert, go to [Shedding](log-lines.md#shedding). For a lost directory, go to
[a region loses the directory](../stores.md#a-cut-region-at-3am).

## Log lines {#a-log-line-says}

Find the line port49 wrote in this table. Each entry is on [Log lines](log-lines.md).

| Line | Go to |
|---|---|
| <a id="cached-directory-membership"></a>`serving <principal>'s cached directory membership ...` | [Cached directory membership](log-lines.md#cached-directory-membership) |
| <a id="the-logout-queue-is-full"></a>`the logout queue is full ...` | [The logout queue is full](log-lines.md#the-logout-queue-is-full) |
| <a id="a-logout-did-not-land"></a>`a logout token from <issuer> could not be applied ...` | [A logout did not land](log-lines.md#a-logout-did-not-land) |
| <a id="the-session-store-was-restored-from-a-snapshot"></a>`the session store was restored from a snapshot` | [The session store was restored](log-lines.md#the-session-store-was-restored-from-a-snapshot) |
| <a id="a-token-was-minted-ahead-of-this-hosts-clock"></a>`clock: a token was minted <N> ahead ...` | [A token was minted ahead of this host's clock](log-lines.md#a-token-was-minted-ahead-of-this-hosts-clock) |
| <a id="shedding"></a>`shedding: all <N> TACACS+ connection slots ...` | [Shedding](log-lines.md#shedding) |
| <a id="a-directory-pin-is-not-re-sealed-or-does-not-open"></a>`directory store: <principal>'s pin does not open` | [A saved directory entry does not open](log-lines.md#a-directory-pin-is-not-re-sealed-or-does-not-open) |
| <a id="two-identity-entries-accept-one-token"></a>`two verifiers of <iss> accept it, so neither does ...` | [Two identity entries accept one token](log-lines.md#two-identity-entries-accept-one-token) |
| <a id="a-secrets-directory-is-writable"></a>`<path> is mode <mode>, writable by others than its owner` | [A secret's directory is writable](log-lines.md#a-secrets-directory-is-writable) |
| <a id="a-directory-outage-past-24-hours"></a>`identity_unmapped` or `no_grants_matched` after a long directory outage | [A directory outage past 24 hours](log-lines.md#a-directory-outage-past-24-hours) |
| <a id="revocations-file-failed"></a>`port49_revocations_file_failed` at 1 | [Revocations file failed](log-lines.md#revocations-file-failed) |
