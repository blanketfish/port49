---
title: "Log lines: every case"
search:
  boost: 0.3
description: What the lines port49 writes to its log mean, and what to do about each.
---

# Log lines: every case {#a-log-line-says}

The complete entries of [Log lines](../../reference/log-lines.md), under the same anchors.

Find the line port49 wrote, read what it means, and do what the entry says. [Where to read the log](../../troubleshoot/index.md#read-the-log). Each **You see** is the line as
port49 writes it, with `<…>` for the part that varies.

| Line | Go to |
|---|---|
| `serving <principal>'s cached directory membership ...` | [Cached directory membership](#cached-directory-membership) |
| `the logout queue is full ...` | [The logout queue is full](#the-logout-queue-is-full) |
| `a logout token from <issuer> could not be applied ...` | [A logout did not land](#a-logout-did-not-land) |
| `the session store was restored from a snapshot` | [The session store was restored](#the-session-store-was-restored-from-a-snapshot) |
| `clock: a token was minted <N> ahead ...` | [A token was minted ahead of this host's clock](#a-token-was-minted-ahead-of-this-hosts-clock) |
| `shedding: all <N> TACACS+ connection slots ...` | [Shedding](#shedding) |
| `shedding: all <N> places for connections from addresses that are not in the inventory ...` | [Shedding](#shedding-unlisted) |
| `shedding: <N> connection(s) from addresses that are not in the inventory were reset without a record ...` | [Shedding](#shedding-unlisted) |
| `directory store: <principal>'s pin does not open` | [A saved directory entry does not open](#a-directory-pin-is-not-re-sealed-or-does-not-open) |
| `this token matches two of the configured identity sources for <iss>, so port49 can't tell which one issued it and accepts neither. Check that no two sources share an issuer and audience` | [Two identity entries accept one token](#two-identity-entries-accept-one-token) |
| `<path> is mode <mode>, writable by others than its owner` | [A secret's directory is writable](#a-secrets-directory-is-writable) |
| `identity_unmapped` or `no_grants_matched` after a long directory outage | [A directory outage past 24 hours](#a-directory-outage-past-24-hours) |
| `port49_revocations_file_failed` at 1 | [Revocations file failed](#revocations-file-failed) |
| `this port49 doesn't know what the revocation <key> ends ...` | [A revocation of an unknown kind](#a-revocation-of-an-unknown-kind) |

## Cached directory membership {#cached-directory-membership}

**You see:** `serving <principal>'s cached directory membership (its pin as this region last read it)`

**It means:** this region cannot reach the directory store, so port49 answered for that principal from the
copy it last read. A forget made in another region has not arrived here yet.

**Do this:**

1. Restore the link to the directory store. [`port49d store-status`](commands/port49d.md#port49d-store-status) shows which store is down, and
   [port49_store_directory_unreachable](alerts.md#port49_store_directory_unreachable) fires.
2. Nothing else. When the link comes back, the forget reaches the region by itself
   ([stores](../../operate/people/recreated-directory-entry.md)).

**Don't:**

- Run [`port49 directory forget`](commands/port49.md#port49-directory-forget) in the region that cannot reach the directory. It is refused there. Run it
  from a region that reaches the directory.
- Size the outage by counting these lines.

??? info "The full line"
    The line begins `directory store: not answering:` and ends `a forget made elsewhere reaches this region
    when the directory answers`. It is said once per principal per 10 minutes, so on a fleet past 65,536
    principals it can repeat.

## The logout queue is full {#the-logout-queue-is-full}

**You see:** `the logout queue is full; a pass over the whole logout set follows`

**It means:** the broker received more back-channel logouts from another region than its queue holds. None is
lost: a pass over the whole set delivers them. `port49_broker_logouts_queue_full_total` counts each logout
that found the queue full.

**Do this:** nothing at once. If the counter keeps rising, the broker is behind. Look for a store alert.

**Don't:** restart the broker to empty the queue. The pass is what delivers the logouts.

## A logout did not land {#a-logout-did-not-land}

**You see:** `a logout token from <issuer> could not be applied: the store did not answer; answered 503 so the provider may retry`

**It means:** an identity provider's back-channel logout reached the broker while its store was down. The
broker answered 503 so the provider may retry, and the provider's event log shows the 503. If the provider
does not retry, the line ends with the commands to run, in one of two forms.

**Do this:** both forms run through your agent and need the `revoke_others` and `undo_revocations` rights
([Someone left the company or lost a laptop](../../operate/people/revoke.md)).

| Form | How you tell | Steps |
|---|---|---|
| 1 | The decision log has a `revoke` record with origin `backchannel_logout` for the principal just before the line. The logout wrote its record and a later step failed. | 1. [`port49 revoke --principal <principal>`](commands/port49.md#port49-revoke) ends its contexts. 2. `port49 revoke --undo --principal <principal>`. 3. `port49 revoke --list` shows no mark for it. |
| 2 | No such record. Nothing was written, so nothing refuses the held ID token or issued certificate. | 1. `port49 revoke --principal <principal>`. 2. Undo it only after the time the line prints, when that token or certificate has expired. |

For a token that names only a `sid`, the line first offers `port49 revoke --sid <sid> --sid-issuer <issuer>`.
That ends the one session and leaves no mark to undo.

**Don't:** undo a Form 2 revocation early. The held token can mint again.

## The session store was restored from a snapshot {#the-session-store-was-restored-from-a-snapshot}

**You see:** `the session store was restored from a snapshot`

**It means:** port49d compared its record of the store (`meta/witness`) with the store and found that the store went back to an earlier moment. The full line
names the floor revision.

- Tokens minted before the restore are refused `token_spent` once, and users mint again.
- Revocations and undos made after the snapshot are lost.

**Do this:** follow [backup and restore](../../operate/servers/restore.md), from the revocations step. Users run
[`port49 token`](commands/port49.md#port49-token) again.

**Don't:**

- Restart port49d to clear the line, or undo anything, before the runbook says to.
- Assume a revoked person is still revoked until the revocations are re-issued.

Other signs of a restore. Each row is one case:

| You see | It means | Do this |
|---|---|---|
| Alert [port49_store_restore_detected](alerts.md#port49_store_restore_detected), or the metric `port49_store_restore_detected_timestamp_seconds` above 0 | The same event, as a metric. | Follow the steps, as above. |
| A login fails and `port49_redemption_restored_refused_total` rises | The token is from before the restore. | The user runs [`port49 token`](commands/port49.md#port49-token). |
| A broker says `every unspent token is purged and must be minted again` | The broker purged the tokens. | Nothing. Every user mints again. |
| A broker says `revocation(s) in broker.state_dir/marks.json were missing from the store ... and are put back` | The broker put back revocations from its own copy. | Undo again, with `port49 revoke --undo`, any that were undone on purpose before the snapshot. |
| A broker says `broker.state_dir had no marks.json at this start` | The broker put back nothing. | If no broker's `state_dir` survived, re-issue every revocation made since the snapshot (step 4 of the steps). |
| `port49_broker_minting_paused` is 1, and `port49 token` fails with `store_unavailable` | A broker owes the purge and mints nothing until it is done. | Wait. If it stays at 1 for more than a minute ([alert](alerts.md#port49_broker_minting_paused)), check that exactly one broker holds the region's records (`port49_store_upkeep_held` summed over the brokers is 1). Read its stderr for a purge that failed. The next broker to take over tries the purge again. |
| `port49_redemption_restore_unjudged` is 1, and port49d says `reading meta/witness, to tell whether the store was restored` | port49d cannot read its record of the store, so it refuses every token login. [The alert](alerts.md#port49_redemption_restore_unjudged) pages after 2 minutes. | Fix the store, or the right of port49d's role to read `meta/witness`. Do not delete `restore.json` to clear it. |

!!! warning "Break-glass while port49d cannot tell whether the store was restored"
    While port49d cannot read `meta/witness`, a device that treats port49d's problem report as final (IOS XE, and
    Junos under `tacplus` alone) refuses break-glass until the read answers or port49d closes its listeners:
    after about 5.5 seconds when the store is down, and after about a minute when its role may not read the record.

## A token was minted ahead of this host's clock {#a-token-was-minted-ahead-of-this-hosts-clock}

**You see:** `clock: a token was minted <N> ahead of this host's clock`, at most once every ten minutes, and
`port49_token_minted_ahead_total` rising. The ticket
[port49_token_clock_skew](alerts.md#port49_token_clock_skew) fires on it.

**It means:** the broker that minted the token has a clock `N` ahead of this port49d's, so its tokens live
`N` longer here.

**Do this:**

1. Put every broker host and every port49d host on NTP.
2. Check with `chronyc tracking` or `timedatectl` on each host. Look for clocks that agree to well under the
   smallest [`token_ttl`](config/policy.md#subjects-token_ttl).
3. Alert on the hosts' own NTP sync, since port49 cannot see a broker that is behind
   ([Requirements](requirements.md#clocks)).

**Don't:** lengthen `token_ttl` to cover the skew. It gives an unused token longer to be replayed, and leaves
the clocks wrong for everything else.

!!! note "A broker behind shows no warning"
    A broker `N` behind shortens each token. Past a `token_ttl`, its tokens are dead on arrival, and every
    login with one fails `token_not_found` with no other sign. If logins from one broker fail
    `token_not_found` right after minting, compare the clocks first.

## Shedding {#shedding}

**You see:** `shedding: all <N> TACACS+ connection slots (limits.max_connections) are in use`

**It means:** port49d's connection limit is full. Each new connection is reset as it arrives, so the device
tries its next server. While it lasts, port49d says once a minute
`still shedding: <N> connections reset at Accept in the last minute; <N> of <N> slots in use`.

**Do this:** if a few addresses or networks hold the connections, block them in the firewall: a bigger limit doesn't help against a flood. If the load
is your devices, raise [`limits.max_connections`](config/port49d.md#limits-max_connections) or add replicas ([monitoring](#what-happens-at-the-connection-limit)).
The alerts are under [Connections](alerts.md#connections).

**Don't:** treat it as an outage. Devices are sent to their next server on purpose.

### Connections from addresses that are not in the inventory {#shedding-unlisted}

**You see:** `shedding: all <N> places for connections from addresses that are not in the inventory are in use`

Then, once a minute: `still shedding: <N> connections from addresses that are not in the inventory were reset at Accept in the last minute; the busiest address holds <N> of <N> places: <address>`.

**It means:** addresses the inventory does not admit hold every place of a pool of their own, a sixteenth of the cap and at least 32 (`server.StrangerSlots`; as few as 8 when an explicit cap leaves no room),
taken in place of the shared pool. A new connection from such an address is reset at Accept. Devices in the inventory are not affected. On port 49 it writes no
record and is no strike, so a check that only connects stays quiet; on the TLS port such an address gets a record and a strike first. It counts in `port49_connection_events_total{event="unadmitted_shed"}`.

**Do this:** if a new device is among them, read its address on the device and put it in the inventory. If the addresses are not devices, block
them in the firewall: only the devices need ports 49 and 300.

**You see:** `shedding: <N> connection(s) from addresses that are not in the inventory were reset without a record`

**It means:** the table of strikes for addresses the inventory does not name is full: 16384 addresses, or 256 in one IPv6 /64, each kept for
`limits.malformed_window`. A new address that does not fit is reset at Accept with no record and no strike, and counts in `unadmitted_shed`. A full
table is swept by time when an address does not fit, at most every 10 s. Listed devices, refused ones included, are not affected. The line is said when it
begins and then once a minute, with the number since.

**Do this:** a new device's address can be read on the device itself and put in the inventory, which takes it out of this group at once. If the
addresses are not devices, block them in the firewall.

## A saved directory entry does not open {#a-directory-pin-is-not-re-sealed-or-does-not-open}

**You see:** `directory store: <principal>'s pin does not open` and the alert
[port49_directory_entries_unreadable](alerts.md#port49_directory_entries_unreadable), on the one
broker that owns the store's records for its region (`port49_store_upkeep_held` 1).

**It means:** port49 ties each principal to the directory entry it first saw (its "pin"). It stores that
entry encrypted under the `encryption:` key. The broker could not open the stored entry for this principal.
Sign-in, mint and refresh fail for that principal.

**Do this:**

| The line says | Fix |
|---|---|
| An unknown key (`ErrUnknownKey`) | A key was retired while it still encrypted the pin. Put the retired key back as `previous` and restart. This deletes nothing, and the next pass re-encrypts the pin. |
| The record does not match its seal | It was changed outside port49, and no key helps. Run [`port49 directory forget <principal>`](commands/port49.md#port49-directory-forget). |
| The key is gone | Run `port49 directory forget <principal>`. The person's next sign-in pins them again. Confirm that the person who signs in is the same person ([Stores](../stores.md)). |

Any admin with `forget_principal` whose own pin opens can run `forget`. There is no offline forget on
`port49-broker`.

**Don't:** remove `encryption.previous` while `port49_directory_entries_under_previous_key` is above 0
([Rotate the encryption key](../../operate/keys/encryption-key.md#the-encryption-key)).

??? info "How the re-seal pass works"
    From the code (we haven't tested it), sessions already open are denied `context_stale` once
    [`session.stale_after`](config/port49d.md#session-stale_after) has passed. Each pass tries the pin again, so
    `port49_crypt_open_failures_total{record="membership"}` rises at least once per pass for each such pin. The
    pass never deletes or rewrites it. It says the line once an hour for at most 20 principals a pass
    (the first 20 in sorted order). The count's line says how many more are not named.

    Other lines of the same pass, each once an hour, with no gauge change:

    - `directory store: the re-seal sealed N pins under the current key; M are left under encryption.previous`:
      expected during step 2 of a rotation. No action.
    - `directory store: the re-seal of pins stopped: <error>; the next pass starts again`: the directory store
      stopped answering or refused the broker's identity.
    - `directory store: <principal>'s pin could not be written under the current key (...)`: that pin is
      counted in `port49_directory_entries_under_previous_key`, and the pass goes on.
    - `directory store: the re-seal of pins ran out of its <budget> budget after sealing N pins (M did not open); the next pass goes on from there`.

## Two identity entries accept one token {#two-identity-entries-accept-one-token}

**You see:** `this token matches two of the configured identity sources for <iss>, so port49 can't tell which one issued it and accepts neither. Check that no two sources share an issuer and audience`, and the person or workload is
refused with reason `invalid`.

**It means:** two of your identity entries for the same provider (`<iss>`) both accept this token. port49
refuses rather than guess whether it belongs to a person or to a workload. Only a configuration mistake causes
it.

**Do this:**

1. On the broker host, open `broker.identity` in the broker's config. Find the `humans` and `workloads`
   entries that name this provider.
2. Tighten the one that should not match the token. It is usually a `workloads` entry whose client list is
   too broad, or two entries that share an audience.
3. Apply the change (the [reference](config/port49d.md) says which settings need a restart),
   then have the person or workload try again. Look for the line to stop.

**Don't:** widen either entry to make the login pass.

## A secret's directory is writable {#a-secrets-directory-is-writable}

**You see:** `<path> is mode <mode>, writable by others than its owner`, for example
`the directory /etc/port49 is mode drwxrwxr-x, writable by others than its owner`.

**It means:** port49 refuses to read a key or secret file when the file, or any directory above it, can be
written by a group or by other users, because they could replace the file
([the secret-file rule](../../install/secret-managers.md#the-secret-file-rule)). The line names the path.

**Do this:**

1. On the server, remove the extra write bit from the path the line names, for example
   `chmod go-w /etc/port49`.
2. Restart the process that refused. It re-reads the file at start.
3. Look for the refusal to be gone from its log.

**Don't:** loosen the file's own mode to get past it. The check is about who can replace the file.

## A directory outage past 24 hours {#a-directory-outage-past-24-hours}

**You see:** `identity_unmapped` (or `no_grants_matched`, if [`broker.directory.grace`](config/port49d.md#broker-directory-grace) is shorter than 24 hours)
for people who held sessions, right after a broker restart or a policy reload, during or just after a long
directory outage.

**It means:** a person's directory membership is stored for 24 hours from its last check
(`broker.directory.grace` cannot exceed 24 hours), and nothing renews it during an outage. Past 24 hours, a
broker restart or any policy reload finds no membership and ends every directory session, whatever
[`session.stale_after`](config/port49d.md#session-stale_after) is, including `0s`. Before 24 hours, `session.stale_after` decides how long they go on.

**Do this:** bring the directory back before 24 hours. Once it is back, people sign in again.

**Don't:**

- Restart a broker or edit the policy during a directory outage that is approaching 24 hours.
- Raise `stale_after`. It does not help.

## Revocations file failed {#revocations-file-failed}

**You see:** `port49_revocations_file_failed` at 1.

**It means:** the last write of [`broker.revocations_file`](config/port49d.md#broker-revocations_file) failed, on a hung or full disk or mount. The
revocation itself is in the store and in force, but the file is behind, so a restart would forget a mark the
file does not hold. [`port49 revoke`](commands/port49.md#port49-revoke) exits 3 for this.

**Do this:**

1. Fix the disk or mount the file lives on.
2. Run the revoke again. It rewrites the file with every mark in force, and the gauge falls to 0. Only a
   revoke or an undo writes the file, so nothing retries on its own.

After a hung mount returns, the write in flight may finish the catch-up itself. Run the revoke anyway if the
gauge has not fallen.

**Don't:** restart the broker or port49d while it is at 1.

## A revocation of an unknown kind {#a-revocation-of-an-unknown-kind}

**You see:** `this port49 doesn't know what the revocation <key> ends (its kind is <kind>), so it does not act on it`, or `unknown kind` in
[`port49 revoke --list`](commands/port49.md#port49-revoke).

**It means:** another version of port49 wrote that revocation. This port49 does not act on it, so the person or certificate it was meant for still has access. [port49_revocations_unknown_kind](alerts.md#port49_revocations_unknown_kind) fires.

**Do this:** if a newer port49 wrote it, upgrade this one. Otherwise run [`port49 revoke`](commands/port49.md#port49-revoke) again for the same person or certificate, then remove the entry: run `port49 revoke --undo --unknown-kind KIND --unknown-key KEY` with the kind and key that `port49 revoke --list` prints for it (the log line has the command written out). The alert ends when no entry is left. If the log line or `port49 revoke --list` says the entry's name can't be typed (it holds a line break or another control character), remove the entry in etcd by hand, after you ended the access again with `port49 revoke`. On a host with etcdctl and the broker's etcd client certificate, list the keys with `etcdctl get --prefix /port49/v1/rv/ --keys-only`. Use your [`prefix`](config/port49d.md#stores-directory-etcd-prefix) in place of `/port49/` (the directory store's, if you keep two stores). Find the one key whose kind and key match the entry (a line break is `%0A`, a space `%20`, a slash `%2F`; most names stand there as they are), then delete that one key with `etcdctl del KEY`.

## What happens at the connection limit

This page explains what port49d does when it has no free connection slot. It has no steps. The two alerts that watch it say what to do.

port49d holds two pools of connection slots across both TACACS+ listeners: [`limits.max_connections`](config/port49d.md#limits-max_connections) for devices in the inventory, and a smaller one of its own for other addresses (a sixteenth of it, at least 32). When the limit is unset, port49d sizes both from the open-file limit at start. When the first pool is full:

1. A new connection is reset at once, so the device moves to its next server now instead of waiting out its own timeout. What the log says is in [Log lines](#shedding).
2. Each reset adds one to `port49_connections_shed_total{reason="global_cap"}`.
3. A device with no server left falls to local authentication.

Two alerts watch it:

- The ticket [port49_connections_near_cap](alerts.md#port49_connections_near_cap) fires when a port49d holds more than 80% of `port49_connections_max` open for ten minutes. Raise `limits.max_connections` or add replicas.
- The page [port49_global_cap_shedding](alerts.md#port49_global_cap_shedding) fires when any connection was reset at the cap in the last 5 minutes.

The per-source limits are checked first. They count in `port49_connection_events_total`, not here.
