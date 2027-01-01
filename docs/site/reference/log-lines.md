---
title: Log lines
description: What the lines port49 writes to its log mean, and what to do about each.
---

# Log lines {#a-log-line-says}

Find the line you see, read what it means and do what it says ([where to read the log](../troubleshoot/index.md#read-the-log)). `<…>` stands for
the part that changes. Rare cases and the full lines are in the [complete entries](../agents/reference/log-lines.md), under the same
anchor.

| Line | Go to |
|---|---|
| `shedding: all <N> TACACS+ connection slots ...` | [Shedding](#shedding) |
| `shedding: all <N> places for connections from addresses that are not in the inventory ...` | [Shedding](#shedding-unlisted) |
| `shedding: <N> connection(s) from addresses that are not in the inventory were reset without a record ...` | [Shedding](#shedding-unlisted) |
| `clock: a token was minted <N> ahead ...` | [A token was minted ahead of this host's clock](#a-token-was-minted-ahead-of-this-hosts-clock) |
| `<path> is mode <mode>, writable by others than its owner` | [A secret's directory is writable](#a-secrets-directory-is-writable) |
| `the session store was restored from a snapshot` | [The session store was restored](#the-session-store-was-restored-from-a-snapshot) |
| `serving <principal>'s cached directory membership ...` | [Cached directory membership](#cached-directory-membership) |
| `directory store: <principal>'s pin does not open` | [A saved directory entry does not open](#a-directory-pin-is-not-re-sealed-or-does-not-open) |
| `this token matches two of the configured identity sources ...` | [Two identity entries accept one token](#two-identity-entries-accept-one-token) |
| `a logout token from <issuer> could not be applied ...` | [A logout did not land](#a-logout-did-not-land) |
| `the logout queue is full ...` | [The logout queue is full](#the-logout-queue-is-full) |
| `identity_unmapped` or `no_grants_matched` after a long directory outage | [A directory outage past 24 hours](#a-directory-outage-past-24-hours) |
| `port49_revocations_file_failed` at 1 | [Revocations file failed](#revocations-file-failed) |
| `this port49 doesn't know what the revocation <key> ends ...` | [A revocation of an unknown kind](#a-revocation-of-an-unknown-kind) |

## Shedding {#shedding}

**You see:** `shedding: all <N> TACACS+ connection slots (limits.max_connections) are in use`

**It means:** port49d has as many connections as it can take. It closes each new one at once, so the device tries its next TACACS+
server right away, or its local accounts if it has no other server.

**Do this:** if a few addresses or networks hold the connections, block them in the firewall: a bigger limit doesn't help against a flood. If the
load is your devices, raise [`limits.max_connections`](config/port49d.md#limits-max_connections), or add another port49d.

**Don't:** restart port49d. That closes every connection and leaves the limit as it is.

### What happens at the connection limit

- The limit counts the connections of both listeners, TCP and TLS. If you don't set it, port49d works it out from its open-file limit.
- Each closed connection adds one to `port49_connections_shed_total{reason="global_cap"}`.
- [port49_connections_near_cap](alerts.md#port49_connections_near_cap) warns you at 80% of the limit.
  [port49_global_cap_shedding](alerts.md#port49_global_cap_shedding) fires when connections are closed.

### Connections from addresses that are not in the inventory {#shedding-unlisted}

**You see:** `shedding: all <N> places for connections from addresses that are not in the inventory are in use`

**It means:** addresses that aren't in your inventory hold all the places port49d keeps for them: a sixteenth of the connection limit, at least 32 (fewer when a limit you set leaves the open-file limit no room).
It resets each new connection from such an address. Devices in the inventory are not affected. The line names the address that holds most places.

**Do this:** if a new device is among them, read its address on the device and [put it in the inventory](../troubleshoot/one-login-fails.md#find-the-attempt).
If the addresses aren't your devices, block them in the firewall: only your devices need ports 49 and 300.

**You see:** `shedding: <N> connection(s) from addresses that are not in the inventory were reset without a record`

**It means:** port49d keeps a record and a back-off for at most 16384 addresses that are not in the inventory, and 256 in one IPv6 /64, for as long as `limits.malformed_window` says (10 minutes unless you changed it).
It resets the next ones without a record. Devices in the inventory are not affected. A new device that isn't in the inventory yet may be among them.

**Do this:** read the device's address on the device itself, and put it in the inventory ([how](../troubleshoot/one-login-fails.md#find-the-attempt)).
If the addresses aren't yours, block them in the firewall.

Each reset adds one to `port49_connection_events_total{event="unadmitted_shed"}`. On port 49 it writes no record, so a health check that only connects stays quiet. On the TLS port an address that is not in the inventory gets a record and a strike as soon as it connects.

## A token was minted ahead of this host's clock {#a-token-was-minted-ahead-of-this-hosts-clock}

**You see:** `clock: a token was minted <N> ahead of this host's clock`

**It means:** the broker's clock is ahead of port49d's by that much. Its tokens live that much longer. The alert
[port49_token_clock_skew](alerts.md#port49_token_clock_skew) fires on it.

**Do this:**

1. Run NTP on every broker server and every port49d server ([Requirements](requirements.md#clocks)).
2. Check each with `chronyc tracking` or `timedatectl`.

**Don't:** make [`token_ttl`](config/policy.md#subjects-token_ttl) longer. The clocks stay wrong, and an unused token can be stolen for
longer.

!!! note "A broker that is behind gives no warning"
    Its tokens expire too early. If logins fail with `token_not_found` right after people get their token, compare the clocks.

## A secret's directory is writable {#a-secrets-directory-is-writable}

**You see:** `<path> is mode <mode>, writable by others than its owner`

**It means:** someone other than the owner could replace a key or secret, so port49 refuses to read it. The path in the line is the
file, or a folder above it ([the rule](../install/secret-managers.md#the-secret-file-rule)).

**Do this:**

1. On the server, take away that right from the path in the line, for example `chmod go-w /etc/port49`.
2. Restart the program that refused.

**Don't:** change the mode of the secret file when the line names a folder. That doesn't help.

## The session store was restored from a snapshot {#the-session-store-was-restored-from-a-snapshot}

**You see:** `the session store was restored from a snapshot`

**It means:** etcd is back at an earlier moment.

- Tokens from before the restore are refused once with `token_spent`. People get a new one with
  [`port49 token`](commands/port49.md#port49-token).
- Revocations made after the snapshot may be gone.

**Do this:** follow [Restore](../operate/servers/restore.md), from the revocations step.

**Don't:**

- Think that a revoked person is still revoked, until you have made the revocations again.
- Restart port49d or undo a revocation before the steps say so.

Other signs of a restore:

| You see | Do this |
|---|---|
| [port49_store_restore_detected](alerts.md#port49_store_restore_detected) | The steps above. |
| `every unspent token is purged and must be minted again` | Nothing. People get a new token. |
| `revocation(s) in broker.state_dir/marks.json were missing from the store ... and are put back` | The broker repaired them. Undo again those that you had undone before the restore. |
| `broker.state_dir had no marks.json at this start` | This broker put nothing back. If no broker has its copy, make every revocation since the snapshot again. |
| `port49 token` fails with `store_unavailable`, and [port49_broker_minting_paused](alerts.md#port49_broker_minting_paused) fires | The broker is deleting old tokens. Wait a minute. If it goes on, read the brokers' logs for the error. |
| `reading meta/witness, to tell whether the store was restored`, and [port49_redemption_restore_unjudged](alerts.md#port49_redemption_restore_unjudged) fires | port49d refuses every token login. Fix etcd, or port49d's right to read `meta/witness`. Don't delete `restore.json`. |

!!! warning "In the last case, break-glass may not work for about a minute"
    Cisco IOS XE, and Junos with only `tacplus` in its authentication order, refuse local accounts as long as port49d answers with an error. Within about a minute
    port49d closes its port, and they work.

## Cached directory membership {#cached-directory-membership}

**You see:** `serving <principal>'s cached directory membership (its pin as this region last read it)`

**It means:** this region can't reach the store that all regions share. port49 uses the last copy it has of the person's groups.

**Do this:** bring that store back ([port49_store_directory_unreachable](alerts.md#port49_store_directory_unreachable)).
[`port49d store-status`](commands/port49d.md#port49d-store-status) shows which store is down. The rest repairs itself.

**Don't:** run [`port49 directory forget`](commands/port49.md#port49-directory-forget) in this region. It is refused. Run it in a region that reaches
the store.

## A saved directory entry does not open {#a-directory-pin-is-not-re-sealed-or-does-not-open}

**You see:** `directory store: <principal>'s pin does not open`

**It means:** port49 remembers which directory entry belongs to each person, and encrypts that. It can't decrypt it for this person, so
they can't sign in or get a token. The alert [port49_directory_entries_unreadable](alerts.md#port49_directory_entries_unreadable) fires.

**Do this:**

| The line says | Fix |
|---|---|
| The key is unknown | Put the old key back as [`encryption.previous`](config/port49d.md#encryption-previous-id) and restart the broker. |
| The key is unknown, and you no longer have it | Run [`port49 directory forget <principal>`](commands/port49.md#port49-directory-forget). Then make sure that it is the same person who signs in next: port49 ties the name to that entry. |
| The record does not match its seal | Somebody changed it outside port49. Find out who. Then run `port49 directory forget <principal>`, and check the person as above. |

You need the `forget_principal` right, and your own entry must open.

**Don't:** remove `encryption.previous` while `port49_directory_entries_under_previous_key` is above 0
([Replace the encryption key](../operate/keys/encryption-key.md#the-encryption-key)).

## Two identity entries accept one token {#two-identity-entries-accept-one-token}

**You see:** `this token matches two of the configured identity sources for <iss>, so port49 can't tell which one issued it and accepts neither. Check that no two sources share an issuer and audience`

**It means:** two entries in the broker's config fit this person's or script's sign-in. port49 doesn't guess, so it refuses with the reason
`invalid`.

**Do this:**

1. In the broker's config, look in [`broker.identity`](config/port49d.md#broker-identity-humans-type) for the `humans` and `workloads` entries with
   this issuer.
2. Make the one that should not fit narrower. Often it is a `workloads` entry with too many clients, or two entries with the same audience.
3. Restart the broker, and try again.

**Don't:** make an entry wider to get the login through.

## A logout did not land {#a-logout-did-not-land}

**You see:** `a logout token from <issuer> could not be applied: the store did not answer; answered 503 so the provider may retry`

**It means:** your identity provider reported that someone logged out, and the broker could not save it because etcd was down. The provider
may try again. If it doesn't, the person's open sessions go on.

**Do this:** look in the [decision log](decision-log.md) for a `revoke` record for this person, with the origin `backchannel_logout`, just before the
line. You need the `revoke_others` and `undo_revocations` rights ([Someone left the company or lost a laptop](../operate/people/revoke.md)).

| Record | Steps |
|---|---|
| There is one | 1. Run [`port49 revoke --principal <principal>`](commands/port49.md#port49-revoke).<br>2. Run `port49 revoke --undo --principal <principal>`.<br>3. Check with `port49 revoke --list` that it is gone. |
| There is none | 1. Run `port49 revoke --principal <principal>`.<br>2. Undo it only **after the time in the line**. |

If the line offers a command with `--sid`, use that one. It ends one session, and there is nothing to undo.

**Don't:** undo the second kind early. The person's old sign-in could then still get tokens.

## The logout queue is full {#the-logout-queue-is-full}

**You see:** `the logout queue is full; a pass over the whole logout set follows`

**It means:** many logouts came from another region at once. None is lost.

**Do this:** nothing. If `port49_broker_logouts_queue_full_total` keeps rising, look for an alert about a store.

**Don't:** restart the broker. It is still working through the logouts.

## A directory outage past 24 hours {#a-directory-outage-past-24-hours}

**You see:** `identity_unmapped` for people who had open sessions, or `no_grants_matched` if
[`broker.directory.grace`](config/port49d.md#broker-directory-grace) is under 24 hours. It comes after a broker restart or a policy change.

**It means:** port49 keeps a person's groups for 24 hours after it last asked the directory. After that, a broker restart or a policy change
ends the sessions of everyone from the directory.

**Do this:** bring the directory back. Then people sign in again.

**Don't:**

- Restart a broker or change the policy when the directory has been down for nearly 24 hours.
- Raise [`session.stale_after`](config/port49d.md#session-stale_after). It doesn't help here.

## Revocations file failed {#revocations-file-failed}

**You see:** `port49_revocations_file_failed` at 1.

**It means:** the broker could not write [`broker.revocations_file`](config/port49d.md#broker-revocations_file). The disk is full or hangs. The
revocation works now, but a restart would forget it.

**Do this:**

1. Fix the disk.
2. Run the same [`port49 revoke`](commands/port49.md#port49-revoke) again. It writes the whole file, and the metric goes back to 0. Nothing does this
   by itself.

**Don't:** restart the broker or port49d while the metric is 1.

## A revocation of an unknown kind {#a-revocation-of-an-unknown-kind}

**You see:** `this port49 doesn't know what the revocation <key> ends (its kind is <kind>), so it does not act on it`, or `unknown kind` in
[`port49 revoke --list`](commands/port49.md#port49-revoke).

**It means:** another version of port49 wrote that revocation. This port49 does not act on it, so the person or certificate it was meant for still has access. [port49_revocations_unknown_kind](alerts.md#port49_revocations_unknown_kind) fires.

**Do this:** if a newer port49 wrote it, upgrade this one. Otherwise run [`port49 revoke`](commands/port49.md#port49-revoke) again for the same person or certificate, then remove the entry: run `port49 revoke --undo --unknown-kind KIND --unknown-key KEY` with the kind and key that `port49 revoke --list` prints for it (the log line has the command written out). The alert ends when no entry is left. If the log line or `port49 revoke --list` says the entry's name can't be typed (it holds a line break or another control character), remove the entry in etcd by hand, after you ended the access again with `port49 revoke`. On a host with etcdctl and the broker's etcd client certificate, list the keys with `etcdctl get --prefix /port49/v1/rv/ --keys-only`. Use your [`prefix`](config/port49d.md#stores-directory-etcd-prefix) in place of `/port49/` (the directory store's, if you keep two stores). Find the one key whose kind and key match the entry (a line break is `%0A`, a space `%20`, a slash `%2F`; most names stand there as they are), then delete that one key with `etcdctl del KEY`.
