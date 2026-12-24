---
title: One person or one device cannot log in
description: Read the decision log to find why one person or one device is refused, and what to do.
---

# One person or one device cannot log in

Use this page when one person or one device cannot log in and the rest can. You will find the reason in the decision log and what to do about it.

**You see:** one person, or everyone, fails on one device. The same logins work on other devices.

**Check:**

1. Have the person run [`port49 explain --device <device>`](../reference/commands/port49.md#port49-explain). Look for the grant it names, or the reason none
   applies.
2. [Find the attempt in the decision log](#find-the-attempt), by `device.nas`, or by source address for an `unvalidated`
   record. Look at its [reason](../reference/reason-codes.md).

**Cause and fix:**

| The record says | Cause | Fix |
|---|---|---|
| `no_grants_matched` | No grant of theirs selects this device. | Fix the grant ([change the policy](../operate/policy/put-in-place.md)) or the device's inventory entry ([change a device](../operate/devices/change.md)). |
| `token_not_found`, with `auth.credential_unrecognized: true` | What the person typed is not a port49 token. They typed a directory password or a local account's password. | They log in with [`port49 ssh <device>`](../reference/commands/port49.md#port49-ssh), which supplies the token ([connect to a device](../use/log-in.md#connect-to-a-device)). |
| `token_not_found` or `token_spent` | The token expired, was already used, or was minted for another device ([tokens, receipts and contexts](../start/background/tokens-and-sessions.md)). | The person [mints](../reference/words-we-use.md) a new one with [`port49 token`](../reference/commands/port49.md#port49-token). |
| `unvalidated`, `diagnosis: no_known_key_matches` or `matches_retired` | The device sends with a wrong or retired key. Its connection is reset with no reply. | Find the current key with [`port49 keys show`](../reference/commands/port49.md#port49-keys-show), which you run in your policy repository, then [put it on the device](../operate/keys/device-key.md). |
| `unvalidated`, `diagnosis: unadmitted_source` | The source address is not in the inventory. `unvalidated.source` names it. A device whose address changed looks like this. | Fix the device's address in the inventory. |
| `unvalidated`, `diagnosis: transport_mismatch` | The device reached the listener for the other transport (TCP or TLS). | Point the device at the right port. |
| `unvalidated`, `diagnosis: device_quarantined` or `admission_refused` | port49d is refusing this device on purpose. | See the diagnosis in [reason codes](../reference/reason-codes.md). |

**Don't:**

- Restart port49d or the broker. It does not cure a fault confined to one device.
- Widen the policy to "see if it works".

## Find the attempt in the decision log {#find-the-attempt}

Use the address of the device as port49 saw it, or the person's name. A login is in port49d's log, and a token in the
broker's.

--8<-- "docs/site/_snippets/read-the-log.md"

## A session ended early {#my-session-ended-early}

**You see:** [`port49 ssh`](../reference/commands/port49.md#port49-ssh) exits 255, the agent says the session ended, or a command is denied
`context_stale` or `credential_revoked`.

**Check:** read the person's last records in the decision log. The `refresh` or `revoke` record just before
the denial names the cause.

**Cause and fix:**

| Cause | Fix |
|---|---|
| The session reached [`max_session_age`](../reference/config/policy.md#roles-max_session_age), or a token ran past [`receipt_idle_ttl`](../reference/config/port49d.md#receipt_idle_ttl) or [`receipt_max_age`](../reference/config/port49d.md#receipt_max_age) (`token_spent`). | Expected. The person signs in again. |
| An administrator [revoked](../reference/words-we-use.md) the person ([how revocation works](../start/background/revocation.md)). | Read the `revoke` record: it says who and why. |
| An OIDC back-channel logout ended it. | Expected. The person signs in again. |
| A policy change withdrew their grant, or the directory no longer maps them. | Fix the policy or the directory entry, if it was a mistake. |
| `context_stale`: no directory refresh verified them for [`session.staleness_ceiling`](../reference/config/port49d.md#session-staleness_ceiling) (4 hours by default). [port49_directory_refresh_half_ceiling](../reference/alerts.md#port49_directory_refresh_half_ceiling) pages at half of that. | Restore the directory servers. The person signs in again once a refresh passes. |

**Don't:**

- Lift a revocation before reading its `revoke` record.
- Set `session.staleness_ceiling` to `0s` to quiet `context_stale`. That removes the limit on how old a
  verification may be.

## "The principal was revoked" {#it-says-the-principal-was-revoked-at}

**You see:** [`port49 token`](../reference/commands/port49.md#port49-token) or [`port49 ssh`](../reference/commands/port49.md#port49-ssh) prints `this principal was revoked at <time>; nothing is minted
for it until an operator lifts the revocation (port49 revoke --lift)`. For a certificate revoked at its CA:
`this certificate was revoked at its CA (<origin>) and marked at <time>; nothing is minted for it; request a
new certificate`.

**Check:** run [`port49 revoke --list`](../reference/commands/port49.md#port49-revoke). It shows every revocation mark in force. A mark does not expire, and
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

## `port49 ssh` sends an empty password {#port49-ssh-sends-an-empty-password}

**You see:** [`port49 ssh`](../reference/commands/port49.md#port49-ssh) connects and the login fails as though the password were empty.

**Check:**

Run these on the person's computer:

```sh title="On your workstation"
ls -l $(command -v port49)
getcap $(command -v port49)
```

1. `ls -l`: look for mode `-rwxr-xr-x` and no setgid bit.
2. `getcap`: look for no output.

**Cause and fix:** `ssh` could not run `port49` as its password helper, because the binary is setgid or has
file capabilities. Reinstall it with mode `0755`, owned by root: [Install the client](../use/install-client.md).

**Don't:** work around it with `sshpass` or a password in a script.
