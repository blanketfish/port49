---
title: A policy edit that gives many devices another key
description: What port49d does when a policy edit would give more than three devices another shared key, and how to allow it or undo it.
---

# A policy edit that gives many devices another key {#changed-keys}

Use this page when port49d refuses a policy because it would give more than 3 devices another shared key. Their logins would
fail until you change the devices. At the end you have either undone the edit or allowed it on purpose.

The limit is [`inventory.max_connection_changes`](../../reference/config/port49d.md#inventory-max_connection_changes). Logins
go on with the previous policy, and [port49_policy_file_refused](../../reference/alerts.md#port49_policy_file_refused) fires.

## What to do

- **Nobody planned the new keys:** undo the edit of `key_groups:`.
- **It is planned:** add [the `acknowledge:` entry](review.md#many-devices-get-another-shared-key) that the log prints,
  in the same edit.

## While port49d refuses the policy

- **Access that the policy takes away still ends,** because port49-broker applies the policy on its own. On Junos, an open
  session keeps its rights until logout, as with every policy edit.
- **Sessions on a device that the policy quarantines keep their old rights.** port49d names these devices in its log. End the
  sessions with [`port49 revoke --principal`](../../reference/commands.md#port49-revoke).
- **A stolen device that you try to keep out with a policy edit stays in.** Take it out of the inventory instead. port49d
  still takes that.
- **In a trial, where port49d runs its own broker, everything waits.** If it's urgent, use `port49 revoke --principal`.

## Undoing a change

Undoing is free for 24 hours. If the new keys were wrong, put the old policy back. port49d takes it without an entry, also
after a restart. The same goes for an `inventory_file`.

port49d logs the devices, and if there are more than 3,
[port49_connection_changes_unconfirmed](../../reference/alerts.md#port49_connection_changes_unconfirmed) fires.

- If someone undid a planned change by mistake, devices that already have the new key refuse their logins. Put the newer
  policy back. The log shows the entry it needs.
- A port49d that started for the first time after the wrong edit remembers no earlier key and refuses the undo. Add the
  entry that its log prints. The others take the same policy.

## After a restart

port49d goes on with the previous policy if the file on disk is still exactly the one it refused. It logs which policy it
uses and why. Any change to the file makes it a new one.

A start refuses no new file. If port49d starts with a new policy or inventory that gives many devices another key, it takes
it, logs the devices, and the same alert fires. A port49d that starts for the first time has nothing to compare with and says
nothing about keys.
