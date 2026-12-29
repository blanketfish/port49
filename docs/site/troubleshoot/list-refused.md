---
title: port49d refuses a list or a policy
description: What to do when port49d or the broker goes on with the old device list or policy, because the new one changes or removes too many devices.
---

# port49d refuses a list or a policy

port49d and the broker go on with the old one, and logins go on. The [log](index.md#read-the-log) says why:

| The log says | Go to |
|---|---|
| `more than inventory.max_connection_changes`, and it names an inventory | [It refuses a list of devices](#changed-keys) |
| the same, and it names a policy | [It refuses a policy](#policy-key-changes) |
| `missed lists` | [It missed lists](#missed-lists) |
| `brings back`, or `restored from an older copy while` | [The service lost its saved state](#missing-after-lost-state) |
| `removes N of M devices`, with an inventory file | [Remove many devices](../operate/devices/remove-many.md) |

## It refuses a list of devices {#changed-keys}

port49d refuses a list if more than three devices in it have another address or TACACS+ key, or move between TCP and TLS. It checks every
inventory file, and the service's list when it has reason to doubt it. A stolen device you took out stays in until this is solved.

**With an inventory file:** undo the edit, or approve it:

1. On **your computer**, run this, and check the list:

    ```sh title="On your computer, in your policy folder"
    port49 inventory diff --policy policy.yaml --port49d-config port49d.yaml --old old.yaml --new new.yaml
    ```

2. Put the ID it prints in [`inventory.approve_changes`](../reference/config/port49d.md#inventory-approve_changes) in `port49d.yaml`, and
   [make port49d read it](../operate/policy/put-in-place.md). Logins on these devices now fail until you change them.

Reference: [`port49 inventory diff`](../reference/commands/port49.md#port49-inventory-diff).

**With NetBox or Nautobot,** the log says why:

- **The sequence went back:** the service was restored from an old copy, and may have old keys and addresses.
  [Run the dry run](../operate/devices/held-changes.md#allow-a-held-change), and approve the list if the values are right. If it wants to
  remove a device, approve that only if the device should go.
- **The first list after a file:** compare the values, then use `inventory.approve_changes`, in `port49-broker.yaml` as well.
- **Another policy than the service:** give both the same one.

## It missed lists {#missed-lists}

port49d and the broker check removals too. If one was off or couldn't reach the service for a while, more than 10% of its devices can be gone at
once. It then refuses that list and every later one. New devices don't arrive, and a stolen device stays in, even if you approved its removal.

1. Read the names in its [log](index.md#read-the-log), and check in **NetBox** or **Nautobot** that these devices should be gone. If
   they are still there and active, see [The service lost its saved state](#missing-after-lost-state).
2. If they should be gone, raise the limit as in [step 1 there](../operate/devices/remove-many.md#a-deliberate-large-removal), for port49d and the broker.
3. Wait until the log says `inventory reloaded`, and lower the limit again, as in step 3 there.

## The service lost its saved state {#missing-after-lost-state}

!!! warning "After a restore, start the service only when it can read every source"
    Otherwise devices you removed since the backup, also a stolen one, can come back.

port49d may refuse the service's first list because devices are missing. **Don't raise the limit here:** the missing devices would lose their
logins. Get the service to read everything ([A sync fails](sync-fails.md#token-cant-see)), and the next list has them again.

If the log says `restored from an older copy` and names devices that it brings back, run the [dry run](../operate/devices/held-changes.md#allow-a-held-change). If they should go, approve only them, with `--device`. If one should stay, put it back in NetBox or Nautobot. If the log names a source that can't be read, get that source working.

## It refuses a policy {#policy-key-changes}

An edit of `key_groups` gives more than three devices another key. If nobody planned that, undo it. If it is planned, add
[the `acknowledge:` entry](../operate/policy/test-and-review.md#many-devices-get-another-shared-key) that the log prints.

Until then, access that the new policy takes away ends, but a device you meant to shut out with it stays in. Remove it from the inventory instead.

If a wrong change got through, put the old policy or inventory file back within 24 hours. port49d takes it without an ID.

More: [what counts as a change, and what happens after a restore](../agents/inventory.md#held-changes).
