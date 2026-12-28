---
title: When port49 needs your approval
description: See which removed or changed devices wait for your approval, and approve or undo them.
---

# When port49 needs your approval {#held-changes}

With NetBox or Nautobot, port49 asks before it does one of these:

| Change | port49 asks when |
|---|---|
| Devices go, or nobody could log in to them any more | it's more than 10% of a source's devices in an hour. With fewer than ten devices, that's every removal |
| Devices get another address or TACACS+ key, or move between TCP and TLS | it's more than three devices in an hour, for the whole install |
| Devices lose an attribute that your policy uses, such as `site` | it's more than one device, and more than 10% of a source's devices in an hour |
| A device comes from [another source](change-source.md), and with that gets another address or TACACS+ key, moves between TCP and TLS, loses an attribute that your policy uses, or nobody could log in to it any more | always |

You see this rarely. New devices never need approval, and the rest of the sync goes through. The limits are
[`safety.max_removed_percent`](../../reference/config/port49-inventory.md#safety-max_removed_percent) and
[`safety.max_connection_changes`](../../reference/config/port49-inventory.md#safety-max_connection_changes).

**Already changed the devices? Logins on them fail until you approve**, so [approve](#allow-a-held-change) right away.

| The log or the sync says | Go to |
|---|---|
| `Waiting for approval`, `wait for approval` or `keep their old` | [Approve a planned change](#allow-a-held-change) |
| `more than inventory.max_connection_changes`, or `missed lists` | [port49d refuses a list or a policy](../../troubleshoot/list-refused.md) |
| `removes N of M devices`, with an inventory file | [Remove many devices](remove-many.md) |
| anything else with `refused` or `failed` | [A sync fails](../../troubleshoot/sync-fails.md) |

## Until you approve {#what-held-means}

port49 keeps the devices on the list as they were: address, TACACS+ key, site, role and everything else. If only the address changed, port49 keeps the old address and takes the rest of the edit, unless the list gives another reason too. Devices you haven't changed yet work as
before.

| Approve or undo it right away if | Because |
|---|---|
| you removed a device because it was stolen | it's still in port49. Approve it alone, with `--device` |
| you have already changed the devices | their logins fail |
| the change was meant to take access away, such as a move to another site | the people still have it. For one person, use [`port49 revoke`](../people/revoke.md) |
| another device has the old address of one on the list | port49 takes it for the old device, and the wrong people may get in. The alert [`port49_inventory_held_address_claimed`](../../reference/alerts.md#port49_inventory_held_address_claimed) names both |

Otherwise there's no hurry.

**Nobody planned it?** Undo it in **NetBox** or **Nautobot**. The next sync clears it. The end of the list says which source to edit.

## Approve a planned change {#allow-a-held-change}

If devices get another address or TACACS+ key, approve the list and change the devices in the same maintenance window.

1. See what waits for approval. Nothing changes yet. **On your computer**, after `port49 login`:

    ```sh title="On your computer"
    port49 inventory sync --dry-run
    ```

    You need the [right `sync_inventory`](../../install/admin-access.md#rights). No broker, or no right? Root can run
    `port49-inventory sync --dry-run` **on the inventory server**
    (`docker compose exec port49-inventory port49-inventory sync --dry-run` in the Compose folder, or
    `kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --dry-run`).

    You see one row for each device, and an ID:

    ```text title="You should see"
    Waiting for approval: 5 devices
      remove  leaf-07  arista_eos  10.5.0.7  no longer in netbox
      change  leaf-11  address 10.5.0.11 → 10.5.9.11
      change  leaf-12  address 10.5.0.12 → 10.5.9.12
      ...
    Right?         port49 inventory sync --approve 3f2a9c01d4e5b678
    Only one?      Add --device leaf-07. A stolen device goes out at once that way.
    Not planned?   Undo it in netbox. The next sync clears it.
    ```

    It ends with exit code 1 while something waits. That's expected.

2. Check that the list has your devices and no others ([what a row says](#rows)). If it has half of a source or more, check the source first: a token
   that lost a permission looks the same.

    !!! warning "After step 3, logins on a changed device fail until you do step 4"
        Take a few at a time, and have the local account ready. For a move to TLS, add the TLS server to the device before step 3.

3. Run the same command with `--approve` and the ID in place of `--dry-run`. It prints the devices it approves, then asks you to touch your
   YubiKey: the touch is for that list, that many devices and those names only. For part of the list, add `--device leaf-07`, once for
   each device. What is left gets a new ID. port49d and the broker follow within 30 seconds.
4. Change each device the answer marks with `change the device now`, and log in to one.

If a device still waits although you named it, its new address still belongs to another device on the list. The answer names the devices to approve
together. Reference: [`port49 inventory sync`](../../reference/commands/port49.md#port49-inventory-sync).

### What a row says {#rows}

An approval lets everything in a device's row through, or nothing. If the device changes again before you approve, it keeps waiting, on a list with a new ID.

| First word | Once you approve |
|---|---|
| `remove` | the device leaves port49. It isn't in NetBox or Nautobot any more, or not active with your tag |
| `refuse` | port49 refuses the device, because your policy does. The reason is below the list |
| `no address` | port49 can't serve the device: it has no address any more |
| `no login` | nobody can log in: no scope that gives access matches the device |
| `lost attribute` | the device loses an attribute that your policy uses. Its name is below the list |
| `move` | the device comes from the other source from then on |
| `change` | the device gets the new address, TACACS+ key or transport |

If a row also has `approving it also gives it`, change the device right after you approve.

### Changes port49 can't check {#not-asked}

!!! warning "port49 doesn't ask about every change that stops logins"
    If a device keeps one address but loses the one it connects from, the change goes straight through, and its logins fail.

**To renumber many devices without failed logins,** let port49 know both addresses first, for example with
[`addresses.interfaces`](../../reference/config/port49-inventory.md#sync-addresses-interfaces). port49 doesn't ask about a device that keeps one of its addresses.

**Leave the old [`key_groups`](../../reference/config/policy.md#key_groups-match-cidr) in the policy** until the change is through. Without
them port49 can't keep the old TACACS+ key, and logins fail.

More: [what counts as a change, and what happens after a restore](../../agents/inventory.md#held-changes).
