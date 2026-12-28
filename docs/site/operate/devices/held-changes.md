---
title: When port49 needs your approval
description: See which changes of an address or a TACACS+ key are waiting for your approval, and approve or undo them.
---

# When port49 needs your approval {#held-changes}

port49 asks first when more than three devices it already knows get a new address or a new TACACS+ key, or move between TCP and TLS. For NetBox and
Nautobot, that's three in an hour, for the whole install. One approval covers the whole list. New devices never need approval.

**Already changed the devices? Logins on them fail until you approve**, so [approve](#allow-a-held-change) right away.

| The log or the sync says | Go to |
|---|---|
| devices `keep their old` address, key or transport | [Until you approve](#what-held-means) |
| `more than inventory.max_connection_changes`, and it names an inventory | [port49d refuses the list](#changed-keys) |
| the same, and it names a policy | [port49d refuses a policy](#policy-key-changes) |
| `removes N of M devices` | [Remove many devices](remove-many.md) |
| anything else with `refused` or `failed` | [A sync fails](../../troubleshoot/sync-fails.md) |

## Until you approve {#what-held-means}

port49 keeps using the old values for the devices on the list: address, TACACS+ key, site, role and everything else. Devices you haven't changed yet
work as before. New devices and all other changes still go through.

| Approve or undo it right away if | Because |
|---|---|
| you have already changed the devices | their logins fail |
| the change was meant to take access away, such as a move to another site | the people still have it. For one person, use [`port49 revoke`](../people/revoke.md) |
| another device has the old address of one on the list | port49 takes it for the old device, and the wrong people may get in. The alert [`port49_inventory_held_address_claimed`](../../reference/alerts.md#port49_inventory_held_address_claimed) names both |

Otherwise there's no hurry.

**Nobody planned it?** Undo it in **NetBox** or **Nautobot**. The next sync clears it.

## Approve a planned change {#allow-a-held-change}

Approve the change and change the devices in the same maintenance window.

1. See what waits for approval. Nothing changes yet:

    === "systemd"

        On **the inventory server**:

        ```sh title="On the inventory server"
        sudo port49-inventory sync --dry-run
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose exec port49-inventory port49-inventory sync --dry-run
        ```

    === "Helm"

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --dry-run
        ```

    You see one line for each device, and an ID:

    ```text title="You should see"
    ... `port49-inventory sync --allow-changes 6760526c7322eac5`, then change the devices. ...
      held: leaf-002: address 10.5.0.3 → 10.5.9.2
      held: leaf-003: address 10.5.0.4 → 10.5.9.3
    ```

2. Check that the list has your devices and no others.

    !!! warning "After step 3, logins on these devices fail until you do step 4"
        Take a few at a time, and have the local account ready. For a move to TLS, add the TLS server to the device before step 3.

3. Run the same command with `--allow-changes` and the ID in place of `--dry-run`. For part of the list, add `--device leaf-002`, once for
   each device. What is left gets a new ID.
4. Change the devices, and log in to one.

If a device still waits although you named it, its new address still belongs to another device on the list. The answer names the devices to approve
together. Reference: [`port49-inventory sync`](../../reference/commands/port49-inventory.md#port49-inventory-sync).

!!! warning "port49 doesn't ask about every change that stops logins"
    If a device keeps one address but loses the one it connects from, the change goes straight through, and its logins fail.

**To renumber many devices without failed logins,** let port49 know both addresses first, for example with
[`addresses.interfaces`](../../reference/config/port49-inventory.md#sync-addresses-interfaces). port49 doesn't ask about a device that keeps one of its addresses.

**Leave the old [`key_groups`](../../reference/config/policy.md#key_groups-match-cidr) in the policy** until the change is through. Without
them port49 can't keep the old TACACS+ key, and logins fail.

## port49d refuses the list {#changed-keys}

port49d checks an inventory file by itself, and the service's list when it has reason to doubt it. It goes on with the old list. That
stops removals too: a stolen device you took out stays in until this is solved.

**With an inventory file:** undo the edit, or approve it:

1. On **your computer**, run this, and check the list:

    ```sh title="On your computer, in your policy folder"
    port49 inventory diff --policy policy.yaml --config port49d.yaml old.yaml new.yaml
    ```

2. Put the ID it prints in [`inventory.allow_changes`](../../reference/config/port49d.md#inventory-allow_changes) in `port49d.yaml`, and
   [make port49d read it](../policy/put-in-place.md). Logins on these devices now fail until you change them.

Reference: [`port49 inventory diff`](../../reference/commands/port49.md#port49-inventory-diff).

**With NetBox or Nautobot,** the log says why:

- **The sequence went back:** the service was restored from an old copy, and may have old keys and addresses. Run the dry run above, and approve
  the list if the values are right.
- **A source can't be read:** get it working.
- **The first list after a file:** compare the values, then use `inventory.allow_changes`, in `port49-broker.yaml` as well.
- **Another policy than the service:** give both the same one.

### After the service lost its saved state {#missing-after-lost-state}

!!! warning "After a restore, start the service only when it can read every source"
    Otherwise devices you removed since the backup, also a stolen one, can come back.

port49d may refuse the service's first list because devices are missing. **Don't raise the limit here:** the missing devices would lose their
logins. Get the service to read everything ([A sync fails](../../troubleshoot/sync-fails.md#token-cant-see)), and the next list has them again.

## port49d refuses a policy {#policy-key-changes}

An edit of `key_groups` gives more than three devices another key. If nobody planned that, undo it. If it is planned, add
[the `acknowledge:` entry](../policy/test-and-review.md#many-devices-get-another-shared-key) that the log prints.

Until then, access that the new policy takes away ends, but a device you meant to shut out with it stays in. Remove it from the inventory instead.

If a wrong change got through, put the old policy or inventory file back within 24 hours. port49d takes it without an ID.

More: [what counts as a change, and what happens after a restore](../../agents/inventory.md#held-changes).
