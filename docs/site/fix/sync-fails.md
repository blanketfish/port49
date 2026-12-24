---
title: When a sync fails
description: What to do when a NetBox, Nautobot or file source fails to sync, and what happens to logins meanwhile.
---

# When a sync fails {#when-a-sync-fails}

Use this page when `port49_inventory_sync_failing` fires or a sync says it changed nothing. At the end you know whether
logins are affected (they usually aren't) and what to fix. Logins go on with the last good inventory.

If the log says devices are **held**, nothing is wrong with the sync: port49 waits for you to allow a change of key,
transport or address. Go to [Allow a held change](../operate/devices/held-changes.md#allow-a-held-change). If it says the
sync is **refused**, see [A sync is refused](#a-sync-is-refused).

## What happens

If a source fails, port49-inventory reads it again after 5 minutes, or at its [`interval`](../reference/config/port49-inventory.md#interval) if that is shorter, until it works.
It doesn't read the other sources more often.

- **One of several sources fails.** port49 keeps the devices it last read from that source and goes on updating from the
  others. [port49_inventory_sync_failing](../reference/alerts.md#port49_inventory_sync_failing) stays at 1. This also holds
  after a restart of port49-inventory, if it last read the source less than 24 hours before.
- **A sync is refused.** It reads all sources again that soon, because a device may have moved from one to another. If
  devices share a name or an address, it reads only their sources.
- **NetBox, Nautobot or a proxy limits requests.** It answers 429 or 503 and can say how long to wait (`Retry-After`).
  port49-inventory then leaves that source alone for that long, one hour at most. The log says until when the first time,
  not for each further wait. A webhook waits too, and its change is read afterwards. [`port49-inventory sync`](../reference/commands/port49-inventory.md#port49-inventory-sync) reads the
  source at once.

With 20,000 devices and the default [`page_size`](../reference/config/port49-inventory.md#sync-page_size), one read of NetBox or Nautobot is about 44 requests. Virtual machines are a
second list, with requests of their own.

!!! warning "A device that you remove from the failing source stays in port49"
    This includes a stolen one. port49 learns of the removal when the source answers. To remove it now, take it out of a
    file source and run [`port49-inventory sync`](../reference/commands/port49-inventory.md#port49-inventory-sync) ([below](#sync-without-a-failing-source)).

## What to do

1. Read port49-inventory's [log](index.md#read-the-log) and the alert. They name the source and the reason.
2. Get the source working: its address, its CA, the token, the proxy.
3. **Don't restart port49-inventory during a long outage.** Say the last good read is more than 24 hours old at a start. Then port49-inventory publishes no change from any source until the failing one answers. The log says from when on that
   would happen. It also waits for the failing source if:

    - port49 has no device from that source yet
    - `source_reads.json` or `connection_changes.json` in [`state_dir`](../reference/config/port49-inventory.md#state_dir) is missing or damaged, for example after an update
      from a version without them

If the source is gone for good, take it out of `port49-inventory.yaml`. That removes its devices from port49, so it needs a
[`safety.max_removed_percent`](../reference/config/port49-inventory.md#safety-max_removed_percent) of 100 in
port49-inventory, and enough in each port49d's own limit. Set both back afterwards
([large removals](../operate/devices/remove-many.md)).

## A sync is refused {#a-sync-is-refused}

port49-inventory refuses a sync when what it read is not safe to publish. It publishes nothing, logins go on with the last
good inventory, and the alert [port49_inventory_sync_refused](../reference/alerts.md#port49_inventory_sync_refused) fires after
10 minutes. The log gives the reason.

| The log says | Cause | What to do |
|---|---|---|
| `source <name> removes N of M devices ... more than its safety.max_removed_percent` | The edit takes out more than 10% of that source's devices (or refuses or leaves them without an address). | If it was a mistake, fix the source. If it was meant, [raise the limit on purpose](../operate/devices/remove-many.md#a-deliberate-large-removal). |
| The sources name no device | Every source came back empty. port49 never publishes an empty inventory. | Fix the source's address, filter or token. |
| Two devices have one name or one address | Two sources list the same device, or two devices have one address. | Correct the data in your source of truth, so that each name and address appears once. |
| A device moved from one source to another | A source that fails still lists the device that now lives in another source. | The message says how to let the other changes through. Or get the failing source working ([sync without it](#sync-without-a-failing-source)). |

## Sync without a failing source {#sync-without-a-failing-source}

[`port49-inventory sync`](../reference/commands/port49-inventory.md#port49-inventory-sync) goes on without a source that fails. If you took a stolen device out of a file while NetBox is down,
run it, and the removal is published. It names each source that it has no answer from and exits 3.

If a device moved from the failing source to another one, the sync is refused, and the message says how to let the other
changes through. `--dry-run` and `--allow-changes` need an answer from every source.

??? info "If you run the command from a script or a schedule"
    Exit code 3 isn't a crash. Running the command again doesn't help for a source that is down: port49-inventory reads that
    one again by itself. If the output says that a source was not read because another one used up [`sync_timeout`](../reference/config/port49-inventory.md#sync_timeout), run it
    again.

    - **systemd:** set `SuccessExitStatus=3`, as long as you use the alert
      [port49_inventory_sync_failing](../reference/alerts.md#port49_inventory_sync_failing).
    - **Kubernetes:** a Job takes every code but 0 as a failure and starts again, up to `backoffLimit`, 6 by default. Set
      `backoffLimit: 0`, or a `podFailurePolicy` for 3.

## The token can't see something {#token-cant-see}

Without a permission NetBox and Nautobot mostly answer with an empty value and no error. port49 counts the empty values
against a second count at every sync. If the token can't see something that the source's [`map`](../reference/config/port49-inventory.md#sync-map), `filter` or `addresses`
uses, the sync fails. The log names the field, some of the devices and the permission to add:

```text title="You should see"
the token can't see the platform of 412 devices (leaf-01, leaf-02, leaf-03 and 409 more). If port49 went on, it could not
serve these devices, so this sync changed nothing. A device removed from NetBox also stays in port49 until this is fixed.
In NetBox, give the token's user view permission on dcim.platform.
```

1. Add the permission it names ([the list](../install/devices/what-is-read.md#token-permissions)).
2. If you can't change the token now and the devices are new, keep them out with the source's `filter`, for example by
   status. The next sync then goes on, and removals work again. This doesn't help with `role` and `site` on NetBox: it
   refuses the whole list, whatever the filter says.
3. If you don't need an attribute such as `role`, leave it out of `map`.

### Up to 3 new devices don't stop the sync

Say someone adds a switch whose platform the token can't see, because its permission is limited to some platforms. port49 leaves that device out and goes on with the rest:

```text title="You should see"
source netbox: 1 device is left out, because the token can't see its platform: sw-junos-1. Its logins through port49 fail. The token's user may not see every platform: in NetBox, widen the permission on dcim.platform so that it covers this one. The other devices go on as usual
```

The ticket alert [port49_inventory_devices_hidden](../reference/alerts.md#port49_inventory_devices_hidden) fires after 10
minutes. The limit is for each source, virtual machines included. The sync still fails:

- at the first sync;
- if the filter reads the field;
- for `role` and `site` of devices on NetBox;
- on Nautobot, for a device below a location that the token can't see, if [`map`](../reference/config/port49-inventory.md#sync-map) uses `location_type.`;
- if port49 serves the device's name or address now, such as a switch that was replaced and renamed.

### If port49 can't check

If NetBox or Nautobot doesn't answer the question, the sync goes on. New devices with an empty platform or attribute are
left out until a check works, however many they are. Otherwise a deny that matches on the tenant could miss a device whose
tenant is hidden. The sync fails if such a device has the address of a device that port49 serves, or if no device would be
left.

The log gives the reason, such as `HTTP 403`. If it doesn't go away, make sure that nothing between `port49-inventory` and
NetBox or Nautobot blocks requests to `/api/dcim/devices/` and, for virtual machines, `/api/virtualization/virtual-machines/`.
If you don't need an attribute such as `tenant`, leave it out of [`map`](../reference/config/port49-inventory.md#sync-map), and port49 doesn't check it.

## port49-inventory does not run, or a backup timer fails {#service-fails}

Use this when the service itself is not healthy. Logins go on with the last good inventory. Run the commands on
the inventory sync server (systemd), in the Compose folder (containers), or where you run kubectl and helm (Helm).

=== "systemd"

    | You see | Look at | Cause and action |
    |---|---|---|
    | [`port49-inventory healthcheck --ready`](../reference/commands/port49-inventory.md#port49-inventory-healthcheck) does not exit 0 | `journalctl -u port49-inventory -b` | It has no devices yet, because no sync has worked. The log says why, and the service tries again after 5 minutes. On a running install, logins go on. On a new one, port49d and the broker wait for it. |
    | port49-inventory says it can't open its saved inventory | `journalctl -u port49-inventory -b` | Follow [If port49-inventory doesn't start](inventory-key-put-back.md#service-does-not-start). Logins go on. |
    | A backup timer's last run failed (`systemctl list-timers 'port49-*'`, `systemctl status port49-etcd-snapshot.service`) | `journalctl -u port49-etcd-snapshot.service` or `-u port49-enrollments-export.service` | The log has the command's own error: usually etcd's root certificate in the drop-in, or a full `/var/backups`. Fix it and run the service once by hand with `systemctl start`. |

=== "Containers"

    | You see | Look at | Cause and action |
    |---|---|---|
    | `port49-inventory` is not `healthy` in `docker compose ps` | `docker compose logs port49-inventory` | It has no devices yet, because no sync has worked. The log says why, and the service tries again after 5 minutes. On a running install, logins go on. On a new one, port49d and the broker wait for it. |
    | port49-inventory says it can't open its saved inventory | `docker compose logs port49-inventory` | Follow [If port49-inventory doesn't start](inventory-key-put-back.md#service-does-not-start). Logins go on. |

    The stack ships no backup job, so there is none to fail here: check the ones you set up in the install.

=== "Helm"

    With another release name, replace `port49-` at the start of each name.

    | You see | Look at | Cause and action |
    |---|---|---|
    | `port49-inventory-0` is not Ready | `kubectl -n port49 logs port49-inventory-0` | It has no devices yet, because no sync has worked. The log says why. On a running install, logins go on. On a new one, port49d and the brokers wait for it. |
    | port49-inventory says it can't open its saved inventory | `kubectl -n port49 logs port49-inventory-0` | Follow [If port49-inventory doesn't start](inventory-key-put-back.md#service-does-not-start). Logins go on. |
    | A backup Job failed | `kubectl logs job/<name> -c stale-check` | A `.new` file is left from a run that did not finish, and the log names it. Neither backup image has a shell: remove it from a throwaway alpine pod that mounts the backups PVC (`kubectl run`, `rm /backup/<name>.new`), and the next run proceeds. |
