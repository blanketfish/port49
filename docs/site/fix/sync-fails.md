---
title: A sync fails
description: What to do when port49 can't read NetBox or Nautobot, refuses what it read, or the inventory service isn't healthy.
---

# A sync fails {#when-a-sync-fails}

Logins go on with the last good device list, so you have time. But no change arrives either.

!!! warning "A device you removed stays in port49 until a sync works"
    That includes a stolen one. If NetBox is down and the device is in another source, see
    [several sources](#sync-without-a-failing-source).

1. Read the service's [log](index.md#read-the-log). It names the source and the reason:

    | The log says | What to do |
    |---|---|
    | `connection refused`, a timeout, a certificate error, `401` or `403` | Fix the address, the firewall, the CA file or the token in [`port49-inventory.yaml`](../reference/config/port49-inventory.md). |
    | `has no such tag` | Make the tag, or correct [`filter.tags`](../reference/config/port49-inventory.md#sync-filter-tags). |
    | `the token can't see ...` | [Give the token that permission](#token-cant-see). |
    | `the sources name no device` | No active device has your tag. Tag one. |
    | `removes N of M devices` | If it's a mistake, undo the edit in NetBox or Nautobot. If you meant it, [raise the limit](../operate/devices/remove-many.md). |
    | two devices with one name or address | [Tell them apart](devices-left-out.md#duplicates). |
    | `the service's policy admits none` | Your policy's [`key_groups`](../reference/config/policy.md#key_groups-match-cidr) don't cover the devices' addresses. |
    | devices `keep their old` key or address | Nothing is broken. [Allow or undo the change](../operate/devices/held-changes.md). |

2. Try again with a [sync that changes nothing](../operate/devices/start-a-sync.md), `--dry-run`. The service also tries again by
   itself every five minutes.

The alerts are [`port49_inventory_sync_failing`](../reference/alerts.md#port49_inventory_sync_failing) and
[`port49_inventory_sync_refused`](../reference/alerts.md#port49_inventory_sync_refused).

## The token can't see something {#token-cant-see}

NetBox and Nautobot answer with an empty value where a permission is missing. port49 notices and stops, because it would lose devices:

```text title="You should see"
the token can't see the platform of 412 devices (leaf-01, leaf-02, leaf-03 and 409 more). ...
In NetBox, give the token's user view permission on dcim.platform.
```

1. Give the token's user the permission it names, for all objects ([the whole list](../install/devices/what-the-sync-reads.md#token-permissions)).
2. If you don't need the field, such as `role`, take it out of [`map`](../reference/config/port49-inventory.md#sync-map) instead.

If it is three new devices or fewer, port49 leaves them out and goes on with the rest. Their logins fail, and
[an alert](../reference/alerts.md#port49_inventory_devices_hidden) opens a ticket. Solve it in the same way.

If the log says that port49 couldn't check, with a reason such as `HTTP 403`, something between the service and NetBox or Nautobot blocks
requests to its REST API. [Every case](../agents/inventory.md#token-cases).

## If you have several sources {#sync-without-a-failing-source}

port49 keeps the devices of the source that fails, and goes on with the others.

- **To publish a change from a working source now,** such as a stolen device you took out of a file, run
  [`port49-inventory sync`](../operate/devices/start-a-sync.md). It names the source it couldn't read and ends with exit code 3.
- **Don't restart the service when the source has been down for a day.** It then publishes nothing from any source until that one answers.
- **If the source is gone for good,** take it out of `port49-inventory.yaml`. That removes its devices, so
  [raise the limit](../operate/devices/remove-many.md#a-deliberate-large-removal) for it.

## The service isn't healthy {#service-fails}

=== "systemd"

    ```sh title="On the inventory sync server"
    systemctl status port49-inventory
    sudo journalctl -u port49-inventory -b -n 50 --no-pager
    ```

=== "Containers"

    ```sh title="On the inventory sync server, in the Compose folder"
    docker compose ps port49-inventory
    docker compose logs --tail 50 port49-inventory
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get pod port49-inventory-0
    kubectl -n port49 logs port49-inventory-0 --tail 50
    ```

- **It runs but isn't ready:** no sync has worked yet. The log says why, as in the table above. On a new install, port49d and the broker wait
  for it.
- **It can't open its saved inventory:** go to
  [If port49-inventory doesn't start](inventory-key.md#service-does-not-start).

## A backup job fails

=== "systemd"

    `systemctl list-timers 'port49-*'` shows the last runs. Read the log with `sudo journalctl -u port49-etcd-snapshot.service` or
    `-u port49-enrollments-export.service`. It is usually etcd's root certificate or a full `/var/backups`. Fix it, and start the service once by hand.

=== "Containers"

    port49 ships no backup job for containers. Check the one you made.

=== "Helm"

    Read the log with `kubectl -n port49 logs job/<name> -c stale-check`. If it names a `.new` file, an earlier run didn't finish. Delete that file from
    a temporary pod that mounts the backup volume, and the next run works.
