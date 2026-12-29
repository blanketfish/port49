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
    | `has no such tag` or `has no tag "port49"` | Make the tag and put it on the devices, or set [`filter.tags`](../reference/config/port49-inventory.md#sync-filter-tags). |
    | `the token can't see ...` | [Give the token that permission](#token-cant-see). |
    | `the broker can't reach port49-inventory` | Start the service. Logins go on with the last list. Root can still run `port49-inventory sync` on its server. |
    | `port49-inventory doesn't take a sync from this broker` | Add the name that the service's log shows for the broker (`refused cn:...`) under [`brokers`](../reference/config/port49-inventory.md#brokers), and restart the service. |
    | `the sources name no device`, or `answered with no device` | No active device has your tag, or a source that had devices gives none now. Tag one, or fix the filter or the token. |
    | `has no location type`, or two sites with one name | [Fix `site`](../install/devices/what-the-sync-reads.md#site-region-and-room). |
    | `Waiting for approval`, `wait for approval` or `keep their old` | port49 [needs your approval](../operate/devices/held-changes.md). Everything else went through. |
    | `removes N of M devices`, with an inventory file | If it's a mistake, undo the edit. If you meant it, [raise the limit](../operate/devices/remove-many.md). |
    | two devices with one name or address | [Tell them apart](devices-left-out.md#duplicates). |
    | `the service's policy admits none` | Your policy's [`key_groups`](../reference/config/policy.md#key_groups-match-cidr) don't cover the devices' addresses. |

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
2. If you don't need the field, such as `role`, write `role: none` in [`map`](../reference/config/port49-inventory.md#sync-map) instead.

If it is three new devices or fewer, port49 leaves them out and goes on with the rest. Their logins fail, and
[an alert](../reference/alerts.md#port49_inventory_devices_hidden) opens a ticket. Solve it in the same way.

If the log says that port49 couldn't check, with a reason such as `HTTP 403`, something between the service and NetBox or Nautobot blocks
requests to its REST API. [Every case](../agents/inventory.md#token-cases).

## If you have several sources {#sync-without-a-failing-source}

port49 keeps the devices of the source that fails, and goes on with the others.

- **To publish a change from a working source now,** such as a stolen device you took out of a file, run
  [`port49-inventory sync`](../operate/devices/start-a-sync.md). It names the source it couldn't read and ends with exit code 3.
- **Don't restart the service when the source has been down for a day.** It then publishes nothing from any source until that one answers.
- **If the source is gone for good,** take it out of `port49-inventory.yaml`,
  [try the change](../install/devices/what-the-sync-reads.md#try-a-change), and restart the service. Its devices then wait for you, and logins on them go on until you
  [approve the removal](../operate/devices/held-changes.md#allow-a-held-change).

## The service isn't healthy {#service-fails}

=== "systemd"

    On **the inventory server**:

    ```sh title="On the inventory server"
    systemctl status port49-inventory
    sudo journalctl -u port49-inventory -b -n 50 --no-pager
    ```

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the inventory server, in the Compose folder"
    docker compose ps port49-inventory
    docker compose logs --tail 50 port49-inventory
    ```

=== "Helm"

    **Where you run kubectl and helm**:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get pod port49-inventory-0
    kubectl -n port49 logs port49-inventory-0 --tail 50
    ```

- **It runs but isn't ready:** no sync has worked yet. The log says why, as in the table above. On a new install, port49d and the broker wait
  for it.
- **It can't open its saved inventory:** go to
  [If port49-inventory doesn't start](inventory-key.md#service-does-not-start).
