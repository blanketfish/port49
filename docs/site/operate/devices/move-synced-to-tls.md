---
title: Move devices from NetBox or Nautobot to TLS
description: Move devices that come from NetBox or Nautobot from a shared key to TLS, one device at a time.
---

# Move devices from NetBox or Nautobot to TLS {#synced-transport}

Synced devices use a shared key unless you say otherwise. This page moves a fleet to [TLS](../../install/tls.md) one device at
a time. At the end each device you chose uses TLS and the rest keep their shared key. A fleet that is all on TLS needs only
`transport: tls` on the source, with no custom field.

## Set up the field

1. In NetBox or Nautobot, make a **text** custom field on devices, such as `tacacs_transport`. Leave it empty. We haven't
   tested a selection field.
2. Name it in the source in `port49-inventory.yaml`, and restart `port49-inventory`:

    ```yaml title="port49-inventory.yaml"
    sync:
      - name: netbox
        type: netbox              # or nautobot
        url: https://netbox.example.com
        ca_file: /etc/port49-inventory/source-ca.pem
        token_secret_ref: file:/etc/port49-inventory/source-token
        transport_field: custom_fields.tacacs_transport
    ```

    The keys that matter:

    - [`transport_field`](../../reference/config/port49-inventory.md#sync-transport_field): the custom field that says `tls` or `tcp` for each device
    - [`transport`](../../reference/config/port49-inventory.md#sync-transport): the default for devices whose field is empty

    Nothing changes yet. The service's log says `no device has a value in custom_fields.tacacs_transport`. That is expected
    while the field is empty everywhere.

3. Move devices one at a time ([below](#move-one-device)). Every device with an empty field stays on its shared key.
4. When nearly all have moved, add `transport: tls` to the source. Empty then means TLS. First write `tcp` on each device
   that must keep its shared key. More than 3 devices are held until you
   [allow the change](held-changes.md).

## Move one device {#move-one-device}

Logins to the device can fail during the move, so keep a local account and the console at hand. On IOS XR the console
[refuses that account too](../../reference/platforms/cisco-ios-xr.md#break-glass-while-port49d-answers) while port49d answers. We haven't
tested what a device does when one of its two servers declines it, or whether it tries the other.

1. Give the device its certificate and start the TLS listener. Then add the TLS server on the device beside the old one, as
   in [Move a device to TLS](move-to-tls.md). Until step 3 below is done, port49d declines the device on
   the TLS port.
2. Write `tls` in the device's field.
3. Wait for the next sync. That can take up to [`interval`](../../reference/config/port49-inventory.md#interval), 10 minutes by
   default, and then port49d's next poll, 30 seconds by default. To start the sync at once, run
   [`port49-inventory sync`](inventory-service.md#who-may-sync). From then on port49d declines the device on the old port,
   and the [`transport_changed`](../../reference/alerts.md#port49_inventory_transport_changed) alert opens a ticket for the move.
4. Log in. The login's record in the decision log names the device and has `device.transport: tls`. Then remove the old
   server, and log in once more before you close the console.

If the device stays on its shared key, check the spelling of the field's key in [`transport_field`](../../reference/config/port49-inventory.md#sync-transport_field). The service's log says
`no device has a value in` once after each start, so a misspelled key shows no new line when you write `tls`.

## What port49 does with the field {#transport-field-values}

| The field says | The device |
|---|---|
| `tls` or `tcp`, in lower case | uses that |
| nothing | uses the source's [`transport`](../../reference/config/port49-inventory.md#sync-transport), which is `tcp` unless you set it |
| nothing, but the device was on TLS and the source's `transport` is `tcp` | is refused until you write `tls` or `tcp` |
| anything else | is refused until you write `tls` or `tcp` |

Spaces around the value are ignored. While a device is refused, its logins through port49 fail. The service's log and
port49d's name the device and what to write.

Emptying the field never moves a device off TLS, since that would replace its certificate with a shared key. Neither does
removing `transport: tls` or [`transport_field`](../../reference/config/port49-inventory.md#sync-transport_field) from the configuration. Only a written `tcp` does.

If one sync would refuse more devices than [`max_removed_percent`](remove-many.md) allows, the sync is refused and
they all keep working. While a sync is refused, no other change arrives either. While only a few devices are on TLS, the
limit isn't reached, and all of them are refused.

Once the source's `transport` is `tls`, deleting the field, or removing `transport_field`, would move every device that said
`tcp` to TLS. A bulk edit that writes `tls` does the same. If more than 3 devices would move,
[port49-inventory holds them](held-changes.md) and they go on working.

## When an empty field can move a device off TLS

An empty field means "use the source's `transport`". If that is `tcp`, a device that was on TLS can fall back to a shared
key. A field that says `tls` stops this. So write `tls` on every TLS device while the source's `transport` is `tcp`.

### Cases port49 can't see

port49 compares with the last inventory it published. In these three cases it can't tell that the device was on TLS:

- **The service lost its state,** both [`state_dir`](../../reference/config/port49-inventory.md#state_dir) and
  [`mirror_dir`](../../reference/config/port49-inventory.md#mirror_dir), or got a copy back from before the device moved.
  port49d still has the old inventory, so it records `transport_changed` and its
  [alert](../../reference/alerts.md#port49_inventory_transport_changed) fires.
- **You renamed the device and emptied its field.** port49d sees a new device at an old address. The
  [address moved](../../reference/alerts.md#port49_inventory_address_moved) alert pages, and nothing says `transport_changed`.
- **The device left the inventory and came back** with an empty field.

### Changes you make

- **You move the device to a file source.** There, an entry without `transport` means `tcp`. Write `transport: tls` on it.
- **You write `transport: tcp` and remove `transport_field`.** That moves every device of the source. More than 3 of them are
  [held](held-changes.md) until someone allows it. Leave `transport: tcp` out of the file: without it, losing
  `transport_field` can't move a device off TLS.
