---
title: Move devices to TLS
description: Move devices from the TACACS+ key to TLS one at a time, with the old server left on the device until the new one works.
---

# Move devices to TLS

Move your devices to TLS, one at a time or many in one maintenance window. A moved device logs in with its certificate, and you remove its TACACS+ key.

You need:

- port49d's [TLS listener, turned on](../../install/tls.md#turn-the-listener-on);
- a CA that gives the device a certificate, listed in
  [`client_ca_file`](../../reference/config/port49d.md#tls_listener-client_ca_file);
- the device's console and its local account. While port49d answers, the device
  [refuses that account](../../install/device/index.md#break-glass), on the console too, so keep a session open.

You change the config on **the inventory server**.

## With NetBox or Nautobot: make a field for it {#synced-transport}

You do this once. port49 can't see in NetBox or Nautobot which devices use TLS, so a custom field says it. With an inventory file, skip this.

1. Make a custom field:

    === "NetBox"

        Under **Customization > Custom Fields**: object type **device**, type **Text**, name `tacacs_transport`.

    === "Nautobot"

        Under **Extensibility > Custom Fields**: content type **dcim | device**, type **Text**, key `tacacs_transport`.

    Leave it empty on every device. We haven't tested a selection field.

2. Name it in [`transport_field`](../../reference/config/port49-inventory.md#sync-transport_field), [try the change](../../install/devices/what-the-sync-reads.md#try-a-change),
   and restart the service:

    ```yaml title="port49-inventory.yaml"
    sync:
      - name: netbox
        transport_field: custom_fields.tacacs_transport
    ```

The log says `no device has a value in custom_fields.tacacs_transport`. That is right for now: a device with an empty field keeps its TACACS+ key.

## Move one device {#move-one-device}

1. Issue the device a client certificate that has [its name or address in port49](../../install/tls.md#how-a-device-is-identified). Install
   it as on the [device's page](../../install/device/index.md).
2. Add the TLS server on the device beside the old one, and **set its port to 300**, or to your own
   [`tls_listener.listen`](../../reference/config/port49d.md#tls_listener-listen). Some platforms use another port if you don't.

    !!! warning "After step 3 the device can log in over TLS only"
        port49d stops answering its TACACS+ key. We haven't tested whether each platform then tries its other server. If logins fail,
        write `tcp` in place of `tls`, and the old server works again.

3. Tell port49:

    === "NetBox"

        Write `tls` in the device's field, in lower case, and [start a sync](start-a-sync.md).

    === "Nautobot"

        Write `tls` in the device's field, in lower case, and [start a sync](start-a-sync.md).

    === "Inventory file"

        Add [`transport: tls`](../../reference/config/inventory.md#devices-transport) to the device's entry, and put the file in place.

4. When port49d's log says `inventory reloaded`, log in with [`port49 ssh`](../../reference/commands/port49.md#port49-ssh). The login's
   [record](../../troubleshoot/index.md#read-the-log) has `"transport":"tls"`.
5. Remove the old server from the device, and log in once more before you close the console.

An alert, [`port49_inventory_transport_changed`](../../reference/alerts.md#port49_inventory_transport_changed), opens a ticket for each move.

## Move many at once {#move-many-at-once}

1. Do steps 1 and 2 of [Move one device](#move-one-device) on every device. Logins go on over the old server.
2. In **NetBox** or **Nautobot**, write `tls` in the field of all of them with a bulk edit.
3. In your maintenance window, [approve the change](held-changes.md#allow-a-held-change). port49 asks once for the whole list, however long it is. From then on
   these devices can log in over TLS only.
4. Log in to a few of them, then remove the old server from each device.

With an inventory file, port49d asks too: [approve the new file](../../troubleshoot/list-refused.md#changed-keys) before you put it in place.

## If it doesn't work

- **`identity_mismatch`:** the certificate doesn't have the device's name. For `leaf-01.example.com` on a device named `leaf-01`, set
  [`dns_suffixes`](../../reference/config/port49d.md#tls_listener-device_identity-dns_suffixes).
- **Nothing in port49d's log:** check the firewall and the port on the device.
- **The device still uses its TACACS+ key:** check the field's name in `transport_field`.
- **Another reason:** see the [`tls_outcome` table](../../reference/decision-log.md#tls_outcome).

## What the field does {#transport-field-values}

| The field | The device |
|---|---|
| `tls` or `tcp` | uses that |
| empty | uses the source's [`transport`](../../reference/config/port49-inventory.md#sync-transport), which is `tcp` unless you set it |
| empty, on a device that was on TLS | is refused, and its logins fail |
| anything else, such as `TLS` | is refused, and its logins fail |

!!! warning "Don't empty the field of a device on TLS"
    To move it back to its TACACS+ key, write `tcp`. After a rename, or when you add the device anew, port49 doesn't know that it was on
    TLS, and an empty field puts it back on TCP. So does an inventory file, for a device without `transport: tls`.

## When nearly all devices are on TLS

Set `transport: tls` on the source, so that an empty field means TLS.

1. Write `tcp` on every device that must keep its TACACS+ key. Without it, the device loses its logins in step 2.
2. Add `transport: tls` under your source, and [try the change](../../install/devices/what-the-sync-reads.md#try-a-change). If it would move a device to
   TLS, write `tcp` on that device first. Then restart the service. From then on a new device needs a certificate before you add it.

What each platform does with its two servers and without a port, and every rare case, is in
[the full list](../../agents/inventory.md#tls).
