---
title: Move devices to TLS
description: Move one device from the shared key on the TACACS+ port to TLS, with the old server kept on the device until the new one works.
---

# Move devices to TLS

This page moves one device from a shared key (RFC 8907, TCP port 49) to TACACS+ over TLS (RFC 9887). At the end the device
logs in through port49's TLS listener and its shared-key server is gone.
[TLS](../../install/tls.md) explains how the listener works and how a device is identified.

You need port49d with the [TLS listener on](../../install/tls.md#turn-the-listener-on), a CA that issues the device a client certificate,
and the console of the device. Keep a local account at hand: logins to the device can fail during the move.

!!! warning "The switch in step 5 is one-way until you undo it"
    port49d serves a device only on the transport the inventory names. When you set a device to `tls` (step 5), port49d
    declines it on port 49 and serves it on the TLS port. From then on the device can only log in over TLS. If the TLS
    login doesn't work, set the device back to `tcp` and sync again. The device's old server is still on it, so it works
    again as before.

## Steps

1. **Get the device a certificate.** Issue it a client certificate (`clientAuth`) from a CA listed in
   [`client_ca_file`](../../reference/config/port49d.md#tls_listener-client_ca_file). The certificate must name the device
   ([how a device is identified](../../install/tls.md#how-a-device-is-identified)). If the device sends only its leaf certificate, put the
   issuing CA in [`intermediates_file`](../../reference/config/port49d.md#tls_listener-intermediates_file).
2. **Install it on the device.** How is on the device's page: [Set up a device](../../install/device/index.md). Each page has a
   TLS configuration file and says where the certificate goes.
3. **Add the TLS server on the device, beside the old one.** Set its port explicitly. With no port set, platforms differ: IOS
   XE uses 6049, EOS 300, and Junos, NX-OS and XRd 49. The TLS listener is on 300 unless you changed
   [`tls_listener.listen`](../../reference/config/port49d.md#tls_listener-listen). Don't remove the old server yet.
4. **Check port49d is listening.** On the port49d server, `port49_tls_server_certificate_lifetime_left_ratio` on the metrics
   port is above 0 while the server certificate is in date.
5. **Tell port49 the device is on TLS.**
    - **A file:** set [`transport: tls`](../../reference/config/inventory.md#devices-transport) on the device, in the
      inventory file.
    - **NetBox or Nautobot:** write `tls` in the device's [transport field](#move-one-device), then
      run `sudo port49-inventory sync`.

    ```yaml title="inventory.yaml"
    devices:
      - {name: leaf1, platform: arista_eos, addresses: [192.0.2.1], transport: tls}
    ```

    You should see port49d's log say `inventory reloaded` within a minute.

6. **Log in through the device.** Run [`port49 ssh`](../../reference/commands/port49.md#port49-ssh) to it. You should get a session.
   port49d's decision log has a record for the login that names the device and has `device.transport: tls`.
7. **Remove the shared-key server from the device**, and log in once more before you close the console.

## If it doesn't work

- The device is declined with `identity_mismatch`: its certificate doesn't name it. Check the name, or the
  [`dns_suffixes`](../../reference/config/port49d.md#tls_listener-device_identity-dns_suffixes) a name needs.
- The device can't reach the TLS port: check the firewall to the port from step 3.
- Anything else: the TLS reasons are in the [`tls_outcome` table](../../reference/decision-log.md#tls_outcome).

??? info "Rules that apply to the move"
    - A sync that flips a device from `tls` to `tcp` is recorded `transport_changed`
      ([alert](../../reference/alerts.md#port49_inventory_transport_changed)). port49 doesn't block it for up to 3 devices in
      an hour. port49-inventory [holds](held-changes.md) a larger change until someone allows it.
    - Keep the time a device lists both a TLS server and a plain one short (RFC 9887 section 6.1).
    - port49 uses the device name exactly as the source gives it. A device named `leaf-01` with a certificate for
      `leaf-01.example.com` needs `dns_suffixes: [example.com]`. Renaming the device in the source can stop its logins until
      it has a new certificate.

## What each platform does

With no port set, and with a mixed list of a TLS server and a plain one, the platforms differ.

| Platform | Port with none set | Sends | Mixed list, plain server | Falls to local on an ERROR answer |
|---|---|---|---|---|
| IOS XE | 6049 | leaf and intermediate | connection reset before any header | No |
| EOS | 300 | leaf only | connection reset before any header | Yes |
| Junos | 49 | leaf and intermediate | connection reset before any header | Yes, with `password` after `tacplus` |
| NX-OS | 49 | leaf and intermediate | no connection | Yes |
| XRd | 49 | leaf and intermediate | sends plain TACACS+ headers | No |

!!! warning "A device may still send a plain header"
    We haven't tested whether the three that reset the connection would have sent a plain header if the server had
    stayed up. port49 refuses a `tls` device's packet on the RFC 8907 listener, so a device that falls back is not
    served, but its header is on the wire.

??? info "How we tested this"
    The table comes from the lab runs of [L73](../../agents/lab-register.md#l73), and the certificate-name rule above
    from the same runs.

## Devices from NetBox or Nautobot {#synced-transport}

Synced devices use a shared key unless you say otherwise. This page moves a fleet to [TLS](../../install/tls.md) one device at
a time. At the end each device you chose uses TLS and the rest keep their shared key. A fleet that is all on TLS needs only
`transport: tls` on the source, with no custom field.

### Set up the field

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

### Move one device {#move-one-device}

Logins to the device can fail during the move, so keep a local account and the console at hand. On IOS XR the console
[refuses that account too](../../agents/platforms/cisco-ios-xr.md#break-glass-while-port49d-answers) while port49d answers. We haven't
tested what a device does when one of its two servers declines it, or whether it tries the other.

1. Give the device its certificate and start the TLS listener. Then add the TLS server on the device beside the old one, as
   in [Move devices to TLS](move-to-tls.md). Until step 3 below is done, port49d declines the device on
   the TLS port.
2. Write `tls` in the device's field.
3. Wait for the next sync. That can take up to [`interval`](../../reference/config/port49-inventory.md#interval), 10 minutes by
   default, and then port49d's next poll, 30 seconds by default. To start the sync at once, run
   [`port49-inventory sync`](start-a-sync.md#who-may-sync). From then on port49d declines the device on the old port,
   and the [`transport_changed`](../../reference/alerts.md#port49_inventory_transport_changed) alert opens a ticket for the move.
4. Log in. The login's record in the decision log names the device and has `device.transport: tls`. Then remove the old
   server, and log in once more before you close the console.

If the device stays on its shared key, check the spelling of the field's key in [`transport_field`](../../reference/config/port49-inventory.md#sync-transport_field). The service's log says
`no device has a value in` once after each start, so a misspelled key shows no new line when you write `tls`.

### What port49 does with the field {#transport-field-values}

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

### When an empty field can move a device off TLS

An empty field means "use the source's `transport`". If that is `tcp`, a device that was on TLS can fall back to a shared
key. A field that says `tls` stops this. So write `tls` on every TLS device while the source's `transport` is `tcp`.

#### Cases port49 can't see

port49 compares with the last inventory it published. In these three cases it can't tell that the device was on TLS:

- **The service lost its state,** both [`state_dir`](../../reference/config/port49-inventory.md#state_dir) and
  [`mirror_dir`](../../reference/config/port49-inventory.md#mirror_dir), or got a copy back from before the device moved.
  port49d still has the old inventory, so it records `transport_changed` and its
  [alert](../../reference/alerts.md#port49_inventory_transport_changed) fires.
- **You renamed the device and emptied its field.** port49d sees a new device at an old address. The
  [address moved](../../reference/alerts.md#port49_inventory_address_moved) alert pages, and nothing says `transport_changed`.
- **The device left the inventory and came back** with an empty field.

#### Changes you make

- **You move the device to a file source.** There, an entry without `transport` means `tcp`. Write `transport: tls` on it.
- **You write `transport: tcp` and remove `transport_field`.** That moves every device of the source. More than 3 of them are
  [held](held-changes.md) until someone allows it. Leave `transport: tcp` out of the file: without it, losing
  `transport_field` can't move a device off TLS.
