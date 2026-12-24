---
title: Move a device to TLS
description: Move one device from the shared key on the TACACS+ port to TLS, with the old server kept on the device until the new one works.
---

# Move a device to TLS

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
    - **NetBox or Nautobot:** write `tls` in the device's [transport field](move-synced-to-tls.md#move-one-device), then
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
    The table comes from the lab runs of [L73](../../reference/lab-register.md#l73), and the certificate-name rule above
    from the same runs.
