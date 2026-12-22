---
title: Move a device to TLS
description: Move one device from the shared key on the TACACS+ port to TLS, with the old server kept until the new one works.
---

# Move a device to TLS

This page moves one device from a shared key (RFC 8907, TCP port 49) to TACACS+ over TLS (RFC 9887). At the end the device
logs in through the TLS listener and the shared-key server is gone from its configuration. It takes about half an hour for
the first device. [TLS](tls.md) explains how the listener works and how a device is identified.

Keep a local account and the console at hand. Logins to the device can fail during the move.

## Steps

1. Issue the device a client certificate (`clientAuth`) from a CA in [`client_ca_file`](../reference/config/port49d.md#tls_listener-client_ca_file).
   Name the device by its inventory name or address. If the device sends only its leaf certificate, put the issuing CA in
   [`intermediates_file`](../reference/config/port49d.md#tls_listener-intermediates_file).
2. Start the TLS listener beside the RFC 8907 one ([Turn the listener on](tls.md#turn-the-listener-on)).
3. On the device, add the TLS server and set its port explicitly. Platforms differ when none is set: see
   [the table](#what-each-platform-does-with-no-port-set).
4. Tell port49 the device is on TLS. In an inventory file, set `transport: tls` on the device
   ([`devices.transport`](../reference/config/inventory.md#devices-transport)). For devices from NetBox or Nautobot, write
   `tls` in its [transport field](../admin/inventory-tls.md#move-one-device). From then on port49d declines the device on
   port 49 and serves it on the TLS port.
5. Log in to the device. The decision log's record names the device and has `device.transport: tls`.
6. Remove the shared-key server from the device, and log in once more before you close the console.

!!! note "The name in NetBox or Nautobot must match the certificate"
    port49 uses the device name exactly as the source gives it. The certificate must carry that name, that name plus one of
    your `device_identity.dns_suffixes`, or one of the device's addresses. A device named `leaf-01` with a certificate for
    `leaf-01.example.com` needs `dns_suffixes: [example.com]`. Renaming the device in the source can stop its logins until
    it has a new certificate.

Keep the time a device lists both a TLS server and a plain one short (RFC 9887 section 6.1). A sync that flips a device from
`tls` to `tcp` is recorded `transport_changed` ([alert](../reference/alerts.md#port49_inventory_transport_changed)). port49
doesn't block it for up to 3 devices in an hour. port49-inventory [holds](../admin/inventory-held-changes.md) a larger change
until someone allows it.

## What each platform does with no port set {#what-each-platform-does-with-no-port-set}

| Platform | Port with none set | Sends | Mixed list, plain server | Falls to local on an ERROR answer |
|---|---|---|---|---|
| IOS XE | 6049 | leaf and intermediate | connection reset before any header | No |
| EOS | 300 | leaf only | connection reset before any header | Yes |
| Junos | 49 | leaf and intermediate | connection reset before any header | Yes, with `password` after `tacplus` |
| NX-OS | 49 | leaf and intermediate | no connection | Yes |
| XRd | 49 | leaf and intermediate | sends plain TACACS+ headers | No |

We haven't tested whether the three that reset would have sent a header had the server stayed up. port49 refuses a `tls`
device's packet on the RFC 8907 listener, so a device that falls back is not served, but it is a header on the wire.

??? info "How we tested this"
    The [L73](../reference/lab-register.md#l73) runs.
