---
title: TLS
description: Running TACACS+ over TLS (RFC 9887) on port 300, the certificates it needs, and what an operator sees when one is wrong.
---

# TLS

This page turns on TACACS+ over TLS (RFC 9887). At the end, devices that support it prove who they are with a certificate,
and there is no shared key to rotate. It takes about 30 minutes, plus the time to issue each device a certificate. You need a
working port49d and a CA for your devices' certificates.

port49 can listen on two ports: 49 for classic TACACS+ with a shared key, and 300 for TLS. Each device uses one of them.
port49 expects classic TACACS+ unless the device's inventory entry says `transport: tls`:

```yaml title="/etc/port49/inventory.yaml"
devices:
  - {name: leaf1, platform: arista_eos, addresses: [192.0.2.1]}                   # classic, port 49
  - {name: edge1, platform: cisco_iosxe, addresses: [192.0.2.21], transport: tls}  # TLS, port 300
```

!!! note "Devices from NetBox or Nautobot"
    To move one device at a time, use a custom field. To move all devices of a source at once, set `transport: tls` on
    the source ([how](../admin/inventory-tls.md#synced-transport)).

| Listener | Config key | Default | Device record |
|---|---|---|---|
| RFC 8907 (obfuscated under a shared key) | `listen` | `:49` | `transport: tcp` (the default) |
| RFC 9887 (TLS 1.3, mutual) | `tls_listener.listen` | `:300` | `transport: tls` |

## Turn the listener on

Run both listeners while you migrate, or only one: [`listen: none`](../reference/config/port49d.md#listen) serves TLS alone. port49d refuses a file with neither
listener, and the two may not use one address.

First do the part for your install. Then add the `tls_listener:` block below, and look for the check at the end of this section.

=== "systemd"

    Uncomment [`tls_listener:`](../reference/config/port49d.md#tls_listener-listen) in `/etc/port49/port49d.yaml`. Put the server certificate chain, its key and
    the device CA in `/etc/port49/tls/`, the key mode 0400 and owned by `port49d`, and open TCP 300 from
    your devices.

=== "Containers"

    The stack ships with port 49 only, and `setup` copies no TLS files, so you mount them yourself. From
    `deploy/compose/`, put the server certificate chain, its key and the device CA in `local/tls/`.

    port49d refuses a file or directory that another user owns or can write. So the directory and the two
    certificates belong to root, and the key to uid 65532, the user port49d runs as:

    ```sh title="On the port49d server, in the Compose folder"
    sudo install -d -o root -g root -m 0755 local/tls
    sudo install -o root -g root -m 0644 server.pem device-ca.pem local/tls/
    sudo install -o 65532 -g 65532 -m 0400 server-key.pem local/tls/
    ```

    In `compose.yaml`, under the `port49d` service, add `- ./local/tls:/run/port49/tls:ro` to `volumes:` and
    `- <host address>:300:300` under `ports:`, with the address your devices dial. Add the `tls_listener:` block to
    `config/port49d.yaml` with the paths under `/run/port49/tls/`, and run `docker compose up -d`.

=== "Helm"

    Set `tlsListener.enabled: true` and `tlsListener.existingSecret` to a Secret holding `tls.crt`,
    `tls.key` and `ca.crt` (the devices' CA). The chart adds port 300 (`tlsListener.port`).

```yaml title="/etc/port49/port49d.yaml"
listen: none
tls_listener:
  listen: ":300"
  cert_file: /etc/port49/tls/server.pem
  key_file: /etc/port49/tls/server-key.pem
  client_ca_file: /etc/port49/tls/device-ca.pem
  intermediates_file: /etc/port49/tls/device-intermediates.pem
  state_dir: /var/lib/port49
  certificate_status:
    crls:
      - name: device_ca
        url: https://pki.example.net/device-ca.crl
        issuer_file: /etc/port49/tls/device-ca.pem
```

What the files are:

- [`cert_file`](../reference/config/port49d.md#tls_listener-cert_file) holds the server chain, leaf first. Its key must be owned by port49's user or root, with no group or other bit.
- [`client_ca_file`](../reference/config/port49d.md#tls_listener-client_ca_file) holds the anchors a device certificate chains to.
- [`intermediates_file`](../reference/config/port49d.md#tls_listener-intermediates_file) holds the issuing CAs, so a device that sends only its leaf still verifies.
- [`certificate_status`](../reference/config/port49d.md#tls_listener-certificate_status-disabled) is required: CRLs, OCSP, or `disabled: true`. You always write the choice down.

The other keys are in the [reference](../reference/config/port49d.md#tls_listener).

To check, read `port49_tls_server_certificate_lifetime_left_ratio` on port49d's metrics port. It is above 0
while the server certificate is in date.

## How a device is identified

port49d finds the device's inventory record by its source address. The device's certificate must then name that record, by
name or by address (`tls_listener.device_identity.match`, both on by default):

- A `dns_name` equal to the device's inventory `name`, or to the name under a suffix in
  `device_identity.dns_suffixes`, ignoring case and a trailing dot. A wildcard never names a device.
- An `ip_address` that is one of the device's `addresses`.

The common name is never read. A certificate that names another device is refused `identity_mismatch`, and
the detail says what it named and what was wanted. The reason values are in the
[`tls_outcome` table](../reference/decision-log.md#tls_outcome).

Two `tls` devices whose names differ only in upper and lower case are both refused (`tls_name_clash`, named at start).
Rename one.

port49d can't tell two devices apart in two more cases: a `dns_suffixes` clash, and a non-ASCII name with no `ip_address`
match. It declines that device as `identity_mismatch`, with no handshake and no strike, and names it once at start. Rename the
device, or give it an `ip_address` its certificate carries.

## The server certificate

The server certificate must come from a CA the device trusts for nothing else. Devices differ in whether they
check the names in it, so do not count on it. If you want a wildcard in it, confine it to a subdomain only TACACS+
servers use (RFC 9887 section 5.1.6).

!!! warning "Give Junos, NX-OS and XRd a certificate with every name"
    We don't know whether these three check the DNS name or the address in the server certificate. Some of our logins
    failed with a certificate that had only a DNS name, or another address, and we haven't found the cause. Give them a
    certificate that carries every name and address the device might be configured with.

## Junos

Junos makes the client certificate optional, and port49 requires it, so without
`tls mutual-authentication certificate-id` on each server and on accounting a login is refused
`no_client_certificate`. The lines, the SNI behavior and what is unmeasured are on [Juniper Junos](../admin/devices/juniper-junos.md).

## Revocation

`certificate_status` is required, so skipping the check is a choice you wrote down. With CRLs, port49d
fetches each list every `refresh_interval` (10 minutes by default), keeps what it verified in `state_dir`,
and checks OCSP if you configure it. A revoked certificate completes the handshake and is then reset with
no alert, recorded `certificate_revoked`.

When a certificate's status cannot be established (a CRL source down past the list's `nextUpdate`),
`on_unavailable: refuse` (the default) resets the connection after the handshake, recorded
`status_unavailable`. That is a decline, not a strike, so a device falls to its local method at once.
`on_unavailable: allow` admits the connection and says so.

## Migrating a device from `tcp` to `tls`

1. Issue the device a client certificate (`clientAuth`) from a CA in `client_ca_file`, naming the device by
   its inventory name or address. If the device sends only its leaf, put the issuing CA in
   `intermediates_file`.
2. Start the TLS listener beside the RFC 8907 one.
3. On the device, add the TLS server with its port set explicitly: the platforms differ with none set
   (table below).
4. Change the device's inventory `transport` to `tls`. The device is then declined on 49 and served on 300. If the
   device comes from NetBox or Nautobot, write `tls` in its [transport field](../admin/inventory-tls.md#synced-transport).
5. Remove the shared-key server from the device.

!!! note "The name in NetBox or Nautobot must match the certificate"
    port49 uses the device name exactly as the source gives it. The certificate must carry that name, that name plus one
    of your `device_identity.dns_suffixes`, or one of the device's addresses. For example, a device named `leaf-01` with
    a certificate for `leaf-01.example.com` needs `dns_suffixes: [example.com]`. Renaming the device in the source can
    therefore stop its logins until it has a new certificate.

Keep the window in which a device lists both a TLS server and a plain one short (RFC 9887 section 6.1).
A sync that flips a device from `tls` to `tcp` is recorded `transport_changed`
([alert](../reference/alerts.md#port49_inventory_transport_changed)). port49 does not block it for up to 3 devices in an hour.
port49-inventory [holds](../admin/inventory-held-changes.md#held-changes) a larger change until someone allows it.

What each platform does, when you migrate:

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
    The table comes from the lab runs of [L73](../reference/lab-register.md#l73), and the certificate-name warning above
    from the same runs.

## What you see at 3am

| What happened | What port49d says | Fix |
|---|---|---|
| A device's certificate expired | `tls_refused` with `certificate_expired`, naming the device; `port49_tls_handshakes_total{outcome="certificate_expired"}`. Before it expired, `port49_tls_device_certificate_lifetime_left_ratio` below 0.33. | Renew it on the device. |
| A device stopped renewing a short-lived certificate | One line a day naming it, in the last third of its life. | Fix its enrolment. |
| The device CA rotated | `unknown_ca` per device once `client_ca_file` lost the old CA. Open connections close at their next packet. | Keep both CAs in `client_ca_file` until every device has re-enrolled and `outcome="unknown_ca"` is at zero. |
| The CRL is unreachable | After `nextUpdate`: `tls_listener: certificate status: CRL ...` lines and `status_unavailable` records. `port49_cert_status_unavailable_total{component="tls_listener"}`. | Restore the CRL source. A failed source is retried from 30 seconds, doubling up to `refresh_interval`. |
| A device speaks TLS 1.2 only | `version_refused`: "offered 303; RFC 9887 requires TLS 1.3". | Upgrade it, or set it back to `transport: tcp`. |
| A device on the wrong port or transport | `transport_mismatch` naming the device and its record's transport. | Correct the server port or the record's `transport`. |
| SNI mismatch | `sni_mismatch`, "asked for server name X". A decline, no strike. | Correct the device's server name, or `server_names`. |
| A device probes the port and hangs up | No record and no strike; `port49_connection_events_total{event="closed_before_hello"}` counts it. IOS XR does this to test the server. | None. A connection that stays open and silent is still `handshake_timeout`. |
| The certificate names another device | `identity_mismatch`, naming what the certificate carried and what was wanted. | Reissue it, or fix the inventory name or address. |
| port49d's own certificate expired | "server certificate ... expired"; `port49_tls_server_certificate_lifetime_left_ratio` below 0. Every handshake is recorded `handshake_failed` and struck. | Replace `cert_file`; it is picked up within `reload_interval`. The strikes lapse on their own. |

### IOS XE and a down store

!!! warning "A store outage can lock out the local account"
    On IOS XE and XRd over TLS, a store outage that makes port49 answer `ERROR` also locks out the device's
    local [break-glass](../start/words-we-use.md) account. The console is no way in on IOS XE as its file ships
    ([The console](../admin/devices/cisco-ios-xe-details.md#the-console)), and on IOS XR the
    [console is refused too](../admin/devices/cisco-ios-xr-details.md#break-glass-while-port49d-answers): wait, or stop port49d.

port49d answers `ERROR` only until it closes its listeners, about 5.5 seconds at the defaults. After that
the device uses its local login
([Stores](../fix/etcd.md#when-the-session-store-is-the-one-that-is-down)).

## Reloads

1. An edit to any `tls_listener:` key needs a restart.
2. The certificate, key, CA and intermediates files are re-read every `reload_interval` (1 minute by default)
   and at SIGHUP, so a CA rotation needs no restart.
3. Metrics that carry a `component` label need `sum by (component)` or `ignoring(component)` before a
   division ([alerts notes](../reference/alerts.md#notes)).
