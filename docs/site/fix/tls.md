---
title: TLS problems
description: What port49d says when a device's TLS connection fails, what it means, and what to do.
---

# TLS problems

Use this page when a device that uses TACACS+ over TLS ([RFC 9887](../install/tls.md)) cannot log in. Find what
port49d says, and what to do about it. Each row is one case.

| You see | What it means | What to do |
|---|---|---|
| A device's certificate expired | `tls_refused` with `certificate_expired`, naming the device; `port49_tls_handshakes_total{outcome="certificate_expired"}`. Before it expired, `port49_tls_device_certificate_lifetime_left_ratio` below 0.33. | Renew it on the device. |
| A device stopped renewing a short-lived certificate | One line a day naming it, in the last third of its life. | Fix its enrolment. |
| The device CA rotated | `unknown_ca` per device once [`client_ca_file`](../reference/config/port49d.md#tls_listener-client_ca_file) lost the old CA. Open connections close at their next packet. | In `port49d.yaml`, keep both CAs in `tls_listener.client_ca_file` until every device has re-enrolled and `outcome="unknown_ca"` is at zero. |
| The CRL is unreachable | After `nextUpdate`: `tls_listener: certificate status: CRL ...` lines and `status_unavailable` records. `port49_cert_status_unavailable_total{component="tls_listener"}`. | Restore the CRL source. A failed source is retried from 30 seconds, doubling up to `refresh_interval`. |
| A device speaks TLS 1.2 only | `version_refused`: "offered 303; RFC 9887 requires TLS 1.3". | Upgrade it, or set it back to `transport: tcp`. |
| A device on the wrong port or transport | `transport_mismatch` naming the device and its record's transport. | Correct the server port or the record's `transport`. |
| SNI mismatch | `sni_mismatch`, "asked for server name X". A decline, no strike. | Correct the device's server name, or `server_names`. |
| A device probes the port and hangs up | No record and no strike; `port49_connection_events_total{event="closed_before_hello"}` counts it. IOS XR does this to test the server. | None. A connection that stays open and silent is still `handshake_timeout`. |
| The certificate names another device | `identity_mismatch`, naming what the certificate carried and what was wanted. | Reissue it, or fix the inventory name or address. |
| port49d's own certificate expired | "server certificate ... expired"; `port49_tls_server_certificate_lifetime_left_ratio` below 0. Every handshake is recorded `handshake_failed` and struck. | Replace `cert_file`; it is picked up within `reload_interval`. The strikes lapse on their own. |

## IOS XE and a down store {#ios-xe-and-a-down-store}

!!! warning "A store outage can lock out the local account"
    On IOS XE and XRd over TLS, a store outage that makes port49d tell the device it has a problem also locks out
    the device's local [break-glass](../reference/words-we-use.md) account. The console is no way in on IOS XE as its
    file ships, and on IOS XR the console is refused too. Wait, or stop port49d: [Get in with break-glass](break-glass.md).

port49d reports the problem only until it closes its listeners, about 5.5 seconds at the defaults. After that
the device uses its local login ([etcd is down, full or damaged](etcd.md#when-the-session-store-is-the-one-that-is-down)).
