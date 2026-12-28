---
title: TLS problems
description: What port49d says when a device's TLS connection fails, what it means, and what to do.
---

# TLS problems

A device that uses [TACACS+ over TLS](../install/tls.md) can't log in. port49d's log says why it refused the
connection.

Run the commands on **the port49d server**.

## Find the reason

Search [port49d's log](index.md#read-the-log) for refused TLS connections. On systemd:

```sh title="On the port49d server"
sudo journalctl -u port49d -b -o cat | jq -cR 'fromjson? | .unvalidated | select(.tls_outcome)'
```

Each line has the device's address, the reason in `tls_outcome`, and a `detail`.

| `tls_outcome` | What is wrong | What to do |
|---|---|---|
| `certificate_expired` | The device's certificate has expired. | Renew it on the device. |
| `unknown_ca` | The certificate isn't from a CA that port49d trusts, for example after you replaced the device CA. | Put the old and the new CA in [`tls_listener.client_ca_file`](../reference/config/port49d.md#tls_listener-client_ca_file) until every device has a new certificate. |
| `identity_mismatch` | The certificate names another device than the inventory has at this address. | Issue the right certificate, or correct the inventory. |
| `sni_mismatch` | The device asks for a server name that isn't in [`server_names`](../reference/config/port49d.md#tls_listener-server_names). | Correct the name on the device or in the setting. |
| `version_refused` | The device doesn't offer TLS 1.3. | Upgrade it, or [set it up over TCP](../install/device/index.md). |
| `status_unavailable` | port49d can't tell whether the certificate is revoked, because the CRL or OCSP server doesn't answer. | Bring that server back. port49d tries again by itself. |
| `handshake_failed` | Often the device refused port49d's own certificate. | Check that it hasn't expired, and that the device trusts its CA. |

[Every reason](../reference/decision-log.md#tls_outcome) is in the reference.

**Is every TLS device refused at once?** port49d's own certificate has probably expired. Replace the file in
[`cert_file`](../reference/config/port49d.md#tls_listener-cert_file). port49d reads it within a minute, without a restart.

**No TLS line for the device?** Look for `transport_mismatch`: the device uses the wrong port, or its inventory entry has the
wrong `transport`. If there is nothing at all, it doesn't reach port49d.

## Break-glass is refused too {#ios-xe-and-a-down-store}

When port49's store fails, IOS XE and IOS XR refuse break-glass until port49d closes its port, about 6 seconds later. Then it
works over SSH. If it doesn't, [stop port49d](break-glass.md#no-token-way-in).
