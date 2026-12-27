---
title: Keys and certificates
description: Every key and certificate port49 uses, how long each lasts, what warns you before it ends, and how to replace it.
---

# What you have and when it expires

Every key and certificate that port49 uses, and what happens when one runs out. Put the dates marked "nothing" in
your calendar: port49 doesn't warn about those.

Run the commands on **the port49d server**.

## Certificates

| Certificate | Lasts | What warns you | If it expires | Replace it |
|---|---|---|---|---|
| port49d's and the broker's, for etcd | 365 days in our example | [an alert](../../reference/alerts.md#port49_store_client_cert_expiring), 30 days before | that process can't reach etcd or start again | [Renew](etcd-certificates.md#renew) |
| etcd's three members | 365 days in our example | [an alert](../../reference/alerts.md#port49_store_member_cert_expiring), 30 days before | port49 loses etcd: nobody logs in | [Renew](etcd-certificates.md#renew) |
| etcd's `root` | 365 days in our example | **nothing**; the failed backup [raises an alert](../../reference/alerts.md#port49_backup_job_failed) | the etcd backups stop | [Renew](etcd-certificates.md#renew) |
| etcd's CA | 10 years in our example | [an alert](../../reference/alerts.md#port49_store_ca_cert_expiring), 90 days before | port49d and the broker don't start | [Replace the CA](etcd-certificates.md#replace-the-ca) |
| The broker's web certificate, which people's computers check | as your CA says | [an alert](../../reference/alerts.md#port49_broker_tls_certificate_expiring), 30 days before | nobody can sign in | Replace [`broker.tls_cert_file`](../../reference/config/port49d.md#broker-tls_cert_file) and its key, then restart the broker |
| The issuing CA, if the broker issues certificates | 5 years | [an alert](../../reference/alerts.md#port49_issuing_ca_expiring), 90 days before | sign-ins by OIDC and directory password are refused | [Rotate the issuing CA](issuing-ca.md) |
| port49d's for TLS devices, if you use TLS | as your CA says | [an alert](../../reference/alerts.md#port49_tls_server_certificate_renewal_late), at a third of its life | devices on TLS can't connect | Replace [`tls_listener.cert_file`](../../reference/config/port49d.md#tls_listener-cert_file) and its key. port49d reads them within a minute |
| port49-inventory's, if you run it | 365 days in our example | [an alert](../../reference/alerts.md#port49_inventory_server_cert_expiring), 30 days before | port49 gets no new device list | [Renew](etcd-certificates.md#renew) |

The alerts work only if you [turned on monitoring](../../install/monitoring.md). To read a certificate's end date:

```sh title="On the port49d server"
sudo openssl x509 -in /etc/port49/etcd/port49d.pem -noout -enddate
```

## Keys

These have no end date. Replace one when it leaked, or as often as your own rules say.

| Key | What it does | Replace it |
|---|---|---|
| TACACS+ keys | the TACACS+ secret that port49d shares with your devices | [Rotate a TACACS+ key](device-key.md) |
| Encryption key | encrypts what port49 stores in etcd | [Rotate the encryption key](encryption-key.md) |
| Inventory signing key, if you run port49-inventory | proves that a device list comes from it | [Rotate the inventory signing key](inventory-signing-key.md) |

An old TACACS+ key can have a last day, which you set yourself (`retire_after`). Two
[alerts](../../reference/alerts.md#port49_key_retirement_within_7d) warn before it.

!!! warning "Keep each page's order, and finish one before you start the next"
    Done in another order, these changes can lock people out or make stored records unreadable.

The rules for a key file's owner and mode are on [Secrets manager](../../install/secret-managers.md#the-secret-file-rule).
