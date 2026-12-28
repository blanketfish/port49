---
title: Keys and certificates
description: Every key and certificate port49 uses, how long each lasts, what warns you before it ends, and how to replace it.
---

# What you have and when it expires

Every key and certificate that port49 uses, and what happens when one runs out. Put the dates marked "nothing" in
your calendar: port49 doesn't warn about those.

Run the commands on **the port49d server**.

The paths are those of a systemd install. With containers, the files are under `local/`. With Helm, they are in the Secrets that `values.yaml` names.

## Certificates

| Certificate | Where | If it ends | What warns you | Replace it |
|---|---|---|---|---|
| port49d's and the broker's, for etcd | `/etc/port49/etcd/` | Open connections go on. After the next restart or broken connection, nobody can log in | [an alert, 30 days before](../../reference/alerts.md#port49_store_client_cert_expiring) | [Renew](etcd-certificates.md#renew). [If it leaked](etcd-certificates.md#leaked) |
| etcd's three members | `/etc/etcd/pki/` | The same | [an alert, 30 days before](../../reference/alerts.md#port49_store_member_cert_expiring) | [Renew](etcd-certificates.md#renew). [If it leaked](etcd-certificates.md#leaked) |
| etcd's `root` | where the backup job runs | The etcd backups stop | **nothing**. The failed backup raises an alert with [systemd](../../reference/alerts.md#port49_backup_unit_failed) and [Helm](../../reference/alerts.md#port49_backup_job_failed), and none with containers | [Renew](etcd-certificates.md#renew). [If it leaked](etcd-certificates.md#leaked) |
| etcd's CA | `ca.pem` beside each of these | port49d and the broker don't start | [an alert, 90 days before](../../reference/alerts.md#port49_store_ca_cert_expiring) | [Replace the CA](etcd-certificates.md#replace-the-ca). [If it leaked](etcd-certificates.md#leaked) |
| The broker's HTTPS certificate | `/etc/port49/broker/broker.pem` | Everyone's session ends, and nobody gets a login token | [an alert, 30 days before](../../reference/alerts.md#port49_broker_tls_certificate_expiring) | [Replace it](broker-certificate.md). [If it leaked](broker-certificate.md#leaked) |
| The CA of that certificate | people's computers and scripts | The same | **nothing** | [Move to another CA](broker-certificate.md#another-ca). [If it leaked](broker-certificate.md#leaked) |
| The issuing CA, for sign-in with OIDC or a directory password | `/var/lib/port49-broker/`, or with Helm the Secret `port49-issuing-ca` | The broker starts, but refuses these sign-ins | [an alert, 90 days before](../../reference/alerts.md#port49_issuing_ca_expiring) | [Rotate the issuing CA](issuing-ca.md). [If it leaked](issuing-ca.md#leaked) |
| The CA of people's certificates | `/etc/port49/broker/client-ca.pem` | Everyone with a certificate is refused | **nothing** | [Replace the CA](../../install/sign-in/client-certificate.md#replace-the-ca) |
| The CA of scripts' certificates | `/etc/port49/broker/workload-ca.pem` | Every script with a certificate is refused | **nothing** | [Replace the CA](../../install/script-identities.md#replace-the-ca) |
| The CA of the directory (LDAP or AD) | `/etc/port49/directory/ca.pem` | Password sign-ins fail. Other logins use saved groups for 4 hours | [an alert](../../reference/alerts.md#port49_directory_server_down) | [Change it](../../install/sign-in/groups.md#change-the-password) |
| The CA of your identity provider | `/etc/port49/idp-ca.pem` | OIDC sign-ins fail | [an alert](../../reference/alerts.md#port49_oidc_keys_stale) | [Change it](../../install/sign-in/oidc.md) |
| port49d's, for TLS devices | `/etc/port49/tls/server.pem` | Devices on TLS can't connect | [an alert, at a third of its life](../../reference/alerts.md#port49_tls_server_certificate_renewal_late) | [Replace it](../../install/tls.md#replace). [If it leaked](../../install/tls.md#leaked) |
| The CA of the devices' certificates | `/etc/port49/tls/device-ca.pem` | Devices on TLS are refused | **nothing** | [Replace it](../../install/tls.md#replace) |
| port49-inventory's | `/etc/port49-inventory/` | port49 gets no new device list, and goes on with the one it has | [an alert, 30 days before](../../reference/alerts.md#port49_inventory_server_cert_expiring) | [Renew](etcd-certificates.md#renew). [If it leaked](../../troubleshoot/inventory-key.md#new-name) |
| The CA of NetBox or Nautobot, and the webhook's certificate | `/etc/port49-inventory/` | Syncs or webhooks fail | [an alert](../../reference/alerts.md#port49_inventory_sync_failing) for syncs, **nothing** for webhooks | [Replace them](source-token.md#certificates). [If it leaked](source-token.md#certificates) |
| Yubico's certificates, which prove that a YubiKey is genuine | `/usr/share/port49/` | Admin commands and touches are refused | [an alert](../../reference/alerts.md#port49_issue_touch_attestation_refused) | [Get them again](../../agents/sign-in.md#attestation-roots) |

The alerts work only if you [turned on monitoring](../../install/monitoring.md). To read a certificate's end date:

```sh title="On the port49d server"
sudo openssl x509 -in /etc/port49/etcd/port49d.pem -noout -enddate
```

## Keys and passwords

These have no end date. Replace one when it leaked, or as often as your own rules say.

| Secret | Where | If it is wrong or lost | What warns you | Replace it |
|---|---|---|---|---|
| TACACS+ keys, shared with your devices | `/etc/port49/keys/` | Devices with another key can't log anyone in through port49 | [an alert](../../reference/alerts.md#port49_key_secret_files_changed) | [Rotate a TACACS+ key](device-key.md). [If it leaked](device-key.md#leaked) |
| Encryption key, for what port49 stores in etcd | `/etc/port49/secrets/` | Stored records can't be read | [an alert](../../reference/alerts.md#port49_crypt_store_key_unknown) | [Rotate the encryption key](encryption-key.md). [If it leaked](encryption-key.md#leaked) |
| Inventory signing key | `/etc/port49-inventory/signing/` | port49 refuses new device lists | [an alert](../../reference/alerts.md#port49_inventory_bundle_refused) | [Rotate the inventory signing key](inventory-signing-key.md). [If it leaked](inventory-signing-key.md#leaked) |
| Token for NetBox or Nautobot | `/etc/port49-inventory/source-token` | Syncs fail, and logins go on | [an alert](../../reference/alerts.md#port49_inventory_sync_failing) | [Replace the token](source-token.md). [If it leaked](source-token.md#leaked) |
| Webhook secret | `/etc/port49-inventory/webhook-secret` | Changes arrive only with the next planned sync | **nothing** | [Replace it](source-token.md#webhook-secret). [If it leaked](source-token.md#leaked) |
| The broker's password, keytab or certificate for the directory | `/etc/port49/directory/` | Password sign-ins fail. Other logins use saved groups for 4 hours | **nothing** at once | [Change it](../../install/sign-in/groups.md#change-the-password) |
| Velero's `repository-password` | the cluster and your copy | The backups can't be read | **nothing** | [If it leaks](../../install/velero.md#repository-password) |
| Break-glass passwords | on the devices | You can't get in when port49 is down | **nothing** | [Where to keep them](../../install/device/index.md#break-glass-password) |

An old TACACS+ key can have a last day, which you set yourself (`retire_after`). Two
[alerts](../../reference/alerts.md#port49_key_retirement_within_7d) warn before it.

!!! warning "Keep each page's order, and finish one before you start the next"
    Done in another order, these changes can lock people out or make stored records unreadable.

**If a key leaked, a new one doesn't always shut the old one out.** Follow "If it leaked" in the last column.

The rules for a key file's owner and mode are on [Secrets manager](../../install/secret-managers.md#the-secret-file-rule).
