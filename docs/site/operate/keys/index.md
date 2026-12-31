---
title: Keys and certificates
description: Every key and certificate port49 uses, how long each lasts, what warns you before it ends, and how to replace it.
---

# What you have and when it expires

Every key and certificate that port49 uses, and what happens when one runs out. The alerts work only if you
[turned on monitoring](../../install/monitoring.md). Put the dates marked "nothing" in your calendar.

Run the commands on **the port49d server**.

The paths are those of a systemd install. With containers, the files are under `local/`. With Helm, they are in the Secrets that `values.yaml` names.

## Certificates

| Certificate | Where | If it ends | What warns you | Replace it |
|---|---|---|---|---|
| port49d's and the broker's, for etcd | `/etc/port49/etcd/` | Open connections go on. When port49 can't connect again, nobody can log in | [`port49_store_client_cert_expiring`](../../reference/alerts.md#port49_store_client_cert_expiring), 30 days before | [Renew](etcd-certificates.md#renew). [If it leaked](etcd-certificates.md#leaked) |
| etcd's three members | `/etc/etcd/pki/` | The same | [`port49_store_member_cert_expiring`](../../reference/alerts.md#port49_store_member_cert_expiring), 30 days before | [Renew](etcd-certificates.md#renew). [If it leaked](etcd-certificates.md#leaked) |
| etcd's `root` | where the backup job runs | The etcd backups stop | **nothing**. The failed backup raises [`port49_backup_unit_failed`](../../reference/alerts.md#port49_backup_unit_failed) with systemd and [`port49_backup_job_failed`](../../reference/alerts.md#port49_backup_job_failed) with Helm, and no alert with containers | [Renew](etcd-certificates.md#renew). [If it leaked](etcd-certificates.md#leaked) |
| etcd's CA | `ca.pem` beside each of these | The same, and port49d and the broker don't start | [`port49_store_ca_cert_expiring`](../../reference/alerts.md#port49_store_ca_cert_expiring), 90 days before | [Replace the CA](etcd-certificates.md#replace-the-ca). [If it leaked](etcd-certificates.md#leaked) |
| The broker's HTTPS certificate | `/etc/port49/broker/broker.pem` | Everyone's session ends, and nobody gets a login token | [`port49_broker_tls_certificate_expiring`](../../reference/alerts.md#port49_broker_tls_certificate_expiring), 30 days before | [Replace it](broker-certificate.md). [If it leaked](broker-certificate.md#leaked) |
| The CA of that certificate | people's computers and scripts | The same | **nothing** | [Move to another CA](broker-certificate.md#another-ca). [If it leaked](broker-certificate.md#leaked) |
| The issuing CA, for sign-in with OIDC or a directory password | `/var/lib/port49-broker/`, or with Helm the Secret `port49-issuing-ca` | The broker starts, but refuses these sign-ins | [`port49_issuing_ca_expiring`](../../reference/alerts.md#port49_issuing_ca_expiring), 90 days before. [`port49_issuing_ca_missing`](../../reference/alerts.md#port49_issuing_ca_missing), once it ended or its files are gone | [Rotate the issuing CA](issuing-ca.md). [If it leaked](issuing-ca.md#leaked) |
| The CA of people's certificates | `/etc/port49/broker/client-ca.pem` | Everyone with a certificate is refused | [`port49_trusted_ca_expiring`](../../reference/alerts.md#port49_trusted_ca_expiring), 90 days before | [Replace the CA](../../install/sign-in/client-certificate.md#replace-the-ca) |
| The CA of scripts' certificates | `/etc/port49/broker/workload-ca.pem` | Every script with a certificate is refused | [`port49_trusted_ca_expiring`](../../reference/alerts.md#port49_trusted_ca_expiring), 90 days before | [Replace the CA](../../install/script-identities.md#replace-the-ca) |
| The CA of the directory (LDAP or AD) | `/etc/port49/directory/ca.pem` | Password sign-ins fail. Other logins use saved groups for 4 hours | [`port49_directory_server_down`](../../reference/alerts.md#port49_directory_server_down), 10 minutes after port49 lost the directory | [Change it](../../install/sign-in/groups.md#change-the-password) |
| The CA of your identity provider | `/etc/port49/idp-ca.pem` | OIDC sign-ins fail once the provider's signing keys that port49 saved are 24 hours old ([`jwks_max_age`](../../reference/config/port49d.md#broker-identity-jwks_max_age)) | [`port49_oidc_keys_stale`](../../reference/alerts.md#port49_oidc_keys_stale), 12 hours after port49 last reached the provider | [Change it](../../install/sign-in/oidc.md) |
| port49d's, for TLS devices | `/etc/port49/tls/server.pem` | Devices on TLS can't connect | [`port49_tls_server_certificate_renewal_late`](../../reference/alerts.md#port49_tls_server_certificate_renewal_late), when a third of its life is left. [`port49_tls_server_certificate_expired`](../../reference/alerts.md#port49_tls_server_certificate_expired), once it ended | [Replace it](../../install/tls.md#replace). [If it leaked](../../install/tls.md#leaked) |
| The CA of the devices' certificates | `/etc/port49/tls/device-ca.pem` | Devices on TLS are refused | [`port49_trusted_ca_expiring`](../../reference/alerts.md#port49_trusted_ca_expiring), 90 days before | [Replace it](../../install/tls.md#replace) |
| Each device's own, for TLS | on the device | port49 logins on that device fail | [`port49_tls_device_certificate_renewal_late`](../../reference/alerts.md#port49_tls_device_certificate_renewal_late), when a third of its life is left | [Give it a new one](../../install/tls.md#replace) |
| Each person's own | on their computer or security key | They can't sign in | **nothing** | Your CA gives them a new one |
| Each script's own | where the script runs | The script gets no tokens | [`port49_workload_certificates_renewal_late`](../../reference/alerts.md#port49_workload_certificates_renewal_late), when the script uses it with a quarter of its life left | [Script and machine identities](../../install/script-identities.md) |
| port49-inventory's | `/etc/port49-inventory/` | port49 gets no new device list, and goes on with the one it has | [`port49_inventory_server_cert_expiring`](../../reference/alerts.md#port49_inventory_server_cert_expiring), 30 days before | [Renew](etcd-certificates.md#renew). [If it leaked](../../troubleshoot/inventory-key.md#new-name) |
| The webhook's, if you gave it one of its own | `/etc/port49-inventory/` | Changes arrive only with the next planned sync | [`port49_inventory_server_cert_expiring`](../../reference/alerts.md#port49_inventory_server_cert_expiring), 30 days before | [Replace it](source-token.md#certificates). [If it leaked](source-token.md#certificates) |
| The CA of NetBox or Nautobot | `/etc/port49-inventory/` | Syncs fail, and logins go on | [`port49_inventory_sync_failing`](../../reference/alerts.md#port49_inventory_sync_failing), 10 minutes after the first failed sync | [Replace it](source-token.md#certificates). [If it leaked](source-token.md#certificates) |
| Yubico's certificates, which prove that a YubiKey is genuine | `/usr/share/port49/` | The shipped ones last until 2052. Without the file, admin commands are refused with `no attestation roots are loaded` | **nothing** | [Put the file back](../../troubleshoot/admin-command-refused.md#attestation-roots) |

To read a certificate's end date:

```sh title="On the port49d server"
sudo openssl x509 -in /etc/port49/etcd/port49d.pem -noout -enddate
```

## Keys and passwords

These have no end date. Replace one when it leaked, or as often as your own rules say.

| Secret | Where | If it is wrong or lost | What warns you | Replace it |
|---|---|---|---|---|
| TACACS+ keys, shared with your devices | `/etc/port49/keys/` | Devices with another key can't log anyone in through port49 | [`port49_key_secret_files_changed`](../../reference/alerts.md#port49_key_secret_files_changed), 10 minutes after a key's file was changed or removed | [Rotate a TACACS+ key](device-key.md). [If it leaked](device-key.md#leaked) |
| Encryption key, for what port49 stores in etcd | `/etc/port49/secrets/` | Stored records can't be read | [`port49_crypt_store_key_unknown`](../../reference/alerts.md#port49_crypt_store_key_unknown) | [Rotate the encryption key](encryption-key.md). [If it leaked](encryption-key.md#leaked) |
| Inventory signing key | `/etc/port49-inventory/signing/` | port49 refuses new device lists | [`port49_inventory_bundle_refused`](../../reference/alerts.md#port49_inventory_bundle_refused), after 5 minutes | [Rotate the inventory signing key](inventory-signing-key.md). [If it leaked](inventory-signing-key.md#leaked) |
| Token for NetBox or Nautobot | `/etc/port49-inventory/source-token` | Syncs fail, and logins go on | [`port49_inventory_sync_failing`](../../reference/alerts.md#port49_inventory_sync_failing), after 10 minutes | [Replace the token](source-token.md). [If it leaked](source-token.md#leaked) |
| Webhook secret | `/etc/port49-inventory/webhook-secret` | Changes arrive only with the next planned sync | **nothing** | [Replace it](source-token.md#webhook-secret). [If it leaked](source-token.md#leaked) |
| The broker's password, keytab or certificate for the directory | `/etc/port49/directory/` | Password sign-ins fail. Other logins use saved groups for 4 hours | For a certificate, [`port49_directory_client_cert_expiring`](../../reference/alerts.md#port49_directory_client_cert_expiring), 30 days before. For a password that stopped working, [`port49_directory_server_down`](../../reference/alerts.md#port49_directory_server_down), 10 minutes after the directory refused it | [Change it](../../install/sign-in/groups.md#change-the-password) |
| Velero's `repository-password` | the cluster and your copy | The backups can't be read | **nothing** | [If it leaks](../../install/velero.md#repository-password) |
| Break-glass passwords | on the devices | You can't get in when port49 is down | **nothing** | [Where to keep them](../../install/device/index.md#break-glass-password) |

An old TACACS+ key can have a last day, which you set yourself (`retire_after`). Two alerts
warn before it if a device still uses the key: [`port49_key_retirement_within_7d`](../../reference/alerts.md#port49_key_retirement_within_7d) and [`port49_key_retirement_within_1d`](../../reference/alerts.md#port49_key_retirement_within_1d).

**You replaced a file, and port49 doesn't use the new one?** For the certificates for etcd, the broker's HTTPS certificate and the login to the directory,
[`port49_changed_file_not_in_use`](../../reference/alerts.md#port49_changed_file_not_in_use) tells you after 10 minutes. port49 goes on with the old one meanwhile.

!!! warning "Keep each page's order, and finish one before you start the next"
    Done in another order, these changes can lock people out or make stored records unreadable.

**If a key leaked, a new one doesn't always shut the old one out.** Follow "If it leaked" in the last column.

The rules for a key file's owner and mode are on [Secrets manager](../../install/secret-managers.md#the-secret-file-rule).
