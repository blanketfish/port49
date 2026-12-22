---
title: What to back up
description: Everything port49 needs a copy of, where each is kept, and why.
---

# What to back up {#what-to-back-up}

This page lists what to keep a copy of, so that you can restore port49. To turn the backup jobs on, see
[Turn on backups and monitoring](../install/backups-and-monitoring.md). To restore, see
[Restore from a backup](restore.md).

All three deployments ([systemd](systemd/install.md), [containers](containers/install.md),
[Helm](helm/install.md)) keep the same things. Only the paths differ. Each etcd cluster has its own snapshot:
the directory's, and each region's session etcd.

| What | systemd | Containers | Helm |
|---|---|---|---|
| etcd data of every cluster | the hourly `port49-etcd-snapshot` timer, from an etcd host | each `etcd-N-data` volume | the `port49-etcd-snapshot` CronJob (`examples/backup-cronjob.yaml`) |
| [`broker.state_dir`](../reference/config/port49d.md#broker-state_dir) of **every** broker | `/var/lib/port49-broker` | the `broker-state` volume | one PVC per broker replica, `state/` inside it |
| port49d's accounting spool and `<accounting.spool_path>.restore.json` | `/var/spool/port49d` | the `port49d-spool` volume | the port49d PVC (`/var/spool/port49d/data`) |
| port49-inventory's [`state_dir`](../reference/config/port49-inventory.md#state_dir) (optional) | `/var/lib/port49-inventory` | the `inventory-state` volume | the claim `data-<release>-inventory-0` |
| port49-inventory's signing key | `/etc/port49-inventory/signing` | `local/port49-signing.tar`, from [First sync](first-sync.md#4-start-it) | `signing.key` in the Secret `port49-inventory` |
| Memory store only: the directory holding [`broker.revocations_file`](../reference/config/port49d.md#broker-revocations_file) | the directory of `broker.revocations_file` | same | same |
| The enrollment store of a `directory_password` verifier | the daily `port49-enrollments-export` timer, on a broker host | no job is shipped: run [`port49-broker export-enrollments --out FILE`](../reference/commands.md#port49-broker-export-enrollments) from your scheduler | the chart's `backup.enrollments` CronJob (off by default) |

Why each is on the list:

- **etcd data:** the revocation marks, second factors, the links from principals to directory entries, and
  sessions. A snapshot holds the plaintext index (principal, device, username, certificate, `sid`): guard it
  as the store itself.
- **`broker.state_dir`:** `marks.json` puts back the revocations a restore lost, and `witness.json` is how a
  broker tells a restore. When the broker issues certificates it also holds `issuing-ca.pem` and
  `issuing-ca.key`. That CA is the private key your devices trust: whoever reads the backup can issue
  certificates.
- **The spool and `restore.json`:** `restore.json` is port49d's record of the store's last state, so a
  restart still knows the store was restored. Two port49d with spools in one directory each keep their own
  record. The copies of the policy and the inventory file (`.last_policy.yaml`, `.last_inventory.yaml`) and
  `.last_run.json` beside them need no restore. port49d uses them only if the file on disk is one it refused,
  or to check the first inventory after a move to the inventory service.
- **port49-inventory's `state_dir`:** optional. It has the last inventory and the record of changes that
  port49-inventory compares the next sync with. Without it, the service reads all devices again:
  [If port49-inventory doesn't start](../fix/inventory-key-put-back.md#service-does-not-start). After a restore, start the
  service only when it can read NetBox or Nautobot: [Held changes](../admin/inventory-held-changes.md#held-changes) says why.
- **The signing key:** port49-inventory signs each device list with it, and port49d and the broker take only
  lists signed with it. Without a copy, a lost key means [a new one](../fix/inventory-key-new-signing.md#new-signing-key). Keep
  it in another place than the key of the service's certificate, because whoever has both can give port49d
  other devices. The certificate's key needs no backup: you can issue a new certificate.
- **The memory store's directory:** the broker runs inside port49d and keeps its state beside the revocations
  file. That is the marks, `enrollments.json` (the sealed enrollment store), the CRLs it verified, and
  `issuing-ca.pem` and `issuing-ca.key` (with `-next` or `-previous` copies during a CA rotation). Whoever
  reads the backup can issue certificates. On etcd the store keeps the marks and none of this applies.
- **The enrollment store:** second factors. On etcd it is sealed records in the directory store. On the memory
  store it is `enrollments.json`, above.

The configuration, the policy and the secrets are not on this list: they are in your configuration management
and your secrets manager. Three cautions:

- **Protect port49d's spool directory like the policy file.** Whoever can write there as port49d's user can
  decide which policy port49d uses at its next start. port49d doesn't use copies that another user owns or
  can write.
- **Keep every key that sealed a backup's records.** Records in an etcd snapshot, a Velero backup or an
  enrollments export stay sealed under the `encryption:` key current when they were written. Keep every old
  key file, offline, as long as any backup holding its records is kept.
  [Key rotation](../admin/key-rotation-encryption-waits.md#backups-and-exports-need-every-key-that-sealed-their-records)
  has the rule and what a missing key costs. An enrollments export seals only its envelope under
  the key current at export time.
- **Back up `broker.state_dir` with the broker's host, not from a different moment.** The broker whose
  `state_dir` survived the restore puts back the revocations the store lost, so the steps start it first.
