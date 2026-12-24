---
title: Turn on backups
description: Schedule the etcd and enrollment backups, and keep the other things a restore needs, for systemd, containers and Helm.
---

# Turn on backups

This page makes sure you can recover from a lost host and hear about a problem before your devices do. At the end, backups run
on a schedule and each has produced a first file, Prometheus scrapes port49, and the alert rules are loaded. Do it after
[Set up admin access](admin-access.md), and before people depend on port49.

Without backups, a lost host loses the revocations, the enrolled second factors and the issuing CA. Without monitoring, no alert tells you that
etcd's disk is slow or that port49d has stopped. Step 3 lists what each backup holds, and [Restore from a backup](../operate/servers/restore.md) says how to restore.

=== "systemd"

    The unit files are in `/usr/share/doc/port49-server/examples/systemd/`.

=== "Containers"

    The stack ships no backup job, so the schedule is yours to build.

=== "Helm"

    The chart ships one backup CronJob, for the enrollment store, and an example for the etcd snapshot. Both are off until you turn
    them on, and both need a PVC of yours for the files.

## 1. Back up etcd

etcd holds the revocations, the second factors and the sessions. A snapshot is a copy of it at one moment. A snapshot is sensitive: it holds
a plaintext index of principals, devices and sessions, so keep it readable by root only and off the host that runs etcd.

=== "systemd"

    The timer takes a snapshot every hour into `/var/backups/port49` (mode 0700, root's) and keeps two weeks. It must run on an etcd
    server, because it needs etcd's root client certificate.

    1. Install the units. Run this as root on every etcd server:

        ```sh title="On an etcd server"
        cd /usr/share/doc/port49-server/examples/systemd
        install -m 0644 port49-etcd-snapshot.service port49-etcd-snapshot.timer /etc/systemd/system/
        ```
    2. Tell the service where etcd is and which certificate to use. A drop-in is a file, so no editor opens:

        ```sh title="On an etcd server"
        mkdir -p /etc/systemd/system/port49-etcd-snapshot.service.d
        tee /etc/systemd/system/port49-etcd-snapshot.service.d/etcd.conf >/dev/null <<'EOF'
        [Service]
        Environment=ETCDCTL_ENDPOINTS=https://etcd-1.example.com:2379
        Environment=ETCDCTL_CACERT=/etc/etcd/pki/ca.pem
        Environment=ETCDCTL_CERT=<root-client.pem>
        Environment=ETCDCTL_KEY=<root-client-key.pem>
        EOF
        systemctl daemon-reload
        ```
    3. Run it once by hand, and look at the result:

        ```sh title="On an etcd server"
        systemctl start port49-etcd-snapshot.service
        ls -l /var/backups/port49/
        ```

        **You should see:** one `etcd-<date>.db` file, mode 0600.
    4. Turn on the schedule:

        ```sh title="On an etcd server"
        systemctl enable --now port49-etcd-snapshot.timer
        ```
    5. Copy the snapshots off the etcd server, as root, on a schedule of your own. A snapshot that stays on the host is lost with it. For example, from cron on the etcd server:

        ```sh title="On an etcd server"
        rsync -a /var/backups/port49/ backup-host:/srv/backups/port49-etcd/
        ```

    Each run replaces that day's file, so you keep one file per day for 14 days.

=== "Containers"

    The stack ships no backup job, and nothing deletes old snapshots, so the schedule and the clean-up are yours. `snapshot save` takes one endpoint. This command runs `etcdctl` in the `etcd-init` image, with etcd's root certificate from the stack, and writes into a folder only root can read:

    1. Take a snapshot ([`etcdctl snapshot save`](https://etcd.io/docs/v3.6/op-guide/recovery/)):

        ```sh title="On the port49d server, in the Compose folder"
        sudo install -d -m 700 /var/backups/port49
        docker compose run -T --rm --no-deps -v /var/backups/port49:/snap \
          -e ETCDCTL_ENDPOINTS=https://etcd-1:2379 \
          -e ETCDCTL_CACERT=/etcd-root/ca.pem -e ETCDCTL_CERT=/etcd-root/root.pem -e ETCDCTL_KEY=/etcd-root/root-key.pem \
          --entrypoint etcdctl etcd-init snapshot save "/snap/etcd-$(date +%Y%m%dT%H%M%S).db"
        ```

        **You should see:** `Snapshot saved at /snap/etcd-...db`. The file belongs to root, mode 0600.
    2. Run that command from root's cron, once an hour, in the Compose folder.
    3. Copy the files off this host, and delete the ones older than 14 days. A snapshot that stays on the host is lost with it.

=== "Helm"

    1. Adapt `examples/backup-cronjob.yaml`: its names, the PVC and the Secret with etcd's root certificate. Give the PVC a restrictive access mode.
    2. Apply it:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 apply -f deploy/helm/port49/examples/backup-cronjob.yaml
        ```
    3. Run it once by hand and wait for it:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 create job snapshot-check --from=cronjob/port49-etcd-snapshot
        kubectl -n port49 wait --for=condition=complete job/snapshot-check --timeout=300s
        ```

        **You should see:** the Job completes. A failed run leaves `<name>.new`: remove it and the next run goes.

## 2. Back up the enrollment store

Only for directory password sign-in. The enrollment store holds each person's second factor. The export is a file you can restore from
with [`port49 directory import`](../reference/commands/port49.md#port49-directory-import). The store it reads is made once by [`port49-broker init-enrollments`](../reference/commands/port49-broker.md#port49-broker-init-enrollments), in your install guide. The export keeps 14 days. Skip this step otherwise.

=== "systemd"

    1. Install the units, as root on every broker server that serves directory password sign-in:

        ```sh title="On the broker server"
        cd /usr/share/doc/port49-server/examples/systemd
        install -m 0644 port49-enrollments-export.service port49-enrollments-export.timer /etc/systemd/system/
        systemctl daemon-reload
        ```
    2. Run it once by hand, and look at the result:

        ```sh title="On the broker server"
        systemctl start port49-enrollments-export.service
        ls -l /var/backups/port49-broker/
        ```

        **You should see:** one `enrollments-<date>.json` file.
    3. Turn on the schedule:

        ```sh title="On the broker server"
        systemctl enable --now port49-enrollments-export.timer
        ```

=== "Containers"

    Schedule [`port49-broker export-enrollments --out FILE`](../reference/commands/port49-broker.md#port49-broker-export-enrollments) from your own scheduler, on the Docker host. It writes a new file (mode 0600, never replacing one).

=== "Helm"

    1. Turn on the chart's CronJob. It needs a PVC of yours:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
          --set backup.enrollments.enabled=true --set backup.enrollments.claimName=<your PVC>
        ```
    2. Run it once by hand and wait for it:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 create job export-check --from=cronjob/port49-enrollments-export
        kubectl -n port49 wait --for=condition=complete job/export-check --timeout=300s
        ```

        **You should see:** the Job completes. The chart refuses to render the CronJob unless `config.broker.broker.identity.humans`
        has a `directory_password` verifier.

!!! warning "Unmeasured"
    The Helm export has been run only against a freshly initialised store, which holds the creation mark
    and no enrolled person. We haven't tested an export that holds enrolled people. The systemd timer
    has not been run on a real host: run it once by hand before you rely on it.

## 3. Keep the other things a restore needs {#what-to-back-up}

A snapshot is not enough. Copy these off the host, with the same care as the snapshot. Each etcd cluster has its own snapshot: the directory's,
and each region's session etcd. The paths differ by method, and the rest is the same.

| What | systemd | Containers | Helm |
|---|---|---|---|
| etcd data of every cluster | the hourly `port49-etcd-snapshot` timer, from an etcd host | the snapshot of step 1, never a copy of an `etcd-N-data` volume | the `port49-etcd-snapshot` CronJob (`examples/backup-cronjob.yaml`) |
| The sealing key, `encryption.key`, kept offline | `/etc/port49/secrets/encryption.key` | `local/secrets/encryption.key` | `encryption.key` in the Secret `port49-encryption`, and the copy you made at the start |
| [`broker.state_dir`](../reference/config/port49d.md#broker-state_dir) of **every** broker | `/var/lib/port49-broker` | the `broker-state` volume | one PVC per broker replica, `state/` inside it |
| port49d's accounting spool and `<accounting.spool_path>.restore.json` | `/var/spool/port49d` | the `port49d-spool` volume | the port49d PVC (`/var/spool/port49d/data`) |
| port49-inventory's [`state_dir`](../reference/config/port49-inventory.md#state_dir) (optional) | `/var/lib/port49-inventory` | the `inventory-state` volume | the claim `data-<release>-inventory-0` |
| port49-inventory's signing key | `/etc/port49-inventory/signing` | `local/port49-signing.tar`, from [First sync](devices/netbox-nautobot.md#4-start-it) | `signing.key` in the Secret `port49-inventory` |
| Memory store only: the directory holding [`broker.revocations_file`](../reference/config/port49d.md#broker-revocations_file) | the directory of `broker.revocations_file` | same | same |
| The enrollment store of a `directory_password` verifier | the daily `port49-enrollments-export` timer, on a broker host | no job is shipped: run [`port49-broker export-enrollments --out FILE`](../reference/commands/port49-broker.md#port49-broker-export-enrollments) from your scheduler | the chart's `backup.enrollments` CronJob (off by default) |

!!! warning "Keep the sealing key offline, never beside the snapshots"
    Without the sealing key, nobody can open the second factors people enrolled or the other sealed records in etcd, backups included. Whoever reads a snapshot and the key together can open the records. Keep the key's copy where you keep other offline secrets.

??? info "Why each is on the list"

    - **etcd data:** the revocation marks, second factors, the links from principals to directory entries, and
      sessions. A snapshot holds the plaintext index (principal, device, username, certificate, `sid`): guard it
      as the store itself.
    - **`broker.state_dir`:** `marks.json` puts back the revocations a restore lost, and `witness.json` is how a
      broker tells a restore. When the broker issues certificates it also holds `issuing-ca.pem` and
      `issuing-ca.key`. That CA is the private key your devices trust: whoever reads the backup can issue
      certificates.
    - **The spool and `restore.json`:** `restore.json` is port49d's record of the store's last state, so a
      restart still knows the store was restored. Two port49d with spools in one directory each keep their own record.

      The copies of the policy and the inventory file (`.last_policy.yaml`, `.last_inventory.yaml`) and `.last_run.json`
      need no restore. port49d uses them only if the file on disk is one it refused, or to check the first
      inventory after a move to the inventory service.
    - **port49-inventory's `state_dir`:** optional. It has the last inventory and the record of changes that
      port49-inventory compares the next sync with. Without it, the service reads all devices again:
      [If port49-inventory doesn't start](../fix/inventory-key.md#service-does-not-start). After a restore, start the
      service only when it can read NetBox or Nautobot: [Allow a held change](../operate/devices/held-changes.md#held-changes) says why.
    - **The signing key:** port49-inventory signs each device list with it, and port49d and the broker take only
      lists signed with it. Without a copy, a lost key means [a new one](../fix/inventory-key.md#new-signing-key). Keep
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
- **Keep every key that sealed a backup's records.** An etcd snapshot, a Velero backup and an enrollments export stay
  sealed under the `encryption:` key current when they were written. Keep every old key file, offline, as long as any backup holding its
  records is kept. [Before you remove the old encryption key](../operate/keys/encryption-key.md#backups-and-exports-need-every-key-that-sealed-their-records)
  has the rule. An enrollments export seals only its envelope under the key current at export time.
- **Back up `broker.state_dir` with the broker's host, not from a different moment.** After a restore, the broker whose `state_dir`
  survived puts back the revocations the store lost, so the steps start it first.

On Helm, [Back up with Velero](velero.md) covers the volumes. [Restore from a backup](../operate/servers/restore.md) says how to put them back. To restore the enrollment store from an export, see
[Restore the enrollment store](../operate/servers/restore.md#restore-the-enrollment-store).
