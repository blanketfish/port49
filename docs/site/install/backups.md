---
title: Turn on backups
description: Schedule the etcd and enrollment backups, and keep the other things a restore needs, for systemd, containers and Helm.
---

# Turn on backups

Set up backups that run by themselves, and save the files they don't cover. If you lose etcd without a backup, people whose access you
revoked can get back in, and everyone's second factor is gone. You need a working [install](index.md).

!!! warning "What warns you when a backup fails"
    With [monitoring](monitoring.md) on, a failed backup raises a ticket alert on Helm and on systemd, not on containers. No alert
    notices a timer that is off or a server that is down, so look at the date of the newest file every week. port49
    can't see when etcd's `root` certificate expires (after 365 days, if our script made it). A failed backup is how you find out.

## 1. Back up etcd

A snapshot holds everything in etcd, with your people and devices in readable form. Keep it private and off the etcd servers.

=== "systemd"

    Do this on two of your etcd servers, so that backups go on when one is down. The timer writes a new file every hour
    and keeps 14 days, which is 336 files.

    1. Put `root.pem` and `root-key.pem` in `/root/port49-etcd` (mode 0700), as in [step 2 of the install](systemd.md#2-set-up-etcd).
    2. As root, install the timer and tell it how to log in to etcd. On **an etcd server**, use this server's own name:

        ```sh title="On an etcd server"
        cd /usr/share/doc/port49-server/examples/systemd
        install -m 0644 port49-etcd-snapshot.service port49-etcd-snapshot.timer /etc/systemd/system/
        mkdir -p /etc/systemd/system/port49-etcd-snapshot.service.d
        cat > /etc/systemd/system/port49-etcd-snapshot.service.d/etcd.conf <<'EOT'
        [Service]
        Environment=ETCDCTL_ENDPOINTS=https://etcd-1.example.com:2379
        Environment=ETCDCTL_CACERT=/etc/etcd/pki/ca.pem
        Environment=ETCDCTL_CERT=/root/port49-etcd/root.pem
        Environment=ETCDCTL_KEY=/root/port49-etcd/root-key.pem
        EOT
        systemctl daemon-reload
        ```
    3. Run it once, look at the file, and turn on the schedule:

        ```sh title="On an etcd server"
        systemctl start port49-etcd-snapshot.service
        ls -l /var/backups/port49/
        systemctl enable --now port49-etcd-snapshot.timer
        ```

        **You should see:** one file `etcd-<time>.db`, with the time in UTC. Each file is about this big, so check that the disk has room for 336.
    4. Copy `/var/backups/port49/` to another computer every day.

    A failed run raises [port49_backup_unit_failed](../reference/alerts.md#port49_backup_unit_failed), if node_exporter runs with `--collector.systemd`.

=== "Containers"

    The stack has no backup job, so you schedule this yourself. No alert tells you when it fails: set `MAILTO=you@example.com` in the crontab.

    1. In **the Compose folder**, take a snapshot:

        ```sh title="On the port49d server, in the Compose folder"
        sudo install -d -m 700 /var/backups/port49
        docker compose run -T --rm --no-deps -v /var/backups/port49:/snap \
          -e ETCDCTL_ENDPOINTS=https://etcd-1:2379 \
          -e ETCDCTL_CACERT=/etcd-root/ca.pem -e ETCDCTL_CERT=/etcd-root/root.pem -e ETCDCTL_KEY=/etcd-root/root-key.pem \
          --entrypoint etcdctl etcd-init snapshot save "/snap/etcd-$(date -u +%Y%m%dT%H%M%SZ).db"
        ```

        **You should see:** `Snapshot saved at /snap/etcd-...db`.
    2. Run the second command every hour from root's cron, in the Compose folder. In a crontab, write each `%` as `\%`.
    3. Copy `/var/backups/port49/` to another computer every day, and delete files older than 14 days. That is 336 files, so check that the disk has room.

=== "Helm"

    The example job runs every 6 hours and keeps 14 days, which is 56 files. It needs a PersistentVolumeClaim with room for them, named `port49-backups`,
    in the namespace `port49`.

    1. **Where you run kubectl and helm**, give the job etcd's root certificate:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 create secret generic port49-etcd-root --from-file=ca.crt="$HOME/port49-pki/etcd-ca.pem" \
          --from-file=tls.crt="$HOME/port49-pki/root.pem" --from-file=tls.key="$HOME/port49-pki/root-key.pem"
        ```
    2. Apply the job and run it once:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 apply -f deploy/helm/port49/examples/backup-cronjob.yaml
        kubectl -n port49 delete job snapshot-check --ignore-not-found
        kubectl -n port49 create job snapshot-check --from=cronjob/port49-etcd-snapshot &&
          kubectl -n port49 wait --for=condition=complete job/snapshot-check --timeout=300s
        ```

        **You should see:** `condition met`. `timed out waiting for the condition`? `kubectl -n port49 logs job/snapshot-check --all-containers` says why.
    3. Copy the volume's files out of the cluster every day.

    A failed run raises [port49_backup_job_failed](../reference/alerts.md#port49_backup_job_failed), if kube-state-metrics runs.

## 2. Back up the enrollment store

Only if people sign in with a directory password. This keeps everyone's second factor in a file, for 14 days, with
[`port49-broker export-enrollments`](../reference/commands/port49-broker.md#port49-broker-export-enrollments). We've tested
the export with one person in the store, and never an import, so try a restore first.

=== "systemd"

    Install the timer as root on every broker server and run it. We haven't run this timer on a server.

    On **the broker server**:

    ```sh title="On the broker server"
    cd /usr/share/doc/port49-server/examples/systemd
    install -m 0644 port49-enrollments-export.service port49-enrollments-export.timer /etc/systemd/system/
    systemctl daemon-reload
    systemctl start port49-enrollments-export.service
    ls -l /var/backups/port49-broker/
    systemctl enable --now port49-enrollments-export.timer
    ```

    **You should see:** one file `enrollments-<date>.json`.

=== "Containers"

    Make a volume that the broker may write, then export into it daily from cron. Copy the files elsewhere, and delete old ones.

    In **the Compose folder**:

    ```sh title="On the broker server, in the Compose folder"
    docker volume create port49-exports
    docker run --rm -v port49-exports:/out --entrypoint chown port49-setup:dev 65532:65532 /out
    docker compose run -T --rm --no-deps -v port49-exports:/out port49-broker \
      export-enrollments --out "/out/enrollments-$(date -u +%Y%m%dT%H%M%SZ).json"
    ```

    **You should see:** no error. The command never replaces a file.

=== "Helm"

    1. **Where you run kubectl and helm**, add this to `values.yaml`, and run `helm upgrade` as in [step 6 of the install](helm.md#6-start-port49):

        ```yaml title="values.yaml"
        backup:
          enrollments: {enabled: true, claimName: port49-backups}
        ```
    2. Run it once:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 delete job export-check --ignore-not-found
        kubectl -n port49 create job export-check --from=cronjob/port49-enrollments-export &&
          kubectl -n port49 wait --for=condition=complete job/export-check --timeout=300s
        ```

        **You should see:** `condition met`. `timed out waiting for the condition`? `kubectl -n port49 logs job/export-check --all-containers` says why.

## 3. Keep the other things a restore needs {#what-to-back-up}

Copy these off the server as often as the snapshot:

| What | systemd | Containers | Helm |
|---|---|---|---|
| The encryption key, **offline and never beside the snapshots** | every key file that [`encryption:`](../reference/config/port49d.md#encryption-current) names in `port49d.yaml` and `port49-broker.yaml` | the same. One you made later is only in the volumes and [your copy](../operate/keys/encryption-key.md#put-back) | Secret `port49-encryption` |
| Every broker's [state folder](../reference/config/port49d.md#broker-state_dir). It holds the issuing CA's key (Helm: a Secret). | `/var/lib/port49-broker` | volume `broker-state` | each broker's volume |
| port49d's accounting records that aren't sent yet | `/var/spool/port49d` | volume `port49d-spool` | each port49d's volume |
| Your config, policy and other keys | `/etc/port49` | `config/`, `local/`, `.env` | `values.yaml`, the policy and the Secrets |
| Only with port49-inventory: its signing key | `/etc/port49-inventory/signing` | `local/port49-signing.tar` | Secret `port49-inventory` |

!!! warning "Guard these copies like the originals"
    With the encryption key and a snapshot, someone can read every record. With a broker's state folder, they can issue certificates that let
    them in. Whoever can write port49d's folder can choose the policy it starts with.

Keep an old encryption key for as long as you keep a backup from its time
([why](../operate/keys/encryption-key.md#backups-and-exports-need-every-key-that-sealed-their-records)).

## If a backup fails {#backup-fails}

=== "systemd"

    `systemctl list-timers 'port49-*'` shows the last runs. Read the log with `sudo journalctl -u port49-etcd-snapshot.service` or
    `-u port49-enrollments-export.service`. It is usually etcd's root certificate or a full disk. Fix it and start the service.

=== "Containers"

    Check the job you made.

=== "Helm"

    Read the log with `kubectl -n port49 logs job/<name> --all-containers`. A failed run can leave a `.new` file,
    which stops the next runs until it is a day old. To go on sooner, delete it from a temporary pod that mounts the backup volume.

**Next:** [Turn on monitoring](monitoring.md).

When you need it: [restore from a backup](../operate/servers/restore.md), [back up a cluster with Velero](velero.md), and
[what each file is for](../agents/restores.md#what-each-backup-holds).
