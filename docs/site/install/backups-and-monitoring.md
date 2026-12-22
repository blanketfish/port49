---
title: Turn on backups and monitoring
description: Schedule the etcd and enrollment backups, scrape port49's metrics and load its alert rules, step by step for systemd, containers and Helm.
---

# Turn on backups and monitoring

This page makes sure you can recover from a lost host and hear about a problem before your devices do. At the end, backups run
on a schedule and each has produced a first file, Prometheus scrapes port49, and the alert rules are loaded. Do it after
[Set up admin access](../admin/admin-access.md), and before people depend on port49.

Without backups, a lost host loses the revocations, the enrolled second factors and the issuing CA. Without monitoring, no alert tells you that
etcd's disk is slow or that port49d has stopped. What each backup holds, and how to restore it, is in
[Backup and restore](../operate/backup-and-restore.md).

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

    Each run replaces that day's file, so you keep one file per day for 14 days.

=== "Containers"

    1. Snapshot etcd on a schedule, with `etcdctl snapshot save`, as etcd's root. The root certificate is `local/etcd/root.pem` and its key `local/etcd/root-key.pem`.
    2. Keep the files off this host, readable by root only.

    The stack has no command for this, so you write the job and run it once by hand yourself. **You should see:** a snapshot file where you sent it.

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
with `port49 directory import`. It keeps 14 days. Skip this step otherwise.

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

    Schedule [`port49-broker export-enrollments --out FILE`](../reference/commands.md#port49-broker-export-enrollments) from your own scheduler, on the Docker host. It writes a new file (mode 0600, never replacing one).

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

## 3. Keep the other things a restore needs

A snapshot is not enough. Copy these off the host, with the same care as the snapshot:

- the sealing key, for as long as any backup exists. Without it, nobody can open the backup's records.
- `broker.state_dir` of every broker. It holds the revocation marks and, when the broker issues certificates, the issuing CA's private key.
- your configuration files and secrets. They are not in the backup: keep them in your configuration management and your secrets manager.

=== "systemd"

    `/var/lib/port49-broker` on every broker server.

=== "Containers"

    The `broker-state` volume, and `local/`, which holds your secrets.

=== "Helm"

    One PVC per broker. [Back up with Velero](../operate/helm/velero.md) covers the volumes.

[Backup and restore](../operate/backup-and-restore.md) lists everything, and says how to restore.

## 4. Let Prometheus scrape port49

Every process serves `/metrics` on its `metrics_listen` address: `port49d` on 9049, `port49-broker` on 9050 and `port49-inventory` on
9051. Three alert rules read Prometheus's own `up` series by job name, so give your scrape jobs these names (`port49d`,
`port49-broker`), or edit the rules.

1. Add the jobs to your Prometheus config:

    ```yaml title="prometheus.yml"
    scrape_configs:
      - job_name: port49d
        static_configs:
          - targets: ["<port49d-host>:9049"]
      - job_name: port49-broker
        static_configs:
          - targets: ["<broker-host>:9050"]
      - job_name: port49-inventory   # only if you run the inventory service
        static_configs:
          - targets: ["<inventory-host>:9051"]
    ```
2. Decide where the metrics port listens. It needs no credential and speaks plain HTTP. Whoever reaches it can read `/metrics`,
   `/healthz`, `/readyz` and `/store/status`, which names your etcd members.

=== "systemd"

    The shipped configs bind 9049, 9050 and 9051 to `127.0.0.1`, so the example above works only from the same host. You have two choices.

    1. Scrape on the host, with a Prometheus or an agent there, and use `127.0.0.1` as the target.
    2. Set [`metrics_listen`](../reference/config/port49d.md#metrics_listen) in `/etc/port49/port49d.yaml`, `port49-broker.yaml` and
       `/etc/port49-inventory/port49-inventory.yaml` to an address on your management network, such as `"10.0.0.5:9049"`. Restart each
       service, and allow only your Prometheus to that port in the host's firewall.

=== "Containers"

    The processes listen on every address inside the stack, and `compose.yaml` and `compose.inventory.yaml` publish the three ports on the
    host's `127.0.0.1` only. You have two choices.

    1. Scrape on the Docker host.
    2. Change `127.0.0.1:9049:9049` (and the 9050 and 9051 lines) to an address of the host on your management network. Run
       `docker compose up -d`, and allow only your Prometheus to those ports in the host's firewall.

=== "Helm"

    The processes listen on every address of the pod. Admit only your Prometheus and the kubelet, whose probes use the same port, with a
    NetworkPolicy. The chart renders none. `prometheusRule.enabled: true` renders a scrape for each of them with the job names above
    ([Chart options](https://github.com/blanketfish/port49/blob/main/deploy/helm/port49/README.md#chart-options)).

`port49_target_absent` is fleet-wide: it fires when no port49d is scraped at all, so use one Prometheus per port49 fleet, or add a
namespace matcher to the two absent rules.

## 5. Load the alert rules

`deploy/alerts/port49.rules.yaml` holds the rules. Load it with `rule_files:`, or take the Helm chart's copy
(`prometheusRule.enabled: true`). Route on the `severity` label: `page` means port49 is refusing devices or losing records now, and `ticket`
means it costs nothing yet. Every alert's `runbook_url` opens its section of the [alerts reference](../reference/alerts.md).

Two alerts watch the disks. `etcd_disk_slow` reads etcd's own metrics, so scrape etcd too.

The rules assume the defaults of the settings they watch (`close_after`, `refresh_interval`, `staleness_ceiling` and so on). If you change one,
edit the matching rule.

To check, open your Prometheus.

**You should see:** the targets `port49d` and `port49-broker` up, and the port49 rules listed.

## What next

You are done with the install. Optional: [TACACS+ over TLS](../operate/tls.md) and [several regions](several-regions.md). To check that everything is
healthy from now on, see [Monitoring](../operate/monitoring.md).
