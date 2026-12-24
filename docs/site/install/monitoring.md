---
title: Turn on monitoring
description: Scrape port49's metrics with Prometheus and load its alert rules, for systemd, containers and Helm.
---

# Turn on monitoring

At the end of this page Prometheus reads port49's metrics, and its alerts tell you when port49 or etcd is in trouble. You need a running
Prometheus.

## 1. Let Prometheus scrape port49

port49d serves its metrics on port 9049, the broker on 9050 and port49-inventory on 9051.

!!! warning "Let only Prometheus reach these ports"
    They have no login and no encryption, and they show the names of your etcd members.

=== "systemd"

    1. The ports listen on `127.0.0.1` only. Set [`metrics_listen`](../reference/config/port49d.md#metrics_listen) in each program's config to
       the server's management address, such as `"10.0.0.5:9049"`.
    2. Restart each program, and allow only your Prometheus in the server's firewall.
    3. Add the jobs below to Prometheus.

=== "Containers"

    1. The ports are published on the host's `127.0.0.1` only. In `compose.yaml`, put the host's management address in place of `127.0.0.1`
       in `127.0.0.1:9049:9049` and `127.0.0.1:9050:9050`. For port49-inventory, 9051 is in `compose.inventory.yaml`.
    2. Run `docker compose up -d`. Docker opens these ports past the host's firewall, so limit who connects in the `DOCKER-USER` chain. We
       haven't tested this.
    3. Add the jobs below to Prometheus.

=== "Helm"

    1. Admit only Prometheus and the kubelet to the ports, with a NetworkPolicy of your own. The chart has none.
    2. If you run the Prometheus Operator, set `prometheusRule.enabled: true` in `values.yaml` and run step 6's command of the
       [Helm guide](helm.md#6-start-port49) with `helm upgrade`. This adds the scrapes and the alert rules, so go on to the check.
    3. Without the operator, add the jobs below to Prometheus.

Keep the job names, because the alert rules look for them:

```yaml title="prometheus.yml"
scrape_configs:
  - job_name: port49d
    static_configs:
      - targets: ["<port49d-host>:9049"]
  - job_name: port49-broker
    static_configs:
      - targets: ["<broker-host>:9050"]
  - job_name: port49-inventory   # only if you run it
    static_configs:
      - targets: ["<inventory-host>:9051"]
```

Scrape etcd too: [`etcd_disk_slow`](../reference/alerts.md#etcd_disk_slow) fires when its disk takes longer than 10 ms, before logins fail. port49d's
own disk has [`port49_accounting_spool_disk_slow`](../reference/alerts.md#port49_accounting_spool_disk_slow).

## 2. Load the alert rules

1. Download the rules of your release:
   `https://raw.githubusercontent.com/blanketfish/port49/v<version>/deploy/alerts/port49.rules.yaml`.
2. Name the file under `rule_files:` in `prometheus.yml`, and reload Prometheus.
3. Route the alerts by their `severity` label. `page` means that port49 is refusing devices or losing records now. `ticket` can wait.

To check, open Prometheus.

**You should see:** the targets `port49d` and `port49-broker` up, and port49's rules in the list. Each alert links to
[what it means and what to do](../reference/alerts.md).

The rules assume port49's default settings and one Prometheus for each port49 installation. If yours differ, edit the rules.

**Next:** [Check that everything is healthy](../operate/check-health.md).

When you need it: [what each log line means](../reference/log-lines.md).
