---
title: Turn on monitoring
description: Scrape port49's metrics with Prometheus and load its alert rules, for systemd, containers and Helm.
---

# Turn on monitoring

Without monitoring, no alert tells you that etcd's disk is slow or that port49d has stopped. At the end of this page Prometheus scrapes
port49 and the alert rules are loaded.

## 1. Let Prometheus scrape port49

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

## 2. Load the alert rules

`deploy/alerts/port49.rules.yaml` in the repository holds the rules. The packages don't contain it, so download it at your release's tag,
`https://raw.githubusercontent.com/blanketfish/port49/v<version>/deploy/alerts/port49.rules.yaml`. Load it with `rule_files:`, or take the Helm chart's copy
(`prometheusRule.enabled: true`). Route on the `severity` label: `page` means port49 is refusing devices or losing records now, and `ticket`
means it costs nothing yet. Every alert's `runbook_url` opens its section of the [alerts reference](../reference/alerts.md).

Two alerts watch the disks, each firing after 10 minutes over 10 ms at p99. [`etcd_disk_slow`](../reference/alerts.md#etcd_disk_slow)
reads etcd's own metrics, so scrape etcd too. [`port49_accounting_spool_disk_slow`](../reference/alerts.md#port49_accounting_spool_disk_slow)
watches the spool, because port49d acknowledges an accounting record only after it is synced. The sizing is in
[Requirements](../reference/requirements.md#etcd-disk).

??? info "How we tested this"
    The disk gates were measured in
    [`load-beehive-gates.md`](https://github.com/blanketfish/port49/blob/main/tests/lab/results/load-beehive-gates.md).

The rules assume the defaults of the settings they watch (`close_after`, `refresh_interval`, `staleness_ceiling` and so on). If you change one,
edit the matching rule.

To check, open your Prometheus.

**You should see:** the targets `port49d` and `port49-broker` up, and the port49 rules listed.

## What next

You are done with the install. Optional: [TACACS+ over TLS](tls.md) and [several regions](several-regions.md). To check that everything is
healthy from now on, see [Check that everything is healthy](../operate/check-health.md).

Three things to know when you read what port49 sends:

- Process logs go to stderr: journald under systemd, `docker compose logs`, `kubectl logs`. They never hold a token, password, challenge or response.
  The lines worth knowing in an outage are on [Log lines](../reference/log-lines.md). The decision log is separate: see its [fields](../reference/decision-log.md).
- No metric carries a device name or address. To find out which device, read the decision log.
- Accounting records can arrive twice, so [dedupe them](../reference/decision-log.md#accounting-at-least-once). When port49d runs out of
  connection slots it [turns devices away](../reference/log-lines.md#what-happens-at-the-connection-limit).
