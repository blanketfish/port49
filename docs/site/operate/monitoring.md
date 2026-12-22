---
title: Monitoring
description: The metrics, alerts and logs that show whether port49 is healthy.
---

# Monitoring

This page sets up the watching of port49: Prometheus metrics, a shipped set of alert rules, and the logs.
Set it up before you need it. When an alert has fired or a log line worries you, go to
[Troubleshooting](../fix/index.md).

## Scraping

Every process serves `/metrics` on its [`metrics_listen`](../reference/config/port49d.md#metrics_listen) address: `port49d` on 9049, `port49-broker` on
9050 and `port49-inventory` on 9051. Three alert rules (`port49_target_down`, `port49_target_absent` and `port49_broker_target_absent`)
read Prometheus's own `up` series by job name (`up{job="port49d"}` and `up{job="port49-broker"}`), so give
your scrape jobs those names, or edit the rules:

```yaml title="/etc/prometheus/prometheus.yml"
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

On Helm, `prometheusRule.enabled: true` renders a scrape for each of them with those job names
([Chart options](https://github.com/blanketfish/port49/blob/main/deploy/helm/port49/README.md#chart-options)).

The metrics port needs no credential and speaks plain HTTP. Whoever reaches it can read `/metrics`,
`/healthz`, `/readyz` and `/store/status`, which names your etcd members. So where it listens is a choice:

- **systemd:** the shipped configs bind 9049, 9050 and 9051 to 127.0.0.1, so the scrape example above works
  only from the same host. Either scrape on the host, with a Prometheus or an agent there that forwards the
  metrics, and use `127.0.0.1` as the target. Or set `metrics_listen` in `/etc/port49/port49d.yaml`,
  `port49-broker.yaml` and `/etc/port49-inventory/port49-inventory.yaml` to an address on your management
  network, such as `"10.0.0.5:9049"`, restart each service, and allow only your Prometheus to that port in
  the host's firewall.
- **Containers:** the processes listen on every address inside the stack, and `compose.yaml` and
  `compose.inventory.yaml` publish the three ports on the host's 127.0.0.1 only. Either scrape on the Docker
  host. Or change `127.0.0.1:9049:9049` (and the 9050 and 9051 lines) to an address of the host on your
  management network, run `docker compose up -d`, and allow only your Prometheus to those ports in the
  host's firewall.
- **Helm:** the processes listen on every address of the pod. Admit only your Prometheus and the kubelet,
  whose probes use the same port, with a NetworkPolicy. The chart renders none.

`port49_target_absent` is fleet-wide: it fires when no port49d is scraped at all, so use one Prometheus per
port49 fleet, or add a namespace matcher to the two absent rules.

No metric carries a device name or address. To find out which device, read the
[decision log](../reference/decision-log.md).

## The alerts

`deploy/alerts/port49.rules.yaml` holds the rules. Load it with `rule_files:`, or take the Helm chart's
copy. Route on the `severity` label: `page` means port49 is refusing devices or losing records now, and
`ticket` means it costs nothing yet. Every alert's `runbook_url` opens its section of the
[alerts reference](../reference/alerts.md), and [Alerts](../fix/alerts.md)
gives a do and a don't for each family. The rules assume the defaults of the settings they watch
(`close_after`, `refresh_interval`, `staleness_ceiling` and so on): if you change one, edit the matching
rule.

## Disks

Two alerts watch the disks, each firing after 10 minutes over 10 ms at p99. `etcd_disk_slow`
([reference](../reference/alerts.md#etcd_disk_slow)) reads etcd's own metrics, so scrape etcd.
`port49_accounting_spool_disk_slow` ([reference](../reference/alerts.md#port49_accounting_spool_disk_slow))
watches the spool, because port49d acknowledges an accounting record only after it is synced. The sizing
and the gates are in [Requirements](../reference/requirements.md#etcd-disk).

??? info "How we tested this"
    The disk gates were measured in
    [`load-beehive-gates.md`](https://github.com/blanketfish/port49/blob/main/tests/lab/results/load-beehive-gates.md).

## Accounting is delivered at least once

port49d writes each accounting record to its spool and forwards it to the decision log. The log can hold
the same `account` record twice: a crash between forwarding a record and removing it from the spool
forwards it again at the next start, and a record the log refuses is offered again.

**Dedupe on `task_id` together with `device.nas`, `flags` and `record.raw`.** `task_id` alone is not unique,
because a device numbers its tasks within one login and the next login starts again at 1 (on Junos it is
the only per-record counter the device sends). `record.raw` keeps a start, a stop and a watchdog update of
one task distinct. Never drop a record because its `task_id` was seen once before.

`port49_accounting_spool_drops_total` is different: it counts records port49d discarded, the `stage` label
says where, and any rise pages
([port49_accounting_spool_drops](../reference/alerts.md#port49_accounting_spool_drops)).

## Shedding

port49d holds one pool of connection slots across both TACACS+ listeners, [`limits.max_connections`](../reference/config/port49d.md#limits-max_connections), sized
from the open-file limit at start when unset. When the pool is full:

1. A new connection is reset at once, so the device moves to its next server now instead of waiting out its
   own timeout. What the log says is in [Log lines](../fix/log-lines.md#shedding).
2. Each reset adds one to `port49_connections_shed_total{reason="global_cap"}`.
3. A device with no server left falls to local authentication.

Two alerts watch it. The ticket [port49_connections_near_cap](../reference/alerts.md#port49_connections_near_cap)
fires when a port49d holds more than 80% of `port49_connections_max` open for ten minutes. When it fires,
raise `limits.max_connections` or add replicas. The page,
[port49_global_cap_shedding](../reference/alerts.md#port49_global_cap_shedding), pages when any connection was reset
at the cap in the last 5 minutes.

The per-source limits are checked first and count in `port49_connection_events_total`, not here.

## Logs

Process logs go to stderr (journald under systemd, `docker compose logs`, `kubectl logs`) and never hold a
token, password, challenge or response. The decision log is separate and structured, one record per
decision, with the fields in the [reference](../reference/decision-log.md). The lines worth knowing at 3am
are on [Log lines](../fix/log-lines.md).
