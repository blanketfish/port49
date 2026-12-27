---
title: Health checks
description: Which health check to use for port49d and the broker in each deployment.
---

# Health checks

!!! warning "Never let a check of `/readyz` restart port49d"
    While etcd is down, `/readyz` says not ready. A supervisor that restarts on it restarts port49d in a loop, and each restart
    throws away what port49d still knew. Use `/healthz` for anything that restarts.

| Use | For |
|---|---|
| `/healthz` | Everything that restarts a container or waits for it: a Kubernetes liveness probe, Docker Swarm, Nomad, ECS, an autoheal sidecar, and `depends_on` with `condition: service_healthy` in Compose. |
| `/readyz` | Everything that only shows the state or sends traffic: a load balancer, a Kubernetes readiness probe, `docker compose ps`. |

## Ask for the state

The images have no shell and no curl, so each program has its own check. It exits 0 when all is well and 1 when it is not:

```sh title="On the port49d server"
port49d healthcheck          # /healthz: the process runs
port49d healthcheck --ready  # /readyz: it takes connections from devices
```

[`port49-broker healthcheck`](commands/port49-broker.md#port49-broker-healthcheck) and
[`port49-inventory healthcheck`](commands/port49-inventory.md#port49-inventory-healthcheck) take the same flags. Or ask over HTTP, on
the port of [`metrics_listen`](config/port49d.md#metrics_listen): 9049 for port49d, 9050 for the broker and 9051 for port49-inventory.

`/readyz` answers 200 when the program is ready. Otherwise it answers 503. port49d and the broker also say why:

- `starting`, or `draining` when it stops.
- `waiting for the store`: etcd doesn't answer. port49d takes no connections until it does, and devices use their local login.
- One of four reasons [why etcd takes no writes](../troubleshoot/etcd.md#etcd-takes-no-writes), with what to do.

## How long a check should wait

A check that restarts must allow more than 30 seconds of failures. After port49d loses etcd, `/healthz` too can be gone for a few
seconds.

- **Helm:** nothing to do. The chart allows 60 seconds.
- **Compose:** nothing to do. Its check uses `--ready`, and Compose doesn't restart on it.
- **Docker Swarm:** `docker stack deploy` does restart on it. Before you use the shipped `compose.yaml` there, in both `healthcheck`
  blocks remove `--ready` and raise `retries` from 3 to 6.

What port49d does while it waits for etcd is in the [complete entries](../agents/reference/health-checks.md).
