---
title: "Health checks: every case"
search:
  boost: 0.3
description: Which health check to use for port49d and the broker in each deployment.
---

# Health checks: every case

The complete entries of [Health checks](../../reference/health-checks.md), under the same anchors.

This page says which health check to point a supervisor or load balancer at. Pick the right one, or an etcd
outage can put port49d in a restart loop.

Use `/healthz` for anything that restarts a container. Use `/readyz` only to route traffic or to
display status. A supervisor that restarts on `/readyz` restarts port49d in a loop whenever etcd is down.

`port49d` and `port49-broker` both have a `healthcheck` subcommand, for an image with no shell and no
curl. `port49-inventory healthcheck` takes the same flags. Run it where the process runs. It asks the
process's own `metrics_listen` and exits 0 (healthy) or 1.

| Command | Asks | Means |
|---|---|---|
| `port49d healthcheck` | `/healthz` | Liveness: the process runs and its metrics listener is bound. |
| `port49d healthcheck --ready` | `/readyz` | Readiness: the TACACS+ listener is serving. 503 while it waits for the store or drains. |

The broker's `/readyz` is its own: 503 `starting` until its API is up, then 200. The default and
`--ready` mean the same for it as for port49d.

Without the subcommand, `curl <host>:9049/readyz` asks port49d and `curl <host>:9050/readyz` asks the
broker. A 200 with the line `serving` means the process is up.

Anything else is a 503 with a line that says why: `starting`, `waiting for the store` or `draining`. When
etcd answers reads and takes no writes, the line says which of four causes it is and what to do
([When etcd takes no writes](../../troubleshoot/etcd.md#etcd-takes-no-writes)).

port49-inventory listens on 9051. Its `/readyz` is 200 once it has an inventory to serve and 503 before that, with no line.

## Which one to use

| Use | For |
|---|---|
| `/healthz` (the default) | Anything that restarts a container or holds something back when it is unhealthy: Docker Swarm, an autoheal sidecar, a Nomad `check_restart`, an ECS container health check that replaces the task, and a Compose `depends_on` with `condition: service_healthy`. |
| `--ready` (`/readyz`) | Routing or display only: Compose's own `healthy` in `docker compose ps`, or a load balancer's member check. |

??? info "Why `/readyz` must not restart anything"
    Whenever port49d waits for its store, it keeps its TACACS+ listener closed, and `/readyz` answers
    `503 waiting for the store: the TACACS+ listener stays closed until etcd answers`. Devices find TCP 49
    refused and use their local login meanwhile. The wait differs in two cases:

    1. **etcd is lost while port49d runs.** port49d waits with no limit and comes back by itself when etcd
       does.
    2. **etcd is down at a cold start.** port49d waits `start_timeout` (30 seconds by default; `0` waits as
       long as it takes), then exits 1, and systemd or Compose starts it again.

    A supervisor that restarts on `--ready` turns the first case into a restart loop and adds restarts to
    the second. Each restart throws away what the process holds in memory, including its cached directory
    membership and the directory entries it tied each principal to.

    The restarted process serves from its saved copy of the store only up to `session.staleness_ceiling`. An
    etcd outage must never put port49d in a restart loop.

!!! warning "The shipped compose.yaml probes with `--ready`, and `docker stack deploy` acts on it"
    `compose.yaml` runs `healthcheck --ready` for port49d and the broker. That is right for
    `docker compose`, which only reports `healthy` and restarts nothing.

    Docker Swarm (`docker stack deploy`) restarts a container that turns unhealthy, so deployed to Swarm as shipped,
    port49d restarts again and again for as long as etcd is down. To adapt the file to Swarm:

    1. In both `healthcheck` blocks, remove `--ready` so they probe `/healthz`.
    2. Raise `retries` from 3 to 6. The shipped `interval: 10s` and `retries: 3` are a 30-second window,
       which is too short (next section).

## Window for a check that restarts

Give a check that restarts on failure a window of more than 30 seconds. Even `/healthz` has a gap:
between one run of port49d and the next after etcd is lost, `/healthz` and `/readyz` are unbound for a
few seconds.

- The Helm chart meets this. It probes `/healthz` every 10 seconds and allows six failures, which is
  60 seconds.
- Compose's shipped healthcheck (10 seconds, three retries, a 30-second start period) does not, and does
  not need to, because Compose restarts nothing on it.

On Kubernetes, `/readyz` is the readiness probe, so a pod that is not ready leaves the Service, and
`/healthz` is the liveness probe.
