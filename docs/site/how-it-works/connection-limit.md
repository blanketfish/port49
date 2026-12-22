---
title: What happens at the connection limit
description: How port49d sheds connections when its pool of slots is full, and which alerts say so.
---

# What happens at the connection limit

This page explains what port49d does when it has no free connection slot. It has no steps. The two alerts that watch it say what to do.

port49d holds one pool of connection slots across both TACACS+ listeners, [`limits.max_connections`](../reference/config/port49d.md#limits-max_connections). When it is unset, port49d sizes the pool from the open-file limit at start. When the pool is full:

1. A new connection is reset at once, so the device moves to its next server now instead of waiting out its own timeout. What the log says is in [Log lines](../fix/log-lines.md#shedding).
2. Each reset adds one to `port49_connections_shed_total{reason="global_cap"}`.
3. A device with no server left falls to local authentication.

Two alerts watch it:

- The ticket [port49_connections_near_cap](../reference/alerts.md#port49_connections_near_cap) fires when a port49d holds more than 80% of `port49_connections_max` open for ten minutes. Raise `limits.max_connections` or add replicas.
- The page [port49_global_cap_shedding](../reference/alerts.md#port49_global_cap_shedding) fires when any connection was reset at the cap in the last 5 minutes.

The per-source limits are checked first. They count in `port49_connection_events_total`, not here.
