---
title: Nobody can log in
description: Find which part of port49 is down when every login fails or devices ask for a local password.
---

# Nobody can log in

Use this page when logins fail everywhere, or devices ask for a local password. You will find which part of port49 is down and what to do.

**You see:** logins fail everywhere, or devices ask for a local password. One of these alerts may be firing:
[port49_target_down](../reference/alerts.md#port49_target_down),
[port49_target_absent](../reference/alerts.md#port49_target_absent),
[port49_store_health_failures_close](../reference/alerts.md#port49_store_health_failures_close),
[port49_redemption_restore_unjudged](../reference/alerts.md#port49_redemption_restore_unjudged).

**Check:**

1. Run the two checks on the [start page](index.md): `/readyz` and [`port49d store-status`](../reference/commands.md#port49d-store-status).
2. Read the first alert that fired.

**Cause and fix:**

| What you find | Cause | Fix |
|---|---|---|
| `/readyz` does not answer | port49d is down or unreachable. Devices get TCP 49 refused, or no answer, and use their local login. With no answer they [wait before each login and command](../admin/devices/index.md#no-answer), up to 80 seconds for a login on IOS XE. | Start port49d. Use break-glass meanwhile. |
| `/readyz` says `waiting for the store` | The store is failing. port49d answers a token login `ERROR` `store_unavailable` and every command `FAIL` `store_unavailable`. After 5.5 seconds (the default) it closes its listeners, and devices use their local login. | Fix the store: [when the session store is down](etcd.md#when-the-session-store-is-the-one-that-is-down). |
| `/readyz` says etcd `is full`, `reports corruption`, `refuses port49d's writes` or `does not finish port49d's writes` | etcd answers reads and takes no writes. port49d has closed its listeners, and devices use their local login. | Do what the line says: [when etcd takes no writes](etcd.md#etcd-takes-no-writes). If etcd is full, [make room and disarm](etcd.md#etcd-make-room). |
| The start of port49d or the broker says etcd has "a 2 GiB size limit, etcd's default", "uses more than 80% of its size limit", or "more than 80% of etcd's 2 GiB default size limit. This etcd version does not report its own limit" | Nothing is wrong yet, and the start went on. At the limit etcd refuses every write, and no token login works. | Follow [if you run your own etcd](../operate/etcd.md#your-own-etcd). For the last line, first check `--quota-backend-bytes` on the member: if the database is under 80% of it, do nothing. |
| Logins with a held token work, and [`port49 token`](../reference/commands.md#port49-token) fails | The broker is down. No new token can be minted. Open sessions continue. | Start the broker. If that takes long and nobody holds a token, see [Nobody can get a token](break-glass.md#nobody-can-get-a-token). |
| `port49 token` fails because the identity provider or the directory is down | No new token can be minted. Held tokens still work. | Restore the provider or the directory. If that takes long and nobody holds a token, see [Nobody can get a token](break-glass.md#nobody-can-get-a-token). |
| `port49_redemption_restore_unjudged` is firing | port49d cannot read `meta/witness` after a restore, so it refuses every token login until a read answers. | See [the session store was restored](log-lines.md#the-session-store-was-restored-from-a-snapshot). |

The [failure matrix](../operate/troubleshooting/failure-matrix.md#at-3am) says what each device does in each case.

**Don't:**

- Restart port49d in a loop to "wake it". While the store is down it waits with its listener closed and
  comes back by itself.
- Change the devices' AAA configuration. They already use their local login.
