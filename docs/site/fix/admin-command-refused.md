---
title: An admin command is refused
description: Why port49 revoke, port49 directory or another admin command is refused, and what to do.
---

# An admin command is refused

Use this page when an admin command is refused. You will find whether the policy, the hardware key or the broker is the cause.

**You see:** [`port49 revoke`](../reference/commands.md#port49-revoke), `port49 directory ...` or another admin command fails with a status and a
reason.

**Check:** did it fail before asking for a key touch?

**Cause and fix:**

| When it failed | Cause | Fix |
|---|---|---|
| Before any key touch | Your subject lacks the right in the policy's `api:` list (`revoke_others`, `lift_revocations`). | [Admin access](../admin/admin-access.md). |
| After the touch prompt | The key's attestation does not verify, there are no attestation roots, or the touch timed out. | The troubleshoot page for [systemd](../operate/systemd/troubleshoot.md), [containers](../operate/containers/troubleshoot.md) or [Helm](../operate/helm/troubleshoot.md). |
| Every broker is down | No broker can take the call. | The offline revoke in [Revoking access](../admin/revocation.md). |

**Don't:** retry a refused touch in a loop.
[port49_admin_touch_refused](../reference/alerts.md#port49_admin_touch_refused) pages on a run of them.
