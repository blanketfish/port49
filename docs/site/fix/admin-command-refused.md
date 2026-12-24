---
title: An admin command is refused
description: Why port49 revoke, port49 directory or another admin command is refused, and what to do.
---

# An admin command is refused

Use this page when an admin command is refused. You will find whether the policy, the hardware key or the broker is the cause.

Find your install method, then the line the command printed. The table has the cause and the fix. Commands in the Fix column run on the broker server, or where you run kubectl and helm for Helm. Run the `port49` commands on your workstation.

=== "systemd"

    | You see | Cause | Fix |
    |---|---|---|
    | `port49 <cmd>: admin operations need a press of your security key, and <reason>; nothing was sent`; exit 1 | The session key is not on a security key (TPM, Secure Enclave, file) | log in with a session key on the security key |
    | `port49 <cmd>: the broker refused the touch: the touch slot's attestation does not verify: ...` | The attestation does not chain | copy `/usr/share/port49/yubico-piv-attestation-roots.pem` (a package upgrade replaces it) to `/etc/port49/broker/attestation-roots.pem`, add the missing root or intermediate to the copy, set `attestation_roots_file` to the copy, then `sudo systemctl restart port49-broker` (a reload reads only the path the broker started with; once the copy is the configured path, `reload` picks up later edits to it) |
    | `port49 <cmd>: no attestation roots are loaded: ...; no admin call can run on this broker until its operator fixes attestation_roots_file ...` | The roots file is missing or unreadable (a tarball install that skipped `share/port49/`, or a path you changed) | put the file where `attestation_roots_file` says, then `sudo systemctl reload port49-broker`; if you changed that setting, `sudo systemctl restart port49-broker` instead |
    | `hwkey: no touch within 15s; touch the key when it blinks and try again` | No touch in time | run it again |
    | [`port49 login --oidc`](../reference/commands/port49.md#port49-login) cannot sign in | Your certificate expired and the identity provider is down | another on-call admin revokes; break-glass only if none can |
    | `503 store_unavailable` | The store is down | `revoke --offline` once the store is back but the brokers are not |

    A provider outage alone changes nothing: your port49 certificate is still valid, so revoke as usual. The
    words every refusal prints are in the [start page](index.md).

=== "Containers"

    | You see | Cause | Fix |
    |---|---|---|
    | `port49 <cmd>: admin operations need a press of your security key, and <reason>; nothing was sent`; exit 1 | The session key is not on a security key (TPM, Secure Enclave, file) | log in with a session key on the security key |
    | `port49 <cmd>: the broker refused the touch: the touch slot's attestation does not verify: ...` | The attestation does not chain | the key may be a maker the image's Yubico file does not cover. Copy that file to `PORT49_COMPOSE_LOCAL/broker/attestation-roots.pem`, add the missing certificate, set `attestation_roots_file` in `config/port49-broker.yaml` to `/etc/port49/broker/attestation-roots.pem`, then `docker compose up -d` and `docker compose restart port49-broker` |
    | `port49 <cmd>: no attestation roots are loaded: ...; no admin call can run on this broker until its operator fixes attestation_roots_file ...` | The roots file the config names is missing or unreadable | the shipped config names the image's file, so check you did not change the path; if you use your own, put it at `PORT49_COMPOSE_LOCAL/broker/attestation-roots.pem` and run `docker compose up -d` and `docker compose restart port49-broker` |
    | `hwkey: no touch within 15s; touch the key when it blinks and try again` | No touch in time | run it again |
    | `port49 login --oidc` cannot sign in | Your certificate expired and the identity provider is down | another on-call admin revokes; break-glass only if none can |
    | `503 store_unavailable` | The store is down | `revoke --offline` once the store is back but the broker is not: [Break-glass](../operate/people/revoke.md#break-glass) |

    A provider outage alone changes nothing: your port49 certificate is still valid, so revoke as usual. The
    words every refusal prints are in the [start page](index.md).

=== "Helm"

    | You see | Cause | Fix |
    |---|---|---|
    | `port49 <cmd>: admin operations need a press of your security key, and <reason>; nothing was sent`; exit 1 | The session key is not on a security key (TPM, Secure Enclave, file) | log in with a session key on the security key |
    | `port49 <cmd>: the broker refused the touch: the touch slot's attestation does not verify: ...` | The attestation does not chain | the key may be a maker the image's Yubico file does not cover. Put a file with Yubico's certificates plus the missing one in a ConfigMap as `attestation-roots.pem`, name it with `broker.attestationRootsConfigMap` and run `helm upgrade` |
    | `port49 <cmd>: no attestation roots are loaded: ...; no admin call can run on this broker until its operator fixes attestation_roots_file ...` | The roots file is missing or unreadable | the "Admin call 503" row above |
    | `hwkey: no touch within 15s; touch the key when it blinks and try again` | No touch in time | run it again |
    | `port49 login --oidc` cannot sign in | Your certificate expired and the identity provider is down | another on-call admin revokes; break-glass only if none can |
    | `503 store_unavailable` | The store is down | `scripts/revoke-offline.sh` once the store is back but the brokers are not: [Break-glass](../operate/people/revoke.md#break-glass) |

    A provider outage alone changes nothing: your port49 certificate is still valid, so revoke as usual.

!!! note "Two more causes"
    - Until a subject has an admin right in the policy's `api:` list, every admin call is refused. Add the
      right first: [Set up admin access](../install/admin-access.md).
    - A broker with no attestation roots, or whose roots file it cannot use, refuses every admin call. See
      [The attestation roots](../install/admin-access.md).

If every broker is down, no broker can take the call. Use the break-glass revoke in
[Revoke access and give it back](../operate/people/revoke.md#break-glass).

**Don't:** retry a refused touch in a loop.
[port49_admin_touch_refused](../reference/alerts.md#port49_admin_touch_refused) pages on a run of them.
