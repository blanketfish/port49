---
title: One person or one device cannot log in
description: Read the decision log to find why one person or one device is refused, and what to do.
---

# One person or one device cannot log in

Find the reason port49 gives for one refused login.

## Check their access

Have the person run, on **their computer**, [`port49 explain`](../reference/commands/port49.md#port49-explain). It says which rule lets them in, or why
none does:

```sh title="On your computer"
port49 explain --device <device>
```

If it says they have access, find what happened at the device.

## Find the attempt {#find-the-attempt}

Each decision is one JSON line in the log. You need the program `jq` to search it. The first command searches by the device's address, the second
by the person. The third lists the addresses port49 doesn't know, and how often each one tried:

=== "systemd"

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b -o cat | jq -R 'fromjson? | select(.device.address == "10.0.0.5" or .unvalidated.source == "10.0.0.5")'
    sudo journalctl -u port49d -b -o cat | jq -R 'fromjson? | select(.principal == "user:alice@example.com")'
    sudo journalctl -u port49d -b -o cat | jq -rR 'fromjson? | .unvalidated | select(.diagnosis == "unadmitted_source") | .source' | sort | uniq -c
    ```

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose logs --no-log-prefix port49d | jq -R 'fromjson? | select(.device.address == "10.0.0.5" or .unvalidated.source == "10.0.0.5")'
    docker compose logs --no-log-prefix port49d | jq -R 'fromjson? | select(.principal == "user:alice@example.com")'
    docker compose logs --no-log-prefix port49d | jq -rR 'fromjson? | .unvalidated | select(.diagnosis == "unadmitted_source") | .source' | sort | uniq -c
    ```

=== "Helm"

    **Where you run kubectl and helm**. This searches every port49d pod:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 logs -l app.kubernetes.io/component=port49d --tail=-1 | jq -R 'fromjson? | select(.device.address == "10.0.0.5" or .unvalidated.source == "10.0.0.5")'
    kubectl -n port49 logs -l app.kubernetes.io/component=port49d --tail=-1 | jq -R 'fromjson? | select(.principal == "user:alice@example.com")'
    kubectl -n port49 logs -l app.kubernetes.io/component=port49d --tail=-1 | jq -rR 'fromjson? | .unvalidated | select(.diagnosis == "unadmitted_source") | .source' | sort | uniq -c
    ```

- **Your device is in the third list?** It connects from another address than the inventory has. See `unadmitted_source` below.
- **A new device in none of them?** A flood may hide it. Read its address on it and
  [add it to the inventory](../operate/devices/change.md).
- **Nothing in any of them?** The device didn't reach this port49d. Check its server list and the path.
- **The person got no token at all?** Search the broker's log by person: `port49-broker` instead of `port49d`, and with Helm `component=broker`. If that finds nothing, port49 didn't
  know yet who it was: write `.verdict == "deny"` in place of `.principal == ...`, and look at the time.

## What the record says {#what-the-record-says}

Look at `reason`, or at `unvalidated.diagnosis`:

| The record says | Cause | Fix |
|---|---|---|
| `no_grants_matched` | The policy gives them no access to this device. | [Give access](../operate/people/give-access.md), or correct the device's site or platform in the inventory. |
| `token_not_found`, with `credential_unrecognized: true` | They typed a password. The device takes only port49 tokens. | Log in with [`port49 ssh`](../reference/commands/port49.md#port49-ssh). |
| `token_not_found` or `token_spent` | The token expired, was used before, or is for another device. | Get a new one with [`port49 token`](../reference/commands/port49.md#port49-token). |
| `identity_unmapped` | Their directory entry is missing, or was deleted and made again. | [A directory entry was re-created](../operate/people/recreated-directory-entry.md) |
| `sign_in_refused` | The name, password or code was wrong. `sign_in.failed` says which. | Sign in again. |
| `sign_in_throttled` or `enrollment_closed` | Too many wrong tries, or no authenticator yet. | [Reset a second factor](../operate/people/reset-second-factor.md) |
| `no_known_key_matches` or `matches_retired` | The device has a wrong or old TACACS+ key. | [Find out which](#which-key), and [put the current key on it](../operate/keys/device-key.md). |
| `unadmitted_source` | The device connects from an address port49 doesn't know. | Correct [the address](../operate/devices/change.md) in the inventory, or set the source interface on the device. |
| `transport_mismatch` | The device uses the TCP port and should use the TLS one, or the other way round. | Correct the port on the device. |
| `tls_refused` | The TLS connection failed. | [TLS problems](tls.md). |
| `device_quarantined` or `admission_refused` | port49 refuses the device, because the policy can't work on it or the inventory is wrong. | [Devices port49 leaves out](devices-left-out.md). |

Any other word is in [Reason codes](../reference/reason-codes.md).

Don't restart port49d for one device, and don't widen the policy to see if it helps.

## A session ended early {#my-session-ended-early}

The person was logged in, and now commands are refused or the session closed. Search the broker's log for the person and read the
last `refresh` or `revoke` record.

| Cause | What to do |
|---|---|
| The session reached its longest life ([`max_session_age`](../reference/config/policy.md#roles-max_session_age)), or their company sign-in ended. | Sign in again with [`port49 login`](../reference/commands/port49.md#port49-login). |
| `credential_revoked`: someone revoked them, or they lost their last access to the device. | Read the record. It says who, or why. |
| `context_stale`: port49 couldn't re-check them for 4 hours ([`session.stale_after`](../reference/config/port49d.md#session-stale_after)). | Bring the broker or the directory back. Don't set this limit to `0s`: that removes it. |

## "The principal was revoked" {#it-says-the-principal-was-revoked-at}

`port49` prints `this principal was revoked at <time>`. Nobody gets a token until an admin undoes it.

1. On **your computer**, list the revocations with [`port49 revoke`](../reference/commands/port49.md#port49-revoke):

    ```sh title="On your computer"
    port49 revoke --list
    ```
2. Find out why it was made, before you undo it.
3. If it was a mistake, [undo it](../operate/people/revoke.md):

    ```sh title="On your computer"
    port49 revoke --principal user:alice@example.com --undo
    ```

If the message says `this certificate was revoked at its CA`, an undo doesn't help. The person needs a new certificate.

## `port49 ssh` sends an empty password {#port49-ssh-sends-an-empty-password}

`ssh` can't run `port49` as its password helper if the program is setgid or has file capabilities. On **your computer**, check it:

```sh title="On your computer"
ls -l $(command -v port49)
getcap $(command -v port49)
```

You should see `-rwxr-xr-x`, and nothing from `getcap`. If not, [install the client again](../use/install-client.md). Don't put a
password in a script instead.

## Which key a device uses {#which-key}

1. Capture a login attempt of the device, here `10.0.0.5`, and stop the capture with Ctrl-C. Do it on **the port49d server**. With Helm, do it on the node that runs the port49d pod:

    ```sh title="On the port49d server"
    sudo tcpdump -s 0 -w leaf1.pcap 'tcp dst port 49 and src host 10.0.0.5'
    ```

2. Ask [`port49d key diagnose`](../reference/commands/port49d.md#port49d-key-diagnose) which key the device uses:

    === "systemd"

        On **the port49d server**:

        ```sh title="On the port49d server"
        sudo -u port49d port49d key diagnose --device leaf1 --capture - < leaf1.pcap
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose exec -T port49d port49d key diagnose --device leaf1 --capture - < leaf1.pcap
        ```

    === "Helm"

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec -i port49-port49d-0 -- port49d key diagnose --config /etc/port49/config/port49d.yaml --device leaf1 --capture - < leaf1.pcap
        ```

We haven't run the container and Helm commands of step 2.
