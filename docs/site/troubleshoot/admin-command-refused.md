---
title: An admin command is refused
description: Why port49 revoke, port49 directory or another admin command is refused, and what to do.
---

# An admin command is refused

[`port49 revoke`](../reference/commands/port49.md#port49-revoke) and `port49 directory` need two things: a right in the policy, and a
touch of your YubiKey. The message says which one is missing.

If you must lock someone out now and can't fix it at once, ask another admin to run the command. If no broker answers, use the
[offline revoke](../operate/people/revoke.md#break-glass).

| The message says | What is wrong | What to do |
|---|---|---|
| `refused:` ... `add the right under your subject's api:` | The policy gives you no admin right. Until someone has one, port49 refuses every admin command. | [Add the right](../install/admin-access.md). |
| `refused: you need the right sync_inventory` | `port49 inventory sync` needs that right, and the policy gives you none. | [Add the right](../install/admin-access.md#rights). No touch was asked for. |
| `the broker ... is unreachable. No sync was asked for` | No broker answers `port49 inventory sync`. | Ask root to run `port49-inventory sync` on the inventory server, or [start the broker](nobody-can-log-in.md#start-port49d). |
| `no agent is running for you` | You aren't logged in. | Run [`port49 login`](../reference/commands/port49.md#port49-login), then try again. |
| `admin operations need a press of your security key` | Your sign-in key isn't on a YubiKey. | Log in with [the key on your YubiKey](../use/hardware-keys.md). |
| `no touch within 15s` | You didn't touch your YubiKey in time. | Run it again, and touch it when it blinks. |
| `the broker refused the touch: the touch slot's attestation does not verify` | The security key isn't a YubiKey, or Yubico's certificate for it is newer than the broker's file. | Use a YubiKey, or [add the newer certificate](#attestation-roots). |
| `no attestation roots are loaded` | The broker's file with Yubico's certificates is missing or can't be read. | [Put the file back](#attestation-roots). |
| `store_unavailable`, or `the store did not answer` | etcd is down, so nothing was saved. | [Bring etcd back](etcd.md), then run it again. |
| `the broker could not confirm it` | etcd stopped answering. The command may have worked. | [Bring etcd back](etcd.md), and look at `port49 revoke --list` before you run it again. |
| `the broker did not answer` | The broker is down. It may have run the command first. | [Start the broker](nobody-can-log-in.md#start-port49d), then check with `port49 revoke --list`. |

If `port49 login` fails because your identity provider is down and your certificate has expired, another admin must run the command.

Don't try a refused touch again and again: it sets off the alert
[port49_admin_touch_refused](../reference/alerts.md#port49_admin_touch_refused).

## Yubico's certificates {#attestation-roots}

The broker checks that your YubiKey is a genuine one, with the file in
[`attestation_roots_file`](../reference/config/port49d.md#broker-identity-per_login_mfa-hardware_key_touch-attestation_roots_file).
port49 ships them. For a newer Yubico certificate, copy the shipped file and add the missing certificate to
the copy.

The shipped config leaves the setting out, and port49 then uses the shipped file. To use your own, add this under `broker.identity` in the
broker's config:

```yaml title="port49-broker.yaml"
broker:
  identity:
    per_login_mfa:
      hardware_key_touch: {attestation_roots_file: /etc/port49/broker/attestation-roots.pem}
```

=== "systemd"

    The shipped file is `/usr/share/port49/yubico-piv-attestation-roots.pem`. If it is missing,
    [put it back](../agents/sign-in.md#attestation-roots). On **the broker server**, save a copy of your own as `/etc/port49/broker/attestation-roots.pem`,
    add the lines to `/etc/port49/port49-broker.yaml`, and restart the broker:

    ```sh title="On the broker server"
    sudo systemctl restart port49-broker
    ```

=== "Containers"

    The shipped file is in the image. In **the Compose folder**, save a copy of your own as `local/broker/attestation-roots.pem`, and add the
    lines to `config/port49-broker.yaml`:

    ```sh title="On the broker server, in the Compose folder"
    docker compose up -d
    docker compose restart port49-broker
    ```

=== "Helm"

    The shipped file is in the image. Put a copy of your own in a ConfigMap under the name `attestation-roots.pem`, name the ConfigMap in
    [`broker.attestationRootsConfigMap`](../reference/helm-chart.md), and run `helm upgrade`.
