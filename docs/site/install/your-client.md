---
title: Set up your own client
description: Install the port49 client on your own computer, tell it where the broker is, and sign in once, before you set up devices and policy.
---

# Set up your own client

At the end you are signed in to port49 from your own computer, and you know what to give your colleagues. You need the broker running and
the [sign-in you chose](sign-in/which-one-is-yours.md) set up.

## 1. Install the client

Follow [Install the client](../use/install-client.md). `port49 --version` then prints the version.

## 2. Get the broker's CA

The client has to know which CA issued the broker's own certificate, `broker.pem` in [step 3 of your install guide](systemd.md#3-make-the-secrets). This is
not the CA of your people's certificates.

1. Copy that CA's certificate to `~/.port49/broker-ca.pem` on your computer. It isn't secret.
2. Make sure only you can write the file and the folder. The client refuses them otherwise.

## 3. Write the client config

=== "OIDC"

    ```yaml title="~/.port49/config.yaml"
    broker: https://broker.example.com:8443
    broker_ca: ~/.port49/broker-ca.pem
    method: oidc
    oidc_redirect_port: 18749
    ```

    If your company's own CA issued the provider's certificate, add [`oidc_ca`](../reference/config/client.md#oidc_ca) with that CA's file.

=== "Client certificate"

    ```yaml title="~/.port49/config.yaml"
    broker: https://broker.example.com:8443
    broker_ca: ~/.port49/broker-ca.pem
    method: x509
    cert: ~/.port49/alice.pem
    key: ~/.port49/alice-key.pem
    ```

=== "Directory password"

    ```yaml title="~/.port49/config.yaml"
    broker: https://broker.example.com:8443
    broker_ca: ~/.port49/broker-ca.pem
    method: directory
    ```

[`broker`](../reference/config/client.md#broker) is the name in the broker's certificate. With two brokers, it is the name they share. The other settings are in
the [client reference](../reference/config/client.md).

## 4. Sign in

```sh title="On your workstation"
port49 login
```

You should see `port49: logged in to <broker>; the session ends at <time>`. You don't need a policy or a device for this. If it fails,
[Log in to a device](../use/log-in.md#sign-in) says what the message means.

[`port49 login`](../reference/commands/port49.md#port49-login) leaves a small program running, the agent, which holds your session. To sign out, stop it: `kill <pid>`, with the `agent pid` that `port49 login` printed.

## 5. What to give your colleagues

- The broker's CA file and a config like yours. On a shared computer, one copy at `/etc/port49/config.yaml` serves everyone.
- The pages [Install the client](../use/install-client.md) and [Log in to a device](../use/log-in.md).

Next: [Tell port49 about your devices](devices/index.md).
