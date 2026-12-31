---
title: Set up your own client
description: Install the port49 client on your own computer, tell it where the broker is, and sign in once, before you set up devices and policy.
---

# Set up your own client

Sign in to port49 from your own computer, and prepare the two files your colleagues need. You need the broker running and
the [sign-in you chose](sign-in/which-one-is-yours.md) set up.

Run the commands on **your computer**.

## 1. Install the client

Follow [Install the client](../use/install-client.md). `port49 --version` then prints the version.

## 2. Copy the CA of the broker's certificate {#2-get-the-brokers-ca}

The client uses this file to check that it's talking to your real broker, the way a browser checks a website. You need it even if your computer
already trusts that CA. It's `broker-ca.pem` if you made it with [our script](index.md#the-brokers-certificate), or the certificate of your company's own CA. If you
don't know which one, ask whoever gave you `broker.pem`. It isn't secret.

```sh title="On your computer"
mkdir -p -m 700 ~/.port49
install -m 600 broker-ca.pem ~/.port49/
```

The client refuses the file if anyone else can change it.

## 3. Write the client config

=== "OIDC"

    ```yaml title="~/.port49/config.yaml"
    broker: https://broker.example.com:8443    # the name in the broker's certificate
    broker_ca: broker-ca.pem                   # the CA that signed that certificate
    method: oidc
    ```

    If your company's own CA issued the provider's certificate, add [`oidc_ca`](../reference/config/client.md#oidc_ca) with that CA's file.

=== "Client certificate"

    ```yaml title="~/.port49/config.yaml"
    broker: https://broker.example.com:8443    # the name in the broker's certificate
    broker_ca: broker-ca.pem                   # the CA that signed that certificate
    method: certificate
    cert: ~/.port49/alice.pem
    key: ~/.port49/alice-key.pem
    ```

=== "Directory password"

    ```yaml title="~/.port49/config.yaml"
    broker: https://broker.example.com:8443    # the name in the broker's certificate
    broker_ca: broker-ca.pem                   # the CA that signed that certificate
    method: directory_password
    ```

With more than one broker, [`broker`](../reference/config/client.md#broker) is the name they share.
[`broker_ca`](../reference/config/client.md#broker_ca) is in the same folder as the config. The other settings are in the
[client reference](../reference/config/client.md).

## 4. Sign in

```sh title="On your computer"
port49 login
```

You should see `Signed in as <you> until <time> (<hours>)`. You don't need a policy or a device for this. If it fails,
[Log in to a device](../use/log-in.md#sign-in) says what the message means.

[`port49 login`](../reference/commands/port49.md#port49-login) leaves a small program running, the agent, which holds your session. To sign out, run [`port49 logout`](../reference/commands/port49.md#port49-logout).

## 5. Give your colleagues their settings

They need two files, the same for everyone: `broker-ca.pem`, and this `config.yaml`:

=== "OIDC"

    ```yaml title="config.yaml"
    broker: https://broker.example.com:8443
    broker_ca: broker-ca.pem
    method: oidc
    ```

=== "Client certificate"

    ```yaml title="config.yaml"
    broker: https://broker.example.com:8443
    broker_ca: broker-ca.pem
    method: certificate
    cert: ~/.port49/cert.pem       # where each person keeps their own certificate
    key: ~/.port49/key.pem
    ```

=== "Directory password"

    ```yaml title="config.yaml"
    broker: https://broker.example.com:8443
    broker_ca: broker-ca.pem
    method: directory_password
    ```

- **On computers your company manages,** put both files in `/etc/port49/` with the tool that manages them. The owner is `root`, and the mode is
  `0644`. Your colleagues then only [install the client](../use/install-client.md) and run `port49 login`.
- **Otherwise,** send both files. [Log in to a device](../use/log-in.md) says where to put them.

Next: [Tell port49 about your devices](devices/index.md).
