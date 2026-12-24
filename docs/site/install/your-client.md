---
title: Set up your own client
description: Install the port49 client on your own computer, tell it where the broker is, and sign in once, before you set up devices and policy.
---

# Set up your own client

This page installs the `port49` client on your own computer and signs you in once. At the end `port49 login` works for you, and you
know what to give the other people who will use port49. You need the broker running ([Install the servers](index.md)) and the
sign-in you chose ([OIDC](sign-in/oidc.md), [client certificates](sign-in/client-certificate.md) or [directory password](sign-in/directory-password.md)).

## 1. Install the client

Follow [Install the client](../use/install-client.md) on your own computer. You should see `port49 --version` print the release
version.

## 2. Get the broker's CA

The client checks the broker's certificate against a CA file that you give it. It is the CA that issued the broker's TLS certificate
([the certificates](index.md#the-certificates)). It is not the CA of your people's client certificates. The file is public. If a public CA issued the broker's certificate, take that CA's certificate, or your system's bundle.

1. Copy that CA certificate to your computer, to `~/.port49/broker-ca.pem`.
2. Make sure nobody else can write the file or the folder. The client refuses a file that others can write.

## 3. Write the client config

Create `~/.port49/config.yaml`. Give it the broker's address and CA, and your sign-in method:

```yaml title="~/.port49/config.yaml"
broker: https://broker.example.com:8443
broker_ca: ~/.port49/broker-ca.pem
method: oidc
oidc_redirect_port: 18749
```

The keys:

- [`broker`](../reference/config/client.md#broker): the broker's address, with the port (8443 unless you changed it). With two brokers, it is the one name both brokers' certificates carry ([step 3 of your install guide](systemd.md#3-make-the-secrets))
- [`broker_ca`](../reference/config/client.md#broker_ca): the CA file from step 2
- [`method`](../reference/config/client.md#method): `oidc`, `directory` for a directory password, or `x509` for a client certificate. Without it, the client uses `x509`.

With OIDC, [`oidc_redirect_port`](../reference/config/client.md#oidc_redirect_port) is the port you registered at the provider ([OIDC](sign-in/oidc.md)). If the provider's certificate comes from your company's own CA, copy that CA too and
add [`oidc_ca: ~/.port49/idp-ca.pem`](../reference/config/client.md#oidc_ca). With a client certificate, drop that line and set
[`cert`](../reference/config/client.md#cert) and [`key`](../reference/config/client.md#key) to your own certificate and key.

## 4. Log in once

Command reference: [`port49 login`](../reference/commands/port49.md#port49-login).

```sh title="On your workstation"
port49 login
```

You should see `port49: logged in to <broker>; the session ends at <time>`. This checks the broker, its CA and your sign-in. It needs no
policy and no device. If it fails, [Log in](../use/log-in.md#sign-in) lists what each message means.

There is no sign-out command. To end the session now, stop the agent: `kill <pid>`, with the `agent pid` that `port49 login` printed. The agent's socket and
log follow `XDG_RUNTIME_DIR`, not your home folder.

## 5. What to give other people

Everyone who will use port49 needs the same three things. Hand them over once:

1. The broker's address and the CA file from step 2.
2. A config file like the one above, with their own `cert` and `key` if they use certificates. One copy at `/etc/port49/config.yaml` on a shared computer serves everyone on it.
3. The pages [Install the client](../use/install-client.md) and [Log in](../use/log-in.md#sign-in).

## Next

[Tell port49 about your devices](devices/index.md).
