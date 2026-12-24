---
title: Add a second server
description: Run a second port49d and broker on the same etcd, so that logins go on when one server is down.
---

# A second server

With a second server, logins go on while the other one restarts or is down.

=== "systemd"

    This page adds the second server. The stores are in etcd, so the new server needs the same keys, certificates and config as the first.

=== "Containers"

    The Compose stack is one host with one port49d. For a second server, install with systemd or Helm.

=== "Helm"

    The chart runs two port49d and two brokers by default. You have nothing to do.

## Add it (systemd)

We haven't tested these steps as one procedure.

1. Install the package on the new host ([step 1](systemd.md#1-get-the-software)). It needs no etcd of its own.
2. Copy these files from the first server over a private channel. The commands, with the owners and modes, are in
   [step 3](systemd.md#3-make-the-secrets):

    - the sealing key, imported with
      [`port49d key sealing --import`](../reference/commands/port49d.md#port49d-key-sealing)
    - every device key in `/etc/port49/keys/`, under the same name
    - the certificates and keys in `/etc/port49/etcd/` and `/etc/port49/broker/`

    !!! warning "Never make a second sealing key"
        A second `port49d key sealing` without `--import` makes a different key, and the servers can't open each other's records.

3. Copy `port49d.yaml`, `port49-broker.yaml`, `policy.yaml` and, if you use one, `inventory.yaml` to `/etc/port49/`. If you run
   port49-inventory, copy its public key too. Change a setting that names the first server's own address, such as
   [`metrics_listen`](../reference/config/port49d.md#metrics_listen).
4. If people sign in with OIDC or a directory password, copy the issuing CA to the new broker
   ([step 7](systemd.md#7-make-the-issuing-ca)). Never run `init-issuer` a second time: every broker needs the same CA.
5. Check the configs and start both services ([step 6](systemd.md#6-start-port49)).
6. Give both brokers one name: DNS with both addresses, or a TCP load balancer. The name must be in both brokers' certificates and in
   [`broker`](../reference/config/client.md#broker) of every person's client config.
7. Add the new port49d as the second server on each device ([your platform's page](device/index.md)), and give Prometheus the new
   targets ([Turn on monitoring](monitoring.md)).

To check, stop port49d on the first server, log in to a device, and start it again:

```sh title="On the port49d server"
sudo systemctl stop port49d
sudo systemctl start port49d
```

You should see the login work while the first one is stopped. If it doesn't, start port49d again before you look for the cause.

Next: [Check that everything is healthy](../operate/check-health.md).
