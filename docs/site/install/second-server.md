---
title: A second server
description: Run a second port49d and broker on the same etcd, so that logins go on when one server is down.
---

# A second server

At the end of this page a second port49d and broker use the same etcd as the first, and logins go on while either server is down.

=== "systemd"

    Follow the steps below. You need a working [first server](systemd.md) and a new Linux server.

=== "Containers"

    The Compose stack is one host, so it can't have a second server. Install with systemd or Helm instead.

=== "Helm"

    You already have two of each. There is nothing to do.

We haven't tested these steps as one procedure.

## 1. Copy the first server's files

The new server needs the same keys, certificates and config.

!!! warning "Never make new keys here"
    Don't run `port49d key sealing` or `port49-broker init-issuer` on the new server. With other keys the two servers can't read each other's
    records.

1. Install the package on the new server ([step 1 of the guide](systemd.md#1-get-the-software)). It also makes port49's users.
2. On the first server, send everything in `/etc/port49` to your home folder on the new one:

    ```sh title="On the port49d server, the first one"
    sudo tar -C /etc -cf - port49 | ssh <new-server> 'umask 077; cat > port49-etc.tar'
    ```
3. On the new server, unpack it and delete the copy. This keeps each file's owner and mode:

    ```sh title="On the port49d server, the new one"
    sudo tar -C /etc -xpf port49-etc.tar && shred -u port49-etc.tar
    ```
4. In the new server's config, change any setting that holds the first server's own address, such as
   [`metrics_listen`](../reference/config/port49d.md#metrics_listen).
5. If people sign in with OIDC or a directory password, copy the issuing CA too. Copy these two files and nothing else: the rest of the folder
   belongs to the first broker.

    ```sh title="On the broker server, the first one"
    sudo tar -C /var/lib/port49-broker -cf - issuing-ca.pem issuing-ca.key | ssh <new-server> 'umask 077; cat > port49-ca.tar'
    ```

    ```sh title="On the broker server, the new one"
    sudo tar -C /var/lib/port49-broker -xpf port49-ca.tar && shred -u port49-ca.tar
    ```

## 2. Start it

Check the configs, then start both programs, with [`port49d check-config`](../reference/commands/port49d.md#port49d-check-config),
[`port49-broker check-config`](../reference/commands/port49-broker.md#port49-broker-check-config),
[`port49d healthcheck`](../reference/commands/port49d.md#port49d-healthcheck) and
[`port49-broker healthcheck`](../reference/commands/port49-broker.md#port49-broker-healthcheck):

```sh title="On the port49d and broker servers, the new one"
sudo -u port49d port49d check-config && sudo -u port49-broker port49-broker check-config
sudo systemctl enable --now port49d port49-broker
port49d healthcheck --ready && port49-broker healthcheck --ready && echo ready
```

**You should see:** `0 refusals` twice, then `ready`.

## 3. Give both brokers one name

People use one name, and either broker can answer: sessions and logouts are in etcd.

1. Point one DNS name at both servers, or put a TCP load balancer in front of them. It must pass TLS through.
2. That name must be in both brokers' certificates. If it isn't the name you already use, make a new `broker.pem` for both.
3. Use the name in [`broker`](../reference/config/client.md#broker) of every person's client config, and in your identity provider's logout address
   if you set one.

## 4. Tell the devices and Prometheus

1. Add the new port49d as the second TACACS+ server on each device, as [your platform's page](device/index.md) shows.
2. Add the new server to your [Prometheus targets](monitoring.md#1-let-prometheus-scrape-port49).

## Check that it works

Stop port49d on the first server and log in to a device. Then start it again:

```sh title="On the port49d server, the first one"
sudo systemctl stop port49d
sudo systemctl start port49d
```

**You should see:** the login works while the first one is stopped. If it doesn't, start port49d again before you look for the cause.

**Next:** [Check that everything is healthy](../operate/check-health.md).
