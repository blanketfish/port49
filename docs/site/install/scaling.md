---
title: Scaling the service
description: Run more port49d and broker servers, so that logins keep working when one is down, with systemd or Helm.
---

# Scaling the service

Run more port49 servers, so logins keep working when one is down. Two is enough for most networks.

All servers share one etcd. port49d and the broker can run on any number of servers. The inventory sync always runs once: while it is down, logins go on with the
last device list. etcd has three members of its own.

## 1. Add the servers

=== "systemd"

    You need a working [first server](systemd.md) and a new Linux server. For a third or fourth server, do these steps again.

    !!! warning "Never make new keys on the new server"
        Don't run `port49d key sealing` or `port49-broker init-issuer` there. With other keys the servers can't read each other's records.

    1. On **the new server**, install the package ([step 1 of the guide](systemd.md#1-get-the-software)). It also makes port49's users.
    2. On **the first port49d server**, send everything in `/etc/port49` to your home folder on the new one:

        ```sh title="On the port49d server, the first one"
        sudo tar -C /etc -cf - port49 | ssh <new-server> 'umask 077; cat > port49-etc.tar'
        ```

    3. On **the new server**, unpack it and delete the copy. This keeps each file's owner and mode:

        ```sh title="On the port49d server, the new one"
        sudo tar -C /etc -xpf port49-etc.tar && shred -u port49-etc.tar
        ```

    4. If you ever used `systemctl edit` on the first server, copy `/etc/systemd/system/port49d.service.d` and `/etc/systemd/system/port49-broker.service.d` too. They can hold
       `PORT49_SITE`, a CA for revocation lists, or where a secret comes from, and port49 can fail without them. On **the new server**, set `PORT49_SITE` to its own site, and run
       `sudo systemctl daemon-reload`.
    5. On **the new server**, change every setting in `/etc/port49` that holds the first server's own address, such as
       [`listen`](../reference/config/port49d.md#listen).
    6. If people sign in with OIDC or a directory password, copy the issuing CA from **the first broker server** to **the new server**. Copy these two files and nothing
       else: the rest of the folder belongs to the first broker.

        ```sh title="On the broker server, the first one"
        sudo tar -C /var/lib/port49-broker -cf - issuing-ca.pem issuing-ca.key | ssh <new-server> 'umask 077; cat > port49-ca.tar'
        ```

        ```sh title="On the broker server, the new one"
        sudo tar -C /var/lib/port49-broker -xpf port49-ca.tar && shred -u port49-ca.tar
        ```

    7. On **the new server**, check the configs, then start both programs:

        ```sh title="On the port49d and broker servers, the new one"
        sudo -u port49d port49d check-config && sudo -u port49-broker port49-broker check-config
        sudo systemctl enable --now port49d port49-broker
        ```

        Wait a few seconds, then ask if they are ready:

        ```sh title="On the port49d and broker servers, the new one"
        port49d healthcheck --ready && port49-broker healthcheck --ready && echo ready
        ```

        **You should see:** `0 refusals` twice, then `ready`.

    Reference: [`port49d check-config`](../reference/commands/port49d.md#port49d-check-config),
    [`port49-broker check-config`](../reference/commands/port49-broker.md#port49-broker-check-config),
    [`port49d healthcheck`](../reference/commands/port49d.md#port49d-healthcheck),
    [`port49-broker healthcheck`](../reference/commands/port49-broker.md#port49-broker-healthcheck).

    We haven't tested these steps as one procedure.

=== "Containers"

    This setup runs on one machine. If you need logins to keep working when a server fails, install with [systemd](systemd.md) or [Helm](helm.md).

=== "Helm"

    You already have two of each. For more, **where you run kubectl and helm**, change the numbers in `values.yaml`:

    ```yaml title="values.yaml"
    port49d: {replicas: 3}
    broker: {replicas: 3}
    ```

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
    ```

    If people sign in with OIDC or a directory password, a new broker pod doesn't start until it has the issuing CA. Copy it from the first one:

    ```sh title="Where you run kubectl and helm"
    deploy/helm/port49/scripts/copy-issuer.sh port49 port49 --from 0
    ```

    **You should see:** a line `issuing as ... (sha256:...)` for each broker, with the same fingerprint.

    [`autoscaling.enabled`](../reference/helm-chart.md#value-autoscaling-enabled) lets Kubernetes choose the number of port49d pods. It needs a metrics adapter, and we
    haven't tested it with one.

## 2. Give the brokers one name

With Helm this is done: people already use the one address of the Service. With systemd:

1. Point one DNS name at all broker servers, or put a TCP load balancer in front of them. It must pass TLS through.
2. That name must be in every broker's certificate. If it isn't the name you already use, make a new `broker.pem` for all of them.
3. Use the name in [`broker`](../reference/config/client.md#broker) of every person's client config, and in your identity provider's logout address
   if you set one.

## 3. Tell the devices and Prometheus

- **systemd:** on **every device**, add the new port49d as another TACACS+ server, as [your platform's page](device/index.md) shows. Then add the new server
  to your [Prometheus targets](monitoring.md#1-let-prometheus-scrape-port49).
- **Helm:** nothing to do. Devices use one address for all port49d pods.

## 4. Check that it works

Stop port49d on **the first port49d server**, log in to **a device**, and start port49d again:

=== "systemd"

    ```sh title="On the port49d server, the first one"
    sudo systemctl stop port49d
    sudo systemctl start port49d
    ```

=== "Containers"

    There is only one port49d.

=== "Helm"

    Kubernetes starts the pod again by itself:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 delete pod port49-port49d-0
    ```

**You should see:** the login works while the first one is stopped. If it doesn't, start port49d again before you look for the cause.

**Next:** [Check that everything is healthy](../operate/check-health.md).
