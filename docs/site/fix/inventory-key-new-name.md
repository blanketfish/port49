---
title: Give the inventory service a new name
description: Shut out a stolen certificate of port49-inventory by giving the service a new name.
---

# Give the inventory service a new name {#new-name}

Use this when the key of the service's certificate leaked. You will end with a name the stolen certificate does not have.

A new certificate alone doesn't help, because the stolen one works until it expires. But port49d and the broker check the name. With a new name
that the stolen certificate doesn't have, it no longer fits. This works while NetBox is down, too.

=== "systemd"

    If you are making a new signing key too, finish that first, up to step 4. Before that, a restarted port49d serves no logins.

    1. Look at the names in the old certificate:

        ```sh title="On the inventory sync server"
        openssl x509 -in /etc/port49-inventory/server.pem -noout -ext subjectAltName
        ```

        Choose a name that isn't there. A wildcard such as `*.example.com` covers every name in that domain, so choose one in another domain then. Add
        the name to your DNS.

    2. Issue a certificate from etcd's CA with a **new** private key, for the new name and the old one. Put it in place of `server.pem` and `server-key.pem`, with the same
       owners and modes. The service reads it without a restart.

    3. On each port49d and broker host, check that both have a saved copy of the devices. The command must print 0 for each:

        ```sh title="On the port49d and broker servers"
        curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep '^port49_inventory_persist_failed'
        ```

    4. In `/etc/port49/port49d.yaml` and `/etc/port49/port49-broker.yaml`, put the new name into [`inventory.service.url`](../reference/config/port49d.md#inventory-service-url). Then, on one host after the other ([`port49d check-config`](../reference/commands/port49d.md#port49d-check-config),
       [`port49-broker check-config`](../reference/commands/port49-broker.md#port49-broker-check-config), [`port49d healthcheck`](../reference/commands/port49d.md#port49d-healthcheck),
       [`port49-broker healthcheck`](../reference/commands/port49-broker.md#port49-broker-healthcheck)):

        ```sh title="On the port49d and broker servers"
        sudo -u port49d port49d check-config
        sudo -u port49-broker port49-broker check-config
        sudo systemctl restart port49d port49-broker
        until port49d healthcheck --ready && port49-broker healthcheck --ready; do sleep 5; done
        ```

        A reload isn't enough. The stolen certificate fits each of them until its restart.

=== "Containers"

    You need no new name. The service's name exists only in the stack's own network, so only something on the Docker host or in the stack can answer
    there. If you have published the service's port 8443 to other hosts, which `compose.inventory.yaml` doesn't do, follow the systemd steps for the
    port49d and broker there. Put a new certificate with a new private key into `local/etcd/`, and run:

    ```sh title="On the inventory sync server, in the Compose folder"
    docker compose up -d
    ```

    If somebody got into the Docker host or a container of the stack, set the host up again.

=== "Helm"

    1. Look at the names in the old certificate:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 get secret port49-inventory-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -ext subjectAltName
        ```

        These steps use the name `port49-inventory.port49.svc.cluster.local`, which leads to the same Service. If the old certificate has it, or a wildcard
        that covers it, or if your cluster has another domain than `cluster.local`, make a Service with another name for the same pod, with `publishNotReadyAddresses: true`, and use its name.

    2. Issue a certificate from etcd's CA with a **new** private key, for the new name and the old one. With cert-manager, add the name and let it make a
       new private key. Otherwise put `tls.crt` and `tls.key` into `~/port49-inventory-tls`, and run:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 create secret tls port49-inventory-tls --dry-run=client -o yaml \
          --cert="$HOME/port49-inventory-tls/tls.crt" --key="$HOME/port49-inventory-tls/tls.key" |
          kubectl -n port49 apply --server-side --force-conflicts -f -
        ```

        The service has the new certificate after up to about 2 minutes, without a restart.

    3. Check that port49d and the brokers have a saved copy of the devices. The command must print 0 for each pod:

        ```sh title="Where you run kubectl and helm"
        for pod in port49-port49d-0:9049 port49-port49d-1:9049 port49-broker-0:9050 port49-broker-1:9050; do
          kubectl get --raw "/api/v1/namespaces/port49/pods/$pod/proxy/metrics" | grep '^port49_inventory_persist_failed'
        done
        ```

    4. Give port49d and the brokers the new name. They restart, one pod after the other:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
          --set inventoryService.url=https://port49-inventory.port49.svc.cluster.local:8443
        kubectl -n port49 rollout status statefulset/port49-port49d
        kubectl -n port49 rollout status statefulset/port49-broker
        ```

        The stolen certificate fits each pod until its restart.

Use the new name in your `port49 inventory` commands too. Don't go back to the old one while the stolen certificate is valid.
