Run this first. It asks port49d whether it is serving. The metrics port listens on `127.0.0.1` as shipped on
systemd and containers, so run it on the port49d server.

=== "systemd"

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    ```

=== "Containers"

    Run this on the Docker host. The stack publishes the port on `127.0.0.1` only.

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl get --raw "/api/v1/namespaces/port49/pods/port49-port49d-0:9049/proxy/readyz"
    ```

    With another release name, replace `port49-` at the start of the pod name.

What the answer means:

| You see | What it means |
|---|---|
| `serving` | port49d runs and answers devices. |
| `waiting for the store` | port49d's store is failing. It has closed its TACACS+ listener, and devices use their local login. [etcd is down, full or damaged](etcd.md) |
| etcd `is full`, `reports corruption`, `refuses port49d's writes` or `does not finish port49d's writes` | etcd answers reads and takes no writes. port49d has closed its listener. [etcd is down, full or damaged](etcd.md) |
| `waiting for a first bundle from the inventory service` | A fresh port49d has no device list yet, because the inventory service has not published one. [When a sync fails](sync-fails.md#service-fails) |
| `starting` or `draining` | port49d is starting, or shutting down. Wait a few seconds. |
| No answer | port49d is not running, or you asked from the wrong machine. [Start port49d](nobody-can-log-in.md#start-port49d) |
