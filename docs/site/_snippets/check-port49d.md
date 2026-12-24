=== "systemd"

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    ```

=== "Containers"

    ```sh title="On the port49d server"
    curl 127.0.0.1:9049/readyz
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl get --raw "/api/v1/namespaces/port49/pods/port49-port49d-0:9049/proxy/readyz"
    ```
