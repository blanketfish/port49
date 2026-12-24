=== "systemd"

    ```sh title="On the broker server"
    sudo -u port49-broker port49-broker check-config
    sudo systemctl restart port49-broker
    ```

=== "Containers"

    ```sh title="On the broker server, in the Compose folder"
    docker compose run --rm setup
    docker compose run --rm --no-deps port49-broker check-config
    docker compose restart port49-broker
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values -f values.yaml
    ```
