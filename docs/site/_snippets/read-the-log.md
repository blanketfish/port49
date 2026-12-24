Each process writes its log to its standard output: the ordinary messages and, as one JSON line each, the
[decision records](../reference/decision-log.md). Login records (`redeem`, `authorize_session`) are in port49d's log.
Token records (`mint`, `revoke`) are in the broker's log. `published bundle` is in port49-inventory's log.

=== "systemd"

    Read the last lines of each log:

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b -n 100 --no-pager
    ```

    ```sh title="On the broker server"
    sudo journalctl -u port49-broker -b -n 100 --no-pager
    ```

    ```sh title="On the inventory sync server"
    sudo journalctl -u port49-inventory -b -n 100 --no-pager
    ```

    Find the records of one device (by its address as port49 saw it) or one person. Use `-u port49-broker` on the broker
    server for token records:

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b -o cat | jq -R 'fromjson? | select(.device.nas == "10.0.0.5")'
    sudo journalctl -u port49d -b -o cat | jq -R 'fromjson? | select(.principal == "user:alice@example.com")'
    ```

=== "Containers"

    Read the last lines of each log:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose logs --tail 100 port49d
    docker compose logs --tail 100 port49-broker
    docker compose logs --tail 100 port49-inventory
    ```

    Find the records of one device (by its address as port49 saw it) or one person. Use `port49-broker` for token records:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose logs --no-log-prefix port49d | jq -R 'fromjson? | select(.device.nas == "10.0.0.5")'
    docker compose logs --no-log-prefix port49d | jq -R 'fromjson? | select(.principal == "user:alice@example.com")'
    ```

=== "Helm"

    Each pod has its own log. The commands name the first pod of the release `port49` in the namespace `port49`; the second
    one ends in `-1`. With another release name, replace `port49-` at the start of each name.

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 logs --tail 100 port49-port49d-0
    kubectl -n port49 logs --tail 100 port49-broker-0
    kubectl -n port49 logs --tail 100 port49-inventory-0
    ```

    Find the records of one device (by its address as port49 saw it) or one person. Use `port49-broker-0` for token records:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 logs port49-port49d-0 | jq -R 'fromjson? | select(.device.nas == "10.0.0.5")'
    kubectl -n port49 logs port49-port49d-0 | jq -R 'fromjson? | select(.principal == "user:alice@example.com")'
    ```
