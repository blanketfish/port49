---
title: A lost or leaked inventory key
description: What to do if port49-inventory's signing key or certificate is lost or leaks, or if the service doesn't start.
---

# A lost or leaked inventory key

port49-inventory has two private keys: the **signing key** (`signing.key`) and the **certificate's key** (`server-key.pem`, `port49-inventory-key.pem` or
`tls.key`). Logins go on with the devices port49d has, so you have time.

| What happened | Do this |
|---|---|
| Signing key lost, and you have a copy | [Put it back](#put-it-back) |
| Signing key lost without a copy, or leaked | [Make a new signing key](#new-signing-key) |
| Certificate's key lost | Issue a new certificate, and [put it in place](../install/devices/netbox-nautobot.md#2-put-the-files-in-place) |
| Certificate's key leaked | [Give the service a new name](#new-name) |
| Both leaked | systemd and containers: new signing key first, then the new name. Helm: new name first. |
| The token leaked too | Delete it in NetBox or Nautobot, and [put a new one in place](../operate/keys/source-token.md) |
| The service can't open its saved inventory | [If port49-inventory doesn't start](#service-does-not-start) |

!!! danger "Don't restart port49d or the broker unless a step says so"
    With systemd and containers, a port49d that restarts halfway can come up without devices, and then nobody can log in through it.

## Put the signing key back {#put-it-back}

=== "systemd"

    Put your saved files back in `/etc/port49-inventory/signing`, owner `port49-inventory`, `signing.key` with mode 0600.

    On **the inventory server**:

    ```sh title="On the inventory server"
    sudo systemctl restart port49-inventory
    ```

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the inventory server, in the Compose folder"
    docker compose run --rm -T setup -c 'tar x -C /vol/inventory-etc' < local/port49-signing.tar
    docker compose up -d
    ```

=== "Helm"

    **With External Secrets,** Vault still has the key. **Where you run kubectl and helm**, have the Secret filled now. Run the second line again until the time is new:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 annotate externalsecret port49-inventory force-sync="$(date +%s)" --overwrite
    kubectl -n port49 get externalsecret port49-inventory -o custom-columns=NAME:.metadata.name,FILLED:.status.refreshTime
    ```

    Then run `kubectl -n port49 rollout restart statefulset/port49-inventory`.

    **By hand,** put your saved `~/port49-inventory` back first, then make the Secret:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-inventory --dry-run=client -o yaml \
      --from-file=signing.key="$HOME/port49-inventory/signing/signing.key" \
      --from-file=source-token="$HOME/port49-inventory/source-token" \
      --from-file=source-ca.pem="$HOME/port49-inventory/source-ca.pem" |
      kubectl -n port49 apply --server-side --force-conflicts -f -
    kubectl -n port49 rollout restart statefulset/port49-inventory
    ```

    If you use a [webhook](../operate/devices/start-a-sync.md#webhook), add `--from-file=webhook-secret="$HOME/port49-inventory/webhook-secret"`, and a line for every other file you
    added. Without it the command can take the file out, and port49-inventory doesn't start.

## Make a new signing key {#new-signing-key}

port49d takes the new signing key once a sync works, so get NetBox or Nautobot working too.

=== "systemd"

    1. Make the signing key. If `signing-2` exists from last time, that is your old key. Then write `signing-3` for `signing-2` in every step, and
       `inventory-signing-2.pub` for the old public key in steps 2 and 3. In step 5, delete `signing-2/signing.key`.

        On **the inventory server**:

        ```sh title="On the inventory server"
        sudo install -d -o port49-inventory -g port49-inventory -m 0700 /etc/port49-inventory/signing-2
        sudo -u port49-inventory port49d key inventory --dir /etc/port49-inventory/signing-2
        sudo install -m 0644 /etc/port49-inventory/signing-2/signing.pub /etc/port49/inventory-signing-2.pub
        ```

        Copy `/etc/port49/inventory-signing-2.pub` to each port49d and broker server.

    2. There, set [`verify_key_files`](../reference/config/port49d.md#inventory-service-verify_key_files) in `port49d.yaml` and
       `port49-broker.yaml`. If the old signing key **leaked**, name only the new one: the old one is accepted until the reload. If it is **lost**, name both.

        ```yaml title="/etc/port49/port49d.yaml and /etc/port49/port49-broker.yaml"
        inventory:
          service:
            verify_key_files: [/etc/port49/inventory-signing-2.pub]
        ```

        ```sh title="On the port49d and broker servers"
        sudo systemctl reload port49d port49-broker
        ```

        If port49d has to restart before step 4 is through, name both keys until then. Otherwise it serves no logins.

    3. Give the service the new signing key, and the old public key to open what it saved:

        ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
        signing_key_file: /etc/port49-inventory/signing-2/signing.key
        verify_key_files: [/etc/port49/inventory-signing.pub]
        ```

        ```sh title="On the inventory server"
        sudo -u port49-inventory port49-inventory check-config
        sudo systemctl restart port49-inventory
        ```

    4. Wait until the first command prints a line that is newer than the restart in step 3. The numbers from the other two must be the same, and `persist_failed` must be 0:

        ```sh title="On the inventory server"
        sudo journalctl -u port49-inventory --since "30 min ago" | grep 'first one signed with the signing key'
        curl -s 127.0.0.1:9051/metrics | grep '^port49_inventory_published_sequence'
        ```

        ```sh title="On the port49d and broker servers"
        curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep -e '^port49_inventory_bundle_sequence' -e '^port49_inventory_persist_failed'
        ```

    5. If you named both keys, take the old one out of both files and reload again. Then delete the old `signing.key`, and save the new folder.

=== "Containers"

    1. In **the Compose folder**, make the signing key, and start the service with it:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose stop port49-inventory
        docker compose run --rm setup /usr/local/bin/setup.sh new-signing-key
        docker compose kill -s HUP port49d port49-broker
        docker compose up -d --no-deps --force-recreate port49-inventory
        ```

    2. If the old signing key **leaked**, do step 3 now, and this one after it. Wait until the first command prints a line, and the second one the same
       number three times:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose logs port49-inventory | grep 'first one signed with the signing key'
        curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics 127.0.0.1:9051/metrics |
          grep -e '^port49_inventory_bundle_sequence' -e '^port49_inventory_published_sequence'
        ```

    3. Make port49d and the broker refuse the old signing key:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose run --rm setup /usr/local/bin/setup.sh forget-old-signing-key
        docker compose kill -s HUP port49d port49-broker
        ```

    4. [Save the new key](../install/devices/netbox-nautobot.md#4-start-it).

=== "Helm"

    You need your saved `~/port49-inventory`.

    1. **Where you run kubectl and helm**, make the signing key, and save the old public key:

        ```sh title="Where you run kubectl and helm"
        mkdir -m 0700 ~/port49-inventory/signing-new &&
          port49d key inventory --dir ~/port49-inventory/signing-new &&
          kubectl -n port49 get configmap port49-port49d -o jsonpath='{.data.inventory-signing\.pub}' > ~/port49-inventory/old.pub
        ```

    2. Give the service the new signing key.

        **With External Secrets,** save it in Vault, and have the Secret filled now. Go on only when the time is new, or the service starts with the old key:

        ```sh title="Where you run kubectl and helm"
        vault kv put -mount=secret port49/inventory/signing-key value=@"$HOME/port49-inventory/signing-new/signing.key"
        kubectl -n port49 annotate externalsecret port49-inventory force-sync="$(date +%s)" --overwrite
        kubectl -n port49 get externalsecret port49-inventory -o custom-columns=NAME:.metadata.name,FILLED:.status.refreshTime
        ```

        **By hand,** make the Secret again:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 create secret generic port49-inventory --dry-run=client -o yaml \
          --from-file=signing.key="$HOME/port49-inventory/signing-new/signing.key" \
          --from-file=source-token="$HOME/port49-inventory/source-token" \
          --from-file=source-ca.pem="$HOME/port49-inventory/source-ca.pem" |
          kubectl -n port49 apply --server-side --force-conflicts -f -
        ```

        If you use a [webhook](../operate/devices/start-a-sync.md#webhook), add `--from-file=webhook-secret="$HOME/port49-inventory/webhook-secret"`, and a line for every other file you
        added. Without it the command can take the file out, and port49-inventory doesn't start.

        Then, in `values.yaml`, under `inventoryService:`, add the text of `~/port49-inventory/old.pub`:

        ```yaml title="values.yaml"
        inventoryService:
          backupSigningPublicKey: |      # the old key, while you replace it
            <the three lines of old.pub>
        ```

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        kubectl -n port49 rollout restart statefulset/port49-inventory
        kubectl -n port49 rollout status statefulset/port49-inventory --timeout=5m
        ```

    3. Wait until this prints a line. Until step 4 the old key is still accepted, also if it leaked:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 logs port49-inventory-0 | grep 'first one signed with the signing key'
        ```

    4. Have port49d and the brokers accept only the new signing key:

        ```yaml title="values.yaml"
        inventoryService:
          signingPublicKey: |            # the new key
            <the three lines of signing-new/signing.pub>
        ```

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        kubectl -n port49 rollout status statefulset/port49-port49d
        kubectl -n port49 rollout status statefulset/port49-broker
        ```

    5. Take `backupSigningPublicKey` out of `values.yaml` again. Put the new key in the old one's place, and [save it](../install/devices/netbox-nautobot.md#4-start-it):

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        [ -d ~/port49-inventory/signing-new ] && rm -r ~/port49-inventory/signing &&
          mv ~/port49-inventory/signing-new ~/port49-inventory/signing &&
          mv ~/port49-inventory/old.pub ~/port49-inventory/old-backup.pub
        ```

The alert [`port49_inventory_bundle_refused`](../reference/alerts.md#port49_inventory_bundle_refused) can fire until you are done. If the new key leaks
too, finish first, and then start again. Reference: [`port49d key inventory`](../reference/commands/port49d.md#port49d-key-inventory),
[`port49-inventory check-config`](../reference/commands/port49-inventory.md#port49-inventory-check-config).

## Give the service a new name {#new-name}

The stolen certificate works until it expires, but only for the names in it. So the service gets a name that it doesn't have.

=== "systemd"

    1. List the old certificate's names, and choose one that isn't there and that no wildcard there covers. Add it to your DNS.

        On **the inventory server**:

        ```sh title="On the inventory server"
        openssl x509 -in /etc/port49-inventory/server.pem -noout -ext subjectAltName
        ```

    2. Issue a certificate from etcd's CA with a **new** private key, for the new and the old name. Put it in place of `server.pem` and
       `server-key.pem`, with the same owners and modes.
    3. Check that this prints 0 for both:

        ```sh title="On the port49d and broker servers"
        curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep '^port49_inventory_persist_failed'
        ```

    4. Put the new name in [`inventory.service.url`](../reference/config/port49d.md#inventory-service-url) in `port49d.yaml` and `port49-broker.yaml`.
       Restart one server after the other. A reload isn't enough.

        ```sh title="On the port49d and broker servers"
        sudo -u port49d port49d check-config
        sudo -u port49-broker port49-broker check-config
        sudo systemctl restart port49d port49-broker
        until port49d healthcheck --ready && port49-broker healthcheck --ready; do sleep 5; done
        ```

=== "Containers"

    You need no new name, because the service answers only inside the stack. Put a new certificate with a new private key in `local/etcd/`, and run
    `docker compose up -d`. If you opened the service's port 8445 to other hosts, follow the systemd steps for the port49d and broker there.

    If someone got into the Docker host or a container, set the host up again.

=== "Helm"

    1. **Where you run kubectl and helm**, list the old certificate's names:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 get secret port49-inventory-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -ext subjectAltName
        ```

        If `port49-inventory.port49.svc.cluster.local` or a wildcard for it is there, [make another Service](../agents/inventory.md#helm-new-name)
        and use its name below.

    2. Issue a certificate from etcd's CA with a **new** private key, for the new and the old name. **With External Secrets,** save it in Vault as in
       [the install](../install/devices/netbox-nautobot.md#2-put-the-files-in-place), and leave out the command below. **By hand,** put `tls.crt` and `tls.key` in
       `~/port49-inventory-tls`, and run:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 create secret tls port49-inventory-tls --dry-run=client -o yaml \
          --cert="$HOME/port49-inventory-tls/tls.crt" --key="$HOME/port49-inventory-tls/tls.key" |
          kubectl -n port49 apply --server-side --force-conflicts -f -
        ```

    3. Wait two minutes, and check that this prints 0 for each pod:

        ```sh title="Where you run kubectl and helm"
        for pod in $(kubectl -n port49 get pods -o name | grep -E 'port49d|broker' | cut -d/ -f2); do
          case $pod in *port49d*) port=9049 ;; *) port=9050 ;; esac
          kubectl get --raw "/api/v1/namespaces/port49/pods/$pod:$port/proxy/metrics" | grep '^port49_inventory_persist_failed'
        done
        ```

    4. Give port49d and the brokers the new name:

        ```yaml title="values.yaml"
        inventoryService:
          url: https://port49-inventory.port49.svc.cluster.local:8445
        ```

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        kubectl -n port49 rollout status statefulset/port49-port49d
        kubectl -n port49 rollout status statefulset/port49-broker
        ```

Use the new name in the `--service` flag of your `port49 inventory` commands too, and don't go back to the old one while the stolen
certificate is valid. Reference:
[`port49d check-config`](../reference/commands/port49d.md#port49d-check-config),
[`port49-broker check-config`](../reference/commands/port49-broker.md#port49-broker-check-config),
[`port49d healthcheck`](../reference/commands/port49d.md#port49d-healthcheck),
[`port49-broker healthcheck`](../reference/commands/port49-broker.md#port49-broker-healthcheck).

## If port49-inventory doesn't start {#service-does-not-start}

After a restored backup or a damaged disk, the service may not be able to open its saved inventory.

1. If you have a copy of the signing key from before, give the service its **public** key only. The old private key may have leaked.

    === "systemd"

        Put the old `signing.pub` in `/etc/port49-inventory/old-signing.pub`, owner `root`, mode 0644. On **the inventory server**, name it in `port49-inventory.yaml`, and start the
        service:

        ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
        verify_key_files: [/etc/port49-inventory/old-signing.pub]
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose run --rm -T setup -c 'tar xO signing/signing.pub > /vol/inventory-etc/old-backup.pub' < local/port49-signing.tar
        docker compose up -d
        ```

    === "Helm"

        **Where you run kubectl and helm**:

        ```yaml title="values.yaml"
        inventoryService:
          backupSigningPublicKey: |      # the old signing.pub
            <the three lines of the old signing.pub>
        ```

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        ```

2. Otherwise start it without its saved inventory. It reads every device again, so NetBox or Nautobot must answer first.

    === "systemd"

        On **the inventory server**:

        ```sh title="On the inventory server"
        sudo systemctl stop port49-inventory
        sudo mv /var/lib/port49-inventory "/var/lib/port49-inventory.$(date +%Y%m%dT%H%M%S)"
        sudo install -d -o port49-inventory -g port49-inventory -m 0700 /var/lib/port49-inventory
        sudo systemctl start port49-inventory
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the inventory server, in the Compose folder"
        docker compose stop port49-inventory
        docker compose run --rm setup -c 'find /vol/inventory-state -mindepth 1 -maxdepth 1 -exec rm -rf {} +'
        docker compose up -d
        ```

        If a `setup.sh` command sent you here, run it again now, with the [steps around it](#new-signing-key).

    === "Helm"

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 scale statefulset/port49-inventory --replicas=0
        kubectl -n port49 wait --for=delete pod/port49-inventory-0 --timeout=2m
        kubectl -n port49 delete pvc data-port49-inventory-0
        kubectl -n port49 scale statefulset/port49-inventory --replicas=1
        ```

3. If port49d refuses the first list because devices are missing, **don't raise the limit**.
   [What to do](../operate/devices/held-changes.md#missing-after-lost-state).

**With containers, if you lost the volumes and the signing key,** start afresh in **the Compose folder**. Nobody can log in through port49 until the first sync works:

```sh title="On the inventory server, in the Compose folder"
docker compose stop port49-inventory port49d port49-broker
docker compose run --rm setup -c 'find /vol/inventory-state /vol/broker-inventory -mindepth 1 -maxdepth 1 -exec rm -rf {} +'
docker compose up -d
```

How long a stolen key is accepted, and why the order matters: [every case](../agents/inventory.md#keys).
