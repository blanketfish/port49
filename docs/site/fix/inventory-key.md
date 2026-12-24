---
title: A lost or leaked inventory key
description: What to do if port49-inventory's signing key or certificate is lost or leaks, or if the service doesn't start.
---

# A lost or leaked inventory key

port49-inventory has two private keys: the **signing key** (`signing.key`), and the **certificate's key** (`server-key.pem`, `port49-inventory-key.pem`
or `tls.key`). Logins go on with the devices that port49d and the broker have, so you have time to do the steps in order. Find your case in the table, and follow its link.

| What happened | Do this |
|---|---|
| The signing key is lost, and you have a copy | [Put it back](#put-it-back) |
| The signing key is lost, and you have no copy | [Make a new signing key](#new-signing-key) |
| The signing key leaked | [Make a new signing key](#new-signing-key) |
| The certificate's key is lost | Issue a new certificate, and put it in place as in [From NetBox or Nautobot](../install/devices/netbox-nautobot.md#2-put-the-files-in-place). The service reads it without a restart. |
| The certificate's key leaked | [Give the inventory service a new name](#new-name) |
| Both leaked, with systemd or containers | [Make a new signing key](#new-signing-key) first. Then [give the service a new name](#new-name). |
| Both leaked, with Helm | [Give the inventory service a new name](#new-name) first. Then [make a new signing key](#new-signing-key). |
| The token leaked too | Delete it in NetBox or Nautobot, and put a new one in its place, as in [From NetBox or Nautobot](../install/devices/netbox-nautobot.md#2-put-the-files-in-place). |
| port49-inventory doesn't start | [If port49-inventory doesn't start](#service-does-not-start) |

With systemd and containers, don't restart port49d and the broker before you are done, unless a step says so.

## Put the signing key back {#put-it-back}

Use this when the signing key is lost and you have a copy, or when port49-inventory does not start. You will end with the service running with a key port49d and the broker accept.

=== "systemd"

    Put the files from your backup back into `/etc/port49-inventory/signing`, with the owner `port49-inventory` and the mode 0600 for
    `signing.key`. Then restart the service:

    ```sh title="On the inventory sync server"
    sudo systemctl restart port49-inventory
    ```

=== "Containers"

    ```sh title="On the inventory sync server, in the Compose folder"
    docker compose run --rm -T setup -c 'tar x -C /vol/inventory-etc' < local/port49-signing.tar
    docker compose up -d
    ```

=== "Helm"

    Put your saved `~/port49-inventory` back first. Then make the Secret again, and restart the service:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-inventory --dry-run=client -o yaml \
      --from-file=signing.key="$HOME/port49-inventory/signing/signing.key" \
      --from-file=source-token="$HOME/port49-inventory/source-token" \
      --from-file=source-ca.pem="$HOME/port49-inventory/source-ca.pem" |
      kubectl -n port49 apply --server-side --force-conflicts -f -
    kubectl -n port49 rollout restart statefulset/port49-inventory
    ```

### If port49-inventory doesn't start {#service-does-not-start}

After a restored backup or a damaged disk, its log can say that it can't open its saved inventory. Logins go on with the devices that
port49d and the broker have.

1. If you have a backup of the signing key that was in use before, give the service its **public** key only. Don't put the old private key
   back: port49d and the broker would accept it again, also if it leaked.

    === "systemd"

        Put the old `signing.pub` on the host as `/etc/port49-inventory/old-signing.pub`, owner `root`, mode 0644. Add it to `port49-inventory.yaml`,
        and start the service:

        ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
        verify_key_files: [/etc/port49-inventory/old-signing.pub]
        ```

        Only the service accepts this key. Once it has published new devices, you can take the line out again.

    === "Containers"

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose run --rm -T setup -c 'tar xO signing/signing.pub > /vol/inventory-etc/old-backup.pub' < local/port49-signing.tar
        docker compose up -d
        ```

    === "Helm"

        Save the old `signing.pub` as `~/port49-inventory/old-backup.pub`, and run:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
          --set-file inventoryService.backupSigningPublicKey="$HOME/port49-inventory/old-backup.pub"
        ```

        Only the service accepts this key. Once it has published new devices, you can take the key out again with
        `--set inventoryService.backupSigningPublicKey=`.

2. Otherwise let the service start without its saved inventory. It then reads all devices from NetBox again. First make sure that the service can
   reach the REST API of NetBox or Nautobot.

    === "systemd"

        ```sh title="On the inventory sync server"
        sudo systemctl stop port49-inventory
        sudo mv /var/lib/port49-inventory /var/lib/port49-inventory.old
        sudo install -d -o port49-inventory -g port49-inventory -m 0700 /var/lib/port49-inventory
        sudo systemctl start port49-inventory
        ```

    === "Containers"

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose stop port49-inventory
        docker compose run --rm setup -c 'find /vol/inventory-state -mindepth 1 -maxdepth 1 -exec rm -rf {} +'
        docker compose up -d
        ```

        If `new-signing-key` or `forget-old-signing-key` sent you here, run it again now, with the steps of [a new signing key](#new-signing-key).

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 scale statefulset/port49-inventory --replicas=0
        kubectl -n port49 wait --for=delete pod/port49-inventory-0 --timeout=2m
        kubectl -n port49 delete pvc data-port49-inventory-0
        kubectl -n port49 scale statefulset/port49-inventory --replicas=1
        ```

3. The service doesn't know the old devices any more, so port49d and the broker compare its first inventory with theirs. If they refuse it because
   devices are missing, [don't raise the limit](../operate/devices/held-changes.md#missing-after-lost-state). If it's because of changed keys or addresses, see
   [changed keys and addresses](../operate/devices/held-changes.md#changed-keys).

**With containers, if the volumes `port49d-etc`, `broker-etc` and `inventory-etc` are lost** and you have no backup of the key, start afresh. port49d
then serves no logins until the first sync works:

```sh title="On the inventory sync server, in the Compose folder"
docker compose stop port49-inventory port49d port49-broker
docker compose run --rm setup -c 'find /vol/inventory-state /vol/broker-inventory -mindepth 1 -maxdepth 1 -exec rm -rf {} +'
docker compose up -d
```

## Make a new signing key {#new-signing-key}

Use this when the signing key of port49-inventory leaked, or is lost and you have no copy. You will end with a new key that port49d and the broker accept, and the old one refused. Logins go on meanwhile with the devices they already have.

The service signs with the new key only after a sync that works. So if NetBox or Nautobot is down, get it back too.

=== "systemd"

    1. On the service's host, make the key. The command refuses a directory that already has one. If `signing-2` exists from
       the last time, its key is the old one now. Then use other names in all steps:

        | The steps say | Use |
        |---|---|
        | `/etc/port49-inventory/signing-2` | `/etc/port49-inventory/signing-3` |
        | `/etc/port49/inventory-signing-2.pub` | `/etc/port49/inventory-signing-3.pub` |
        | `/etc/port49-inventory/signing` | `/etc/port49-inventory/signing-2` |
        | `/etc/port49/inventory-signing.pub` | `/etc/port49/inventory-signing-2.pub` |

        If `signing-3` exists too, count on in the same way: the old key is the one with the highest number.

        Command reference: [`port49d key inventory`](../reference/commands/port49d.md#port49d-key-inventory).

        ```sh title="On the inventory sync server"
        sudo install -d -o port49-inventory -g port49-inventory -m 0700 /etc/port49-inventory/signing-2
        sudo -u port49-inventory port49d key inventory --dir /etc/port49-inventory/signing-2
        sudo install -m 0644 /etc/port49-inventory/signing-2/signing.pub /etc/port49/inventory-signing-2.pub
        ```

        Copy `/etc/port49/inventory-signing-2.pub` to each port49d and broker host.

    2. On each of these hosts, name the new key in `/etc/port49/port49d.yaml` and in `/etc/port49/port49-broker.yaml`. The same lines go in both files. The setting is [`inventory.service.verify_key_files`](../reference/config/port49d.md#inventory-service-verify_key_files).

        If the old key **leaked**, name only the new one:

        ```yaml title="/etc/port49/port49d.yaml"
        inventory:
          service:
            verify_key_files: [/etc/port49/inventory-signing-2.pub]
        ```

        If it is only **lost**, name both, so that a restart in the meantime does no harm:

        ```yaml title="/etc/port49/port49d.yaml"
        inventory:
          service:
            verify_key_files: [/etc/port49/inventory-signing.pub, /etc/port49/inventory-signing-2.pub]
        ```

        Then reload both. The log says which keys they accept:

        ```sh title="On the port49d and broker servers"
        sudo systemctl reload port49d port49-broker
        sudo journalctl -u port49d -u port49-broker -b | grep 'verify key(s) in force'
        ```

        **If the old key leaked,** a port49d that has to restart before step 4 is through serves no logins. Then name the old key again beside the new one, as
        for a lost key, and restart it. It starts with its saved devices. Until you take the old key out again, after step 4, that host accepts it.

    3. On the service's host, set in `/etc/port49-inventory/port49-inventory.yaml`:

        ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
        signing_key_file: /etc/port49-inventory/signing-2/signing.key
        verify_key_files: [/etc/port49/inventory-signing.pub]
        ```

        The second line is the old public key, so that the service can open what it saved. Then restart it
        ([`port49-inventory check-config`](../reference/commands/port49-inventory.md#port49-inventory-check-config)):

        ```sh title="On the inventory sync server"
        sudo -u port49-inventory port49-inventory check-config
        sudo systemctl restart port49-inventory
        ```

    4. Wait until the first command prints a line. Then port49d and the broker get the new devices within 30 seconds:

        ```sh title="On the inventory sync server"
        sudo journalctl -u port49-inventory -b | grep 'first one signed with the signing key'
        curl -s 127.0.0.1:9051/metrics | grep '^port49_inventory_published_sequence'
        ```

        On each port49d and broker host, check that they have the same number:

        ```sh title="On the port49d and broker servers"
        curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep -e '^port49_inventory_bundle_sequence' -e '^port49_inventory_persist_failed'
        ```

        `port49_inventory_persist_failed` must be 0. Until this step is through, the alert
        [port49_inventory_bundle_refused](../reference/alerts.md#port49_inventory_bundle_refused) can fire.

    5. If you named both keys in step 2, take the old one out and reload again. Then delete the old private key,
       `/etc/port49-inventory/signing/signing.key`, and save the new directory with your other secrets.

=== "Containers"

    1. Check that the service can read NetBox: `docker compose exec port49-inventory port49-inventory sync --dry-run`. Without a sync that
       works, nothing is signed with the new key. If the service doesn't run, go on with step 2. If the key leaked, go on even if this fails:
       logins go on, and the service signs as soon as it can read NetBox.
    2. Stop the service, make the key, tell port49d and the broker, and start the service:

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose stop port49-inventory
        docker compose run --rm setup /usr/local/bin/setup.sh new-signing-key
        docker compose kill -s HUP port49d port49-broker
        docker compose up -d --no-deps --force-recreate port49-inventory
        ```

    3. If the old key leaked, do step 5 now and then step 4. If port49d restarts in between, it waits for the first sync that works, and serves no
       logins until then. Until step 4 is through, the alert
       [port49_inventory_bundle_refused](../reference/alerts.md#port49_inventory_bundle_refused) can fire.
    4. Wait for the first devices that are signed with the new key. port49d and the broker have them when the first command prints a line,
       and the second one prints the same number three times:

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose logs port49-inventory | grep 'first one signed with the signing key'
        curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics 127.0.0.1:9051/metrics |
          grep -e '^port49_inventory_bundle_sequence' -e '^port49_inventory_published_sequence'
        ```

    5. Let port49d and the broker refuse the old key:

        ```sh title="On the inventory sync server, in the Compose folder"
        docker compose run --rm setup /usr/local/bin/setup.sh forget-old-signing-key
        docker compose kill -s HUP port49d port49-broker
        ```

    6. Save the new key as in [From NetBox or Nautobot, step 4](../install/devices/netbox-nautobot.md#4-start-it).

    Both `setup.sh` commands print which keys port49d and the broker accept before and after the SIGHUP, and the two log them as well. If the
    new key leaks too, do step 5 if you haven't, and start again at step 2.

=== "Helm"

    Put your saved `~/port49-inventory` back first. If you have none, put the token and NetBox's CA there again, as in
    [From NetBox or Nautobot](../install/devices/netbox-nautobot.md#2-put-the-files-in-place).

    1. Make the key, and save the old public key:

        ```sh title="Where you run kubectl and helm"
        mkdir -m 0700 ~/port49-inventory/signing-new
        port49d key inventory --dir ~/port49-inventory/signing-new
        kubectl -n port49 get configmap port49-port49d -o jsonpath='{.data.inventory-signing\.pub}' > ~/port49-inventory/old.pub
        ```

    2. Give the service the new key. Only the service restarts:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 create secret generic port49-inventory --dry-run=client -o yaml \
          --from-file=signing.key="$HOME/port49-inventory/signing-new/signing.key" \
          --from-file=source-token="$HOME/port49-inventory/source-token" \
          --from-file=source-ca.pem="$HOME/port49-inventory/source-ca.pem" |
          kubectl -n port49 apply --server-side --force-conflicts -f -
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
          --set-file inventoryService.backupSigningPublicKey="$HOME/port49-inventory/old.pub"
        kubectl -n port49 rollout restart statefulset/port49-inventory
        kubectl -n port49 rollout status statefulset/port49-inventory --timeout=5m
        ```

        port49d and the brokers refuse its new inventory and go on with the devices they have. The alert
        [port49_inventory_bundle_refused](../reference/alerts.md#port49_inventory_bundle_refused) can fire until step 4.

    3. Wait until this prints a line. It comes after the first sync that works:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 logs port49-inventory-0 | grep 'first one signed with the signing key'
        ```

    4. Let port49d and the brokers accept the new key only. They restart, one pod after the other, and each takes its devices from the service:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
          --set-file inventoryService.signingPublicKey="$HOME/port49-inventory/signing-new/signing.pub"
        kubectl -n port49 rollout status statefulset/port49-port49d
        kubectl -n port49 rollout status statefulset/port49-broker
        ```

        If a pod doesn't get ready, the other one goes on with logins. Its [log](index.md#read-the-log) says why.

    5. Put the new key in the place of the old one, and save it as in [From NetBox or Nautobot, step 4](../install/devices/netbox-nautobot.md#4-start-it). The old public key
       stays in the directory, in case the service's volume [comes back from a backup](#service-does-not-start):

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values --set inventoryService.backupSigningPublicKey=
        rm -r ~/port49-inventory/signing
        mv ~/port49-inventory/old.pub ~/port49-inventory/old-backup.pub
        mv ~/port49-inventory/signing-new ~/port49-inventory/signing
        ```

    If the new key leaks too, finish all the steps, and then start again at step 1.

### Why the steps are like this

- **An attacker needs both keys, and the service's address.** port49d and the broker take devices only from a server with the service's certificate, and only if the list
  is signed. With both, somebody can take devices away, or change their addresses, sites and roles. They can't read or set shared keys.
- **How long a leaked signing key is accepted.** With systemd and containers, until the reload in which port49d and the broker lose the old public key. With Helm, until the restarts of
  step 4 are through, usually some minutes after you begin, because the pods can't be reloaded.
- **With Helm and NetBox down there is no quicker way.** Until a sync works, the old signing key stays accepted. Doing step 4 earlier doesn't help: the first restarted pod waits for devices, and the other one
  goes on with the old key. The new name is what shuts an attacker out in the meantime.
- **Why the order differs if both leaked.** With systemd and containers, the old signing key is out at once. Helm needs a sync for that, and the new name doesn't.
- **What was already delivered stays** until the service signs newer devices. The new signing key does that.

## Give the inventory service a new name {#new-name}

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
