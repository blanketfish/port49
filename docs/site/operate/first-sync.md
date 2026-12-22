---
title: First sync from NetBox or Nautobot
description: Set up port49-inventory, so that port49 takes its devices from NetBox or Nautobot, step by step, on a new install or a running one.
---

# First sync from NetBox or Nautobot

This page makes port49 take its devices from NetBox or Nautobot. At the end, a device you add there can log in through
port49 within ten minutes, and nobody handles a key or a certificate for it. It takes about 20 minutes. You need a
working port49 ([systemd](systemd/install.md), [containers](containers/install.md) or [Helm](helm/install.md)) and
an admin account in NetBox or Nautobot.

The steps are the same for NetBox 4.x and for Nautobot 2.x and 3.x. Where they differ, the step says so.

If port49-inventory or your source is down, logins go on with the last devices.

## What you will set up {#how-it-works}

```text
NetBox or Nautobot ──API──> port49-inventory ──signed device list──> port49d and the broker
```

1. port49-inventory asks the API of NetBox or Nautobot for your devices, with a read-only token, over HTTPS. The source needs
   no plugin and signs nothing.
2. port49-inventory turns the answer into port49's device list and signs it with its signing key.
3. port49d and the broker fetch the list over HTTPS. They take it only if the signature matches the public half
   of the key, which they have.

For example: someone adds `leaf-07`. At the next sync, port49-inventory signs a new list with `leaf-07` in it, and port49d
knows `leaf-07`. A list that someone else made, with their laptop as a device, fails the signature check, and port49d keeps the
devices it has.

??? info "The three checks, and which CA each uses"
    Three checks keep a wrong device list out. The first two ask "is this the right server?", the third "is this list
    unchanged, and from us?":

    | Check | Who checks whom | With what |
    |---|---|---|
    | 1. Server | port49-inventory checks your source, before it sends the token | the CA that issued the source's certificate |
    | 2. Server | port49d and the broker check port49-inventory | etcd's CA, which you have already. Not the broker's issuing CA, which is for people. |
    | 3. The list's signature | port49d and the broker check the list itself | the public half of the signing key |

    The third still holds where the first two can't help: if someone gets the key of port49-inventory's certificate, or a
    list comes another way.

## Where you run the commands {#where}

Each step says where it runs. In short:

| Install | Where |
|---|---|
| systemd | Steps 2 to 4 on the host that runs port49-inventory. Step 5 on one port49d host. Step 6 on each host of port49d and the broker. |
| Containers | Everything on the Docker host of port49, in `deploy/compose/`. |
| Helm | Everything on your own computer, with `kubectl` and `helm` for the cluster, in a copy of the port49 repository. `~` there means your home directory on that computer. |

Step 1 is in the web pages of NetBox or Nautobot. Step 7 is on any computer with the `port49` client.

## 1. Make a token

In NetBox's or Nautobot's web pages:

1. Make a user for port49 with **view** permission on
   [these objects](../admin/inventory.md#token-permissions), and nothing else.
2. Make a token for that user. It needs no write access.
3. Give each device that people log in to a platform and a primary IP, the address from which it connects to port49d.

## 2. Put the files in place

You handle two certificates and two CA files here, and people mix them up. This table says which is which:

| File | What it is | Who uses it |
|---|---|---|
| The service's certificate and key | port49-inventory's own certificate. You issue it from etcd's CA. | port49d and the broker check it when they fetch the list. |
| etcd's CA | The CA you already have for port49d. Nothing new to make. | port49d and the broker, to check the service's certificate. |
| `source-ca.pem` | The CA that issued the certificate of NetBox or Nautobot. It is **not** etcd's CA. | port49-inventory, to check your source before it sends the token. |

**The service's certificate.** Issue it from etcd's CA, as a server certificate only, with the name that port49d and the broker will
use in the URL. Don't issue a client certificate from that CA for it: with one, somebody could log in to etcd. port49d and the broker
trust the service without a setting.

**`source-ca.pem`.** Fill it like this:

- If your company's CA issued the certificate of your source, take that CA's root certificate.
- If a public CA issued it, take your host's own bundle, such as `/etc/ssl/certs/ca-certificates.crt` on Debian and Ubuntu, or
  `/etc/pki/tls/certs/ca-bundle.crt` on RHEL. With systemd, you can point [`ca_file`](../reference/config/port49-inventory.md#sync-ca_file) at that file instead of copying it.

If your source sends only its own certificate, without the intermediate CA, put the intermediate in the file too. To test the file
before you start, run this on the host of port49-inventory, with your source's name:

```sh title="On the inventory sync server"
openssl s_client -connect netbox.example.com:443 -verify_hostname netbox.example.com -CAfile source-ca.pem </dev/null 2>/dev/null | grep 'Verify return code'
```

Look for `Verify return code: 0 (ok)`. port49-inventory then takes the certificate too, if the name is in its alternative names. It
ignores a name that is only in the common name (CN).

=== "systemd"

    The package makes the user `port49-inventory` and the directories. On the host that runs port49-inventory you need:

    | File | Owner and mode | Holds |
    |---|---|---|
    | `/etc/port49-inventory/server.pem` | `root:root` 0644 | the service's certificate |
    | `/etc/port49-inventory/server-key.pem` | `port49-inventory:port49-inventory` 0400 | its key |
    | `/etc/port49-inventory/source-token` | `port49-inventory:port49-inventory` 0400 | the token from NetBox or Nautobot |
    | `/etc/port49-inventory/source-ca.pem` | `root:root` 0644 | the CA of NetBox's or Nautobot's certificate, also if it is a public one |
    | `/etc/port49/etcd/ca.pem` | `root:root` 0644 | etcd's CA, the same file as for port49d |
    | `/etc/port49/policy.yaml` | `root:root` 0644 | port49d's policy. If port49d runs on other hosts, roll the file out to this one too. |

    **The firewall.** The hosts of port49d and the broker must reach port 8445 here, and this host must reach NetBox or Nautobot, usually on 443.

    **The token.** Put the token from NetBox or Nautobot in its file, without showing it in the shell's history:

    ```sh title="On the inventory sync server"
    sudo install -o port49-inventory -g port49-inventory -m 0400 /dev/stdin /etc/port49-inventory/source-token
    ```

    Paste the token, press Enter, then Ctrl-D.

    **The signing key.** port49-inventory signs each device list with it, and port49d and the broker take only lists signed with it. Make it once, with [`port49d key inventory`](../reference/commands.md#port49d-key-inventory):

    ```sh title="On the inventory sync server"
    sudo -u port49-inventory port49d key inventory --dir /etc/port49-inventory/signing
    sudo install -m 0644 /etc/port49-inventory/signing/signing.pub /etc/port49/inventory-signing.pub
    ```

    Copy `/etc/port49/inventory-signing.pub` to each port49d and broker host. `signing.key` stays here. Keep a safe copy of it, as of
    your other secrets, and keep no copy of `server-key.pem` with it. Whoever has both can give port49d other devices. If you lose
    `server-key.pem`, issue a new certificate.

=== "Containers"

    On the Docker host of port49, run all commands from `deploy/compose/`. You need these files under `PORT49_COMPOSE_LOCAL` (`local/` by default):

    | File | Holds |
    |---|---|
    | `local/etcd/port49-inventory.pem`, `local/etcd/port49-inventory-key.pem` | the service's certificate and its key, for the name `port49-inventory` |
    | `local/inventory/source-token` | the token from NetBox or Nautobot |
    | `local/inventory/source-ca.pem` | the CA of NetBox's or Nautobot's certificate, also if it is a public one |

    For a trial, `compose-pki` makes the certificate with the others. `setup` copies all of `local/inventory/` to `/etc/port49-inventory/`, so the
    token and CA of a second NetBox or Nautobot go there too.

    **The token.** Put the token from NetBox or Nautobot in its file, without showing it in the shell's history:

    ```sh title="On the inventory sync server, in the Compose folder"
    mkdir -p local/inventory
    install -m 0600 /dev/stdin local/inventory/source-token
    ```

    Paste the token, press Enter, then Ctrl-D.

    **The signing key.** port49-inventory signs each device list with it, and port49d and the broker take only lists signed with it. `setup` makes it at the first start, in the `inventory-etc`
    volume.

    **The firewall.** The Docker host must reach NetBox or Nautobot, usually on 443. port49d and the broker reach the service inside the stack's
    own network.

=== "Helm"

    Run the commands on your own computer, with `kubectl` and `helm` for the cluster, from the root of a copy of the port49 repository.
    They are for a release `port49` in the namespace `port49`. Keep the files outside the repository, so
    that no secret gets into a commit:

    ```sh title="Where you run kubectl and helm"
    mkdir -m 0700 ~/port49-inventory ~/port49-inventory/signing ~/port49-inventory-tls
    ```

    Put these files there:

    | File | Holds |
    |---|---|
    | `~/port49-inventory-tls/tls.crt` and `tls.key` beside it | the service's certificate and its key, for the name `port49-inventory.port49.svc`, which is `<release>-inventory.<namespace>.svc` |
    | `~/port49-inventory/source-token` | the token from NetBox or Nautobot |
    | `~/port49-inventory/source-ca.pem` | the CA of NetBox's or Nautobot's certificate, also if it is a public one |

    **The token.** Put the token from NetBox or Nautobot in its file, without showing it in the shell's history:

    ```sh title="Where you run kubectl and helm"
    install -m 0600 /dev/stdin ~/port49-inventory/source-token
    ```

    Paste the token, press Enter, then Ctrl-D.

    **The signing key.** port49-inventory signs each device list with it, and port49d and the brokers take only lists signed with it. Make it once, with [`port49d key inventory`](../reference/commands.md#port49d-key-inventory):

    ```sh title="Where you run kubectl and helm"
    port49d key inventory --dir ~/port49-inventory/signing
    ```

    **The Secrets.** Only the service's pod mounts them:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-inventory \
      --from-file=signing.key="$HOME/port49-inventory/signing/signing.key" \
      --from-file=source-token="$HOME/port49-inventory/source-token" \
      --from-file=source-ca.pem="$HOME/port49-inventory/source-ca.pem"
    kubectl -n port49 create secret tls port49-inventory-tls \
      --cert="$HOME/port49-inventory-tls/tls.crt" --key="$HOME/port49-inventory-tls/tls.key"
    ```

    Then delete `~/port49-inventory-tls`, and keep no copy of `tls.key` with the signing key. Whoever has both can give port49d other devices. If you
    lose `tls.key`, issue a new certificate.

    If cert-manager makes the certificate, let it write the Secret `port49-inventory-tls`, and leave the last command out.

    **The firewall.** The service's pod must reach NetBox or Nautobot, usually on 443. If a NetworkPolicy limits what leaves the namespace,
    allow that. port49d and the brokers reach the service inside the cluster.

## 3. Configure the service

=== "systemd"

    On the host that runs port49-inventory:

    ```sh title="On the inventory sync server"
    sudo install -m 0644 /usr/share/doc/port49-server/examples/config/port49-inventory.yaml /etc/port49-inventory/
    ```

    Change [`url`](../reference/config/port49-inventory.md#sync-url) to your NetBox. For Nautobot, set [`type: nautobot`](../reference/config/port49-inventory.md#sync-type) too. The rest fits the files above. Every key is in the [port49-inventory configuration](../reference/config/port49-inventory.md):

    ```yaml title="/etc/port49-inventory/port49-inventory.yaml"
    --8<-- "deploy/systemd/config/port49-inventory.yaml"
    ```

=== "Containers"

    In `config/port49-inventory.yaml`, change [`url`](../reference/config/port49-inventory.md#sync-url) to your NetBox. For Nautobot, set [`type: nautobot`](../reference/config/port49-inventory.md#sync-type) too. The rest fits the files above:

    ```yaml title="config/port49-inventory.yaml"
    --8<-- "deploy/compose/config/port49-inventory.yaml"
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    cp deploy/helm/port49/examples/values-inventory.yaml ~/port49-inventory/values.yaml
    ```

    In that copy, change [`url`](../reference/config/port49-inventory.md#sync-url) to your NetBox. For Nautobot, set [`type: nautobot`](../reference/config/port49-inventory.md#sync-type) too. The rest fits the Secrets above:

    ```yaml title="values.yaml"
    --8<-- "deploy/helm/port49/examples/values-inventory.yaml"
    ```

    Settings that aren't about a source, such as [`interval`](../reference/config/port49-inventory.md#interval) and [`safety`](../reference/config/port49-inventory.md#safety-max_removed_percent), go under `config.inventory` in the same file.

Your policy's `key_groups` must match the devices, by address, site, role or name. port49d has no shared key for a device that none of them
matches, so its logins fail.

Each device needs its own name and its own address. port49 tells devices apart by them, but NetBox allows the same name in two
sites and the same address in two VRFs.

With such a pair, the sync publishes nothing, and the log names the devices with their IDs. A long list is cut there, and
`port49-inventory sync --show-left-out` lists every one. Give each device its own name and address, or
[keep the ones nobody logs in to out](../admin/inventory.md#duplicates). Two devices with the same name and no address, such as power
strips, are only left out.

## 4. Start it

=== "systemd"

    On the host that runs port49-inventory:

    ```sh title="On the inventory sync server"
    sudo -u port49-inventory port49-inventory check-config
    sudo systemctl enable --now port49-inventory
    until port49-inventory healthcheck --ready; do sleep 5; done
    sudo journalctl -u port49-inventory -b | grep 'published bundle'
    ```

    [`check-config`](../reference/commands.md#port49-inventory-check-config) ends with `the offline checks pass`. The `until` line waits for the first sync ([`healthcheck`](../reference/commands.md#port49-inventory-healthcheck)). That takes under a minute, and
    longer for thousands of devices.

    If it goes on for more than 5 minutes, stop it with Ctrl-C and read `sudo journalctl -u port49-inventory -b`. The log says what
    failed, and the service tries again after 5 minutes. To try at once, run `sudo port49-inventory sync`.

    To change a setting of the service later, edit `/etc/port49-inventory/port49-inventory.yaml`, run the `check-config` line again, and then
    `sudo systemctl restart port49-inventory`.

=== "Containers"

    Put this line into the file `.env` beside `compose.yaml`:

    ```sh title=".env"
    COMPOSE_FILE=compose.yaml:compose.inventory.yaml
    ```

    A command with `-f compose.yaml` ignores that line, and `up` with it goes back to the file. So leave `-f` out from now on.

    If port49 runs already, start the service alone. port49d and the broker keep their devices, and a changed
    `config/policy.yaml` reaches them too:

    ```sh title="On the inventory sync server, in the Compose folder"
    docker compose build
    docker compose run --rm setup /usr/local/bin/setup.sh inventory
    docker compose run --rm --no-deps port49-inventory check-config
    docker compose up -d --no-deps port49-inventory
    ```

    On a new install, start everything. port49d and the broker wait for the first sync:

    ```sh title="On the inventory sync server, in the Compose folder"
    docker compose build
    docker compose run --rm setup
    docker compose run --rm --no-deps port49-inventory check-config
    docker compose up -d
    ```

    Then, in both cases:

    ```sh title="On the inventory sync server, in the Compose folder"
    until docker compose exec port49-inventory port49-inventory healthcheck --ready; do sleep 5; done
    docker compose logs port49-inventory | grep 'published bundle'
    ```

    `check-config` ends with `the offline checks pass`. The `until` line waits for the first sync. That takes under a minute, and
    longer for thousands of devices.

    If it goes on for more than 5 minutes, stop it with Ctrl-C and read `docker compose logs port49-inventory`. The log says what
    failed, and the service tries again after 5 minutes. To try at once, run
    `docker compose exec port49-inventory port49-inventory sync`.

    Save the signing key with your other secrets:

    ```sh title="On the inventory sync server, in the Compose folder"
    (umask 077; docker compose cp port49-inventory:/etc/port49-inventory/signing - > local/port49-signing.tar)
    ```

    Without it, a lost key means [a new one](inventory-keys.md#new-signing-key). Then move the file off this host, to where you keep your
    other secrets. Beside `local/etcd/port49-inventory-key.pem`, whoever reads `local/` has both keys and can give port49d other devices.

    To change a setting of the service later, edit `config/port49-inventory.yaml`, run the `check-config` line again, and then
    `docker compose up -d` and `docker compose restart port49-inventory`.

=== "Helm"

    If port49 runs already, start the service alone. port49d and the brokers keep their devices, and their pods don't restart:

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values -f ~/port49-inventory/values.yaml \
      --set-file inventoryService.signingPublicKey="$HOME/port49-inventory/signing/signing.pub" \
      --set inventoryService.startOnly=true
    ```

    On a new install, add two flags to `helm install` in the [install guide](helm/install.md), and leave
    `--set-file inventory=inventory.yaml` out. port49d and the brokers wait for the first sync:

    ```text title="Where you run kubectl and helm"
    -f ~/port49-inventory/values.yaml
    --set-file inventoryService.signingPublicKey="$HOME/port49-inventory/signing/signing.pub"
    ```

    Then, in both cases:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 rollout status statefulset/port49-inventory --timeout=5m
    kubectl -n port49 logs port49-inventory-0 | grep 'published bundle'
    ```

    The first command waits for the first sync, usually less than a minute, and longer for thousands of devices. If it gives up, read
    `kubectl -n port49 logs port49-inventory-0`. The log says what failed, and the service tries again after 5 minutes. To try at once, run
    `kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync`.

    Save `~/port49-inventory` with your other secrets, then delete it here when you are done with this page. Without the signing key in it, a lost Secret means
    [a new key](inventory-keys.md#new-signing-key).

    To change a setting of the service later, edit `values.yaml` and run
    `helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values -f ~/port49-inventory/values.yaml`. The service restarts by itself.

The log line says how many devices came:

```text title="You should see"
port49-inventory: sync (startup): published bundle 1 (sha256:...): first bundle: +412 device(s); 0 quarantined
```

Compare the number with the one in NetBox. To see devices that were left out, and why, run [`port49-inventory sync --show-left-out`](../reference/commands.md#port49-inventory-sync):

=== "systemd"

    ```sh title="On the inventory sync server"
    sudo port49-inventory sync --show-left-out
    ```

=== "Containers"

    ```sh title="On the inventory sync server, in the Compose folder"
    docker compose exec port49-inventory port49-inventory sync --show-left-out
    ```

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --show-left-out
    ```

If it prints that a platform is unknown, port49 doesn't know the name that NetBox has for it, and logins there get no privilege level. Give the
name port49's own in [`platform_aliases`](../reference/config/port49-inventory.md#sync-platform_aliases), and restart the service.

port49-inventory asks NetBox again every 10 minutes, so a new device can take that long to arrive. To get it at once, run
`port49-inventory sync` as above. For every change to arrive at once, set up a webhook in NetBox, and
[`webhook_listen`](../reference/config/port49-inventory.md#webhook_listen) and
[`webhook_secret_ref`](../reference/config/port49-inventory.md#sync-webhook_secret_ref) here.

## 5. Moving from an inventory file {#moving-from-a-file}

Skip this on a new install.

1. Look for three things that a file can have and NetBox can't give port49:

    - **`key_ref` on a device.** Add a key group with the device's name to the policy: `{match: {name: edge-sw1}, key_ref: example}`.
    - **`key_groups` in the file.** Move them to the policy.
    - **`transport: tls`.** [Set the field in NetBox](../admin/inventory.md#synced-transport) first, or the device goes back to its shared key
      and its logins fail.

    With systemd, roll each change of the policy out to every port49d host and to the service's host, and run `sudo systemctl reload port49d`.
    With containers, run `docker compose run --rm setup /usr/local/bin/setup.sh inventory` after each change of the policy. port49d then has it
    for the comparison. With Helm, [upgrade with the changed policy](helm/upgrade.md#5-change-the-policy-or-the-inventory), and wait until it is in force.

2. Compare the two lists, with [`port49 inventory export`](../reference/commands.md#port49-inventory-export) and [`port49 inventory diff`](../reference/commands.md#port49-inventory-diff).

    === "systemd"

        On a port49d host:

        ```sh title="On the port49d server"
        sudo -u port49d port49 inventory export --service https://port49-inventory.example.com:8445 \
          --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
          --verify-key /etc/port49/inventory-signing.pub > netbox.yaml
        port49 inventory diff --policy /etc/port49/policy.yaml --config /etc/port49/port49d.yaml \
          /etc/port49/inventory.yaml netbox.yaml
        ```

    === "Containers"

        ```sh title="On the port49d server, in the Compose folder"
        docker compose exec -T port49d port49 inventory export --service https://port49-inventory:8443 \
          --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
          --verify-key /etc/port49/inventory-signing.pub > local/netbox.yaml
        docker compose exec -T port49d port49 inventory diff --policy /etc/port49/policy.yaml --config /etc/port49/port49d.yaml \
          /etc/port49/inventory.yaml /dev/stdin < local/netbox.yaml
        ```

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec -i port49-port49d-0 -- port49 inventory export --service https://port49-inventory.port49.svc:8443 \
          --ca /etc/port49/etcd-ca/ca.crt --cert /etc/port49/etcd/tls.crt --key /etc/port49/etcd/tls.key \
          --verify-key /dev/stdin < ~/port49-inventory/signing/signing.pub > ~/port49-inventory/netbox.yaml
        kubectl -n port49 exec -i port49-port49d-0 -- port49 inventory diff --policy /etc/port49/config/policy.yaml \
          --config /etc/port49/config/port49d.yaml /etc/port49/config/inventory.yaml /dev/stdin < ~/port49-inventory/netbox.yaml
        ```

    If a device is removed in this list, its logins will stop. Add it to NetBox, or make sure that you don't need it.
    If the last line says `refused`, port49d would refuse the move too.

3. Keep your inventory file for the [way back](#going-back).

You don't have to move all hosts at once. After step 6, port49d and the broker go on with the old devices until they have compared them with the new ones. If
too many devices would go or change, they keep the old ones, the alert
[port49_inventory_bundle_refused](../reference/alerts.md#port49_inventory_bundle_refused) fires, and the log names the devices and says what
to do.

## 6. Point port49d and the broker at it

=== "systemd"

    On each host of port49d and the broker, in `/etc/port49/port49d.yaml` and `/etc/port49/port49-broker.yaml`, remove the
    [`inventory_file`](../reference/config/port49d.md#inventory_file) line and add [`inventory.service`](../reference/config/port49d.md#inventory-service-url):

    ```yaml title="/etc/port49/port49d.yaml"
    inventory:
      service:
        url: https://port49-inventory.example.com:8445
        verify_key_files: [/etc/port49/inventory-signing.pub]
    ```

    If the file has an `inventory:` block already, put `service:` into it. If your stores are in memory, or the service's certificate comes from
    another CA, set [`ca_file`, `tls_cert_file` and `tls_key_file`](../reference/config/port49d.md#inventory-service-ca_file) too.

    Then, on one host after the other:

    ```sh title="On the port49d and broker servers"
    sudo -u port49d port49d check-config
    sudo -u port49-broker port49-broker check-config
    sudo systemctl restart port49d port49-broker
    until port49d healthcheck --ready && port49-broker healthcheck --ready; do sleep 5; done
    curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep '^port49_inventory_bundle_sequence'
    ```

    The `until` line ends within about a minute. If it goes on for longer, stop it with Ctrl-C and read `sudo journalctl -u port49d -b` and
    `sudo journalctl -u port49-broker -b`.

    The last command prints a number above 0 for both when they have the devices from NetBox. That takes up to 30 seconds. On a new install,
    port49d opens its TACACS+ ports and the broker its API only then.

=== "Containers"

    ```sh title="On the port49d server, in the Compose folder"
    docker compose up -d
    ```

    `setup` writes the service into its copies of both configs, in place of `inventory_file`. Your own files in `config/` stay as they are, and you can
    still set `inventory.max_removed_percent` and the other limits there. After a change of a limit, run `docker compose up -d` and then
    `docker compose kill -s HUP port49d port49-broker`.

    To check, run:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose ps
    curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep '^port49_inventory_bundle_sequence'
    ```

    `port49d` and the broker show `healthy` within about a minute. The last command prints a number above 0 for both when they have the devices from NetBox.
    If it doesn't, read `docker compose logs port49d` and `docker compose logs port49-broker`.

=== "Helm"

    On a new install, skip the first command: port49d and the brokers use the service already.

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values --set inventoryService.startOnly=false
    kubectl -n port49 rollout status statefulset/port49-port49d
    kubectl -n port49 rollout status statefulset/port49-broker
    ```

    The pods restart one after the other. You can leave the value `inventory` as it is. It isn't used any more, and you have it for the way back.
    You can still set `inventory.max_removed_percent` and the other limits under `config.port49d` and `config.broker`.

    To check, run:

    ```sh title="Where you run kubectl and helm"
    for pod in port49-port49d-0:9049 port49-port49d-1:9049 port49-broker-0:9050 port49-broker-1:9050; do
      kubectl get --raw "/api/v1/namespaces/port49/pods/$pod/proxy/metrics" | grep '^port49_inventory_bundle_sequence'
    done
    ```

    It prints a number above 0 for each pod when they have the devices from NetBox. That takes up to 30 seconds after the restart. If one stays at 0, read
    its log with `kubectl -n port49 logs`.

## 7. Log in

On any computer with the `port49` client, as a user who may log in to that device:

```sh title="On your workstation"
port49 ssh leaf-01 -- show version
```

Use a device that is only in NetBox, if you have one.

Then add `port49-inventory` to [Prometheus](monitoring.md#scraping). Without it, no alert tells you that a sync fails.

## Later: allow a held change {#allow-a-held-change}

If more than 3 devices get another address, shared key or transport within an hour, port49 holds them back. A mistake in your source
could lock you out of all of them. They go on working as before. The alert
[port49_inventory_changes_held](../reference/alerts.md#port49_inventory_changes_held) tells you. To look at them and let them through:

=== "systemd"

    On the host that runs port49-inventory:

    ```sh title="On the inventory sync server"
    sudo port49-inventory sync --dry-run
    sudo port49-inventory sync --allow-changes ID
    ```

    Whoever is root on this host can allow held changes.

=== "Containers"

    ```sh title="On the inventory sync server, in the Compose folder"
    docker compose exec port49-inventory port49-inventory sync --dry-run
    docker compose exec port49-inventory port49-inventory sync --allow-changes ID
    ```

    Whoever may use Docker on this host can allow held changes.

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --dry-run
    kubectl -n port49 exec port49-inventory-0 -- port49-inventory sync --allow-changes ID
    ```

    Whoever may run `kubectl exec` in this pod can allow held changes. The log shows the same user, 65532, for all of them, and the audit log of
    Kubernetes has the person.

The first command prints the devices and the ID. [Held changes](../admin/inventory.md#held-changes) has the details.

You need no certificate on this host. To do it from another computer, see
[Who may read and who may sync](../admin/inventory.md#who-may-sync).

## Going back to a file {#going-back}

If devices changed in NetBox since the move, save them first with `port49 inventory export` as in [step 5](#moving-from-a-file). Otherwise take your
old file.

=== "systemd"

    1. On each host of port49d and the broker, put the file in place:

        ```sh title="On the port49d and broker servers"
        sudo install -m 0644 netbox.yaml /etc/port49/inventory.yaml
        ```

    2. In both configs, remove `service:` and its lines, and set `inventory_file: /etc/port49/inventory.yaml` again.
    3. Run `check-config` for both and restart them, one host after the other.
    4. On the host that runs port49-inventory, stop the service: `sudo systemctl disable --now port49-inventory`.

=== "Containers"

    1. Put the file in place as `config/inventory.yaml`. An export from step 5 is in `local/netbox.yaml`.
    2. Take the `COMPOSE_FILE` line out of `.env`.
    3. Run `docker compose up -d --remove-orphans`. It starts port49d and the broker with the file, and removes the service's container. Its
       volumes stay.

=== "Helm"

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
      --set-file inventory=inventory.yaml --set-json 'inventoryService.sync=[]'
    ```

    `inventory.yaml` is your old file, or an export from step 5. port49d and the brokers restart with it, one pod after the other, and the service's pod goes.
    Its Secrets and its volume claim `data-port49-inventory-0` stay.

## If a key is lost or leaks

[A lost or leaked inventory key](inventory-keys.md) has the steps, also for a port49-inventory that doesn't start.

## Replacing etcd's CA {#replacing-etcds-ca}

port49-inventory checks port49d's and the broker's certificates with etcd's CA, and they check its certificate with the same one. So
port49-inventory needs the new CA before any of these certificates changes.

!!! warning "Finish before the old CA expires"
    port49d and the broker don't start while `ca.pem` has an expired CA in it, even beside a valid one.

Restart only one host, or one etcd member, at a time:

1. **Trust both CAs.** Put both certificates, the old and the new one, into `trusted-ca-file` of each etcd member and into
   `/etc/port49/etcd/ca.pem` on every port49 host (with containers, `local/etcd/ca.pem`, then
   `docker compose up -d`; with Helm, `ca.crt` in the Secret `port49-etcd-ca`). Restart etcd's members, then port49-inventory, port49d and the broker.
2. **Replace the certificates** of etcd's members, port49d, the broker and port49-inventory with ones from the new CA. Restart port49d and the broker:
   they read their certificate only at the start, and would lose etcd in step 3. etcd and port49-inventory need no restart here.

    Replace the certificate of etcd's `root` user too. The [daily snapshots](backup-and-restore.md) use it, and after step 3 they would
    fail without a word in port49's logs. If they run on a host that isn't an etcd member, the file in its `ETCDCTL_CACERT` needs both CAs in
    step 1 and loses the old one in step 3.
3. **Take the old CA out** of all these files, and restart etcd's members, port49-inventory, port49d and the broker again.
