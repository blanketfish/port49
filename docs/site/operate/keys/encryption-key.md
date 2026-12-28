---
title: Rotate the encryption key
description: Replace the key that encrypts port49's stored records, in three steps, without losing a record.
---

# Rotate the encryption key {#the-encryption-key}

Encrypt what port49 stores in etcd with a new key. It takes three config changes with restarts, and a day's
wait before the last.

port49 can hold two keys. It writes with [`encryption.current`](../../reference/config/port49d.md#encryption-current), and can still read what
[`encryption.previous`](../../reference/config/port49d.md#encryption-previous) wrote. port49d and the broker have the same keys everywhere.

!!! warning "Three rules that keep the records readable"
    - Always give a new key a new id. port49 can't see a new secret under an old id, and then can't open the old records.
    - Finish each step on every port49d and every broker, in every region, before you begin the next.
    - Finish one rotation, step 3 too, before you begin another. port49 holds only two keys.

The examples replace the first key, `c1` in `encryption.key` (`e1` with systemd). After an earlier rotation, use the id and file in your
config.

## If it leaked {#leaked}

1. **Close the access that leaked it,** or the new one leaks too.
2. **Shut the old key out.** Do the three steps below, step 3 too. The key alone opens nothing. With a copy of etcd or a backup, it opens every record, people's second
   factors too, and a new key doesn't protect a copy that someone already has.
3. **Look at who can have a copy.** If someone may have one, [reset the second factor](../people/reset-second-factor.md) of each person who has one, and delete the backups you
   don't need.

## Step 1: add the new key

The new key goes in as `previous`, so that everything can read it before anything writes with it.
[`port49d key sealing`](../../reference/commands/port49d.md#port49d-key-sealing) makes it.

=== "systemd"

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo port49d key sealing --id e2
    sudo cat /etc/port49/secrets/encryption-e2.key | ssh host 'umask 077; cat > encryption-e2.key'
    ssh -t host 'sudo port49d key sealing --id e2 --import encryption-e2.key && shred -u encryption-e2.key'
    ```

    Make the encryption key on one server only, and copy it to every other port49d and broker server.

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    docker run --rm -v port49_port49d-etc:/e -v port49_broker-etc:/b --entrypoint port49d port49-setup:dev \
      key sealing --id e2 --dir /e/secrets --broker-dir /b/secrets --daemon-user 65532 --broker-user 65532
    mkdir -m 0700 -p ~/port49-secrets
    (umask 077; docker compose cp port49d:/etc/port49/secrets/encryption-e2.key - > ~/port49-secrets/encryption-e2.tar)
    ```

=== "Helm"

    **Where you run kubectl and helm**, see which id and Secret entry are in use. Below they are `c1` and `encryption.key`:

    ```sh title="Where you run kubectl and helm"
    helm get values port49 -n port49 --all | grep -A 6 '^encryption:'
    ```

    Put your saved `~/port49-secrets` back, and make the key there:

    ```sh title="Where you run kubectl and helm"
    port49d key sealing --id e2 --dir ~/port49-secrets --daemon-user "$(id -un)" --broker-user "$(id -un)"
    ```

    **With External Secrets,** save it in Vault:

    ```sh title="Where you run kubectl and helm"
    base64 -w0 ~/port49-secrets/encryption-e2.key | vault kv put -mount=secret -cas=0 port49/encryption/e2 value=-
    ```

    Then add an entry to the ExternalSecret `port49-encryption`, below the one for `encryption.key`, and apply the file:

    ```yaml title="deploy/helm/port49/examples/external-secret-install.yaml"
        - secretKey: encryption-e2
          remoteRef: {key: port49/encryption/e2, property: value, decodingStrategy: Base64}
    ```

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 apply -f deploy/helm/port49/examples/external-secret-install.yaml
    kubectl -n port49 describe secret port49-encryption
    ```

    **By hand,** add it to the Secret:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-encryption --dry-run=client -o json \
      --from-file=encryption-e2="$HOME/port49-secrets/encryption-e2.key" \
      | kubectl -n port49 patch secret port49-encryption --patch-file /dev/stdin
    kubectl -n port49 describe secret port49-encryption
    ```

    Either way, go on only when `describe` lists `encryption.key` and `encryption-e2`, 32 bytes each. With External Secrets that can take a few seconds.

**Keep a copy of the new key offline now,** and never beside the etcd backups. From step 2 on, nothing can be read without it.

Then add the key to the config, check it ([port49d](../../reference/commands/port49d.md#port49d-check-config),
[broker](../../reference/commands/port49-broker.md#port49-broker-check-config)) and restart.

=== "systemd"

    On **every port49d server**:

    ```yaml title="/etc/port49/port49d.yaml"
    encryption:
      current: {id: e1, secret_ref: file:/etc/port49/secrets/encryption.key}
      previous: {id: e2, secret_ref: file:/etc/port49/secrets/encryption-e2.key}
    ```

    In `port49-broker.yaml` the files are `broker-encryption.key` and `broker-encryption-e2.key`. On one server after the other:

    ```sh title="On the port49d and broker servers"
    sudo -u port49d port49d check-config &&
      sudo -u port49-broker port49-broker check-config &&
      sudo systemctl restart port49d port49-broker
    ```

    If port49d gets the key as a [systemd credential](../../install/secret-managers.md#check-with-a-credential), its check refuses every time. Check it the way that page says, then run the other two
    commands.

    Wait a few seconds, then check:

    ```sh title="On the port49d and broker servers"
    curl 127.0.0.1:9049/readyz && curl 127.0.0.1:9050/readyz
    ```

=== "Containers"

    In **the Compose folder**:

    ```yaml title="config/port49d.yaml"
    encryption:
      current: {id: c1, secret_ref: file:/etc/port49/secrets/encryption.key}
      previous: {id: e2, secret_ref: file:/etc/port49/secrets/encryption-e2.key}
    ```

    In `config/port49-broker.yaml` the files are `broker-encryption.key` and `broker-encryption-e2.key`.

    ```sh title="On the port49d server, in the Compose folder"
    docker compose run --rm setup &&
      docker compose run --rm --no-deps port49d check-config &&
      docker compose run --rm --no-deps port49-broker check-config &&
      docker compose restart port49d port49-broker
    ```

    Wait a few seconds, then check:

    ```sh title="On the port49d server, in the Compose folder"
    curl 127.0.0.1:9049/readyz && curl 127.0.0.1:9050/readyz
    ```

=== "Helm"

    **Where you run kubectl and helm**:

    ```yaml title="values.yaml"
    encryption: {existingSecret: port49-encryption, id: c1, key: encryption.key, previous: {id: e2, key: encryption-e2}}   # step 1
    ```

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
    kubectl -n port49 rollout status statefulset/port49-port49d
    kubectl -n port49 rollout status statefulset/port49-broker
    ```

## Step 2: swap the two

`e2` becomes `current`, and the old key `previous`. Check, restart and check again in the same way.

=== "systemd"

    Swap `current` and `previous` in both files, on every server.

=== "Containers"

    Swap `current` and `previous` in both files.

=== "Helm"

    **Where you run kubectl and helm**:

    ```yaml title="values.yaml"
    encryption: {existingSecret: port49-encryption, id: e2, key: encryption-e2, previous: {id: c1, key: encryption.key}}   # step 2
    ```

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
    kubectl -n port49 rollout status statefulset/port49-port49d
    kubectl -n port49 rollout status statefulset/port49-broker
    ```

## Before you remove the old encryption key {#before-step-3}

!!! danger "Step 3 is the only step that loses data"
    Done too early, people lose their sessions, and can't sign in with a password.

Go on only when all three are true:

1. **24 hours have passed** since the last restart of step 2. If you raised
   [`session.max_session_age_default`](../../reference/config/port49d.md#session-max_session_age_default) or
   [`session.staleness_ceiling`](../../reference/config/port49d.md#session-staleness_ceiling) to 24 hours or more, wait that long plus 10 minutes
   ([every record's time](../../agents/operate.md#rotation-waits)).
2. **The broker's [log](../../troubleshoot/index.md#read-the-log)** has no `the re-seal could not open ... second factors` and no
   `the re-seal of second factors stopped` since step 2.
3. **With a `stores.session` block in your config,** no directory entry is under the old key. On **the broker server**, ask the brokers of one region (with Helm, through
   [`kubectl get --raw`](../check-health.md)):

    ```sh title="On the broker server"
    curl -s 127.0.0.1:9050/metrics | grep -E 'pins_|port49_store_keyspace_held'
    ```

    On the broker with `port49_store_keyspace_held 1`, `port49_directory_pins_sealed_previous` must be 0, and
    `port49_directory_pins_reseal_last_complete_timestamp_seconds` later than step 2's last restart.

## Step 3: remove the old key

Check that you have a copy of the old key [offline](#backups-and-exports-need-every-key-that-sealed-their-records). You need it for every backup from before today.

=== "systemd"

    Delete the `previous:` line in both files and restart, on **every port49d and broker server**.

    If you hand port49d the key as a [systemd credential](../../install/secret-managers.md), take the old `LoadCredential=` line out now, with `sudo systemctl edit port49d`, and restart
    port49d. With the line there and the file gone, port49d doesn't start.

    Then delete the old file:

    ```sh title="On the port49d and broker servers"
    sudo rm /etc/port49/secrets/encryption.key /etc/port49/secrets/broker-encryption.key
    ```

=== "Containers"

    Delete the `previous:` line in both files and restart. Then, in **the Compose folder**, delete the old key, in `local/` first, or the next `up` puts it back:

    ```sh title="On the port49d server, in the Compose folder"
    rm local/secrets/encryption.key local/secrets/broker-encryption.key
    docker run --rm -v port49_port49d-etc:/e -v port49_broker-etc:/b alpine:3.22 \
      rm /e/secrets/encryption.key /b/secrets/broker-encryption.key
    ```

=== "Helm"

    **Where you run kubectl and helm**, take `previous` out:

    ```yaml title="values.yaml"
    encryption: {existingSecret: port49-encryption, id: e2, key: encryption-e2}   # step 3
    ```

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
    kubectl -n port49 rollout status statefulset/port49-port49d
    kubectl -n port49 rollout status statefulset/port49-broker
    ```

    Check which files the config names now:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get configmap port49-port49d port49-broker -o yaml | grep /etc/port49/secrets/
    ```

    Both lines must name `encryption-e2`, and none `encryption.key`. Then delete the old file.

    **With External Secrets,** take the entry `encryption.key` out of the ExternalSecret, and apply the file. Run the second line again until `encryption.key` is gone:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 apply -f deploy/helm/port49/examples/external-secret-install.yaml
    kubectl -n port49 describe secret port49-encryption
    ```

    **By hand:**

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 patch secret port49-encryption --type=json \
      -p '[{"op": "remove", "path": "/data/encryption.key"}]'
    kubectl -n port49 describe secret port49-encryption
    ```

    Don't roll back to an earlier Helm revision after this: it names the deleted file.

## Keep the old key offline {#backups-and-exports-need-every-key-that-sealed-their-records}

A backup can only be read with the key it was made under. Keep every old key as long as you keep a backup from its time.

## If something goes wrong

- **The alert [port49_crypt_store_key_unknown](../../reference/alerts.md#port49_crypt_store_key_unknown) fires:** a process lacks a key that the
  others use. If only that one has a wrong key, correct it there. If you are in a rotation, give every process both keys and go on from step 2.
- **You did step 3 too early:** put the old key back as `previous`, from your copy, and restart. With containers, [put the file back](#put-back) first.

## Put a saved key back, with containers {#put-back}

After a lost volume, `docker compose up` puts back only the encryption key of the install. In **the Compose folder**, for a key saved as `encryption-e2.tar`:

```sh title="On the port49d server, in the Compose folder"
docker compose run --rm setup
mkdir -m 0700 -p ~/port49-secrets/restore
tar -C ~/port49-secrets/restore -xf ~/port49-secrets/encryption-e2.tar
docker run --rm -v "$HOME/port49-secrets/restore:/r:ro" -v port49_port49d-etc:/e -v port49_broker-etc:/b --entrypoint port49d port49-setup:dev \
  key sealing --id e2 --import /r/encryption-e2.key --dir /e/secrets --broker-dir /b/secrets --daemon-user 65532 --broker-user 65532
rm -rf ~/port49-secrets/restore
```

For the key of the install, put `encryption.key` in `local/secrets/`, and a copy of it there as `broker-encryption.key`. Then run `docker compose run --rm setup`.

We haven't tested this.
