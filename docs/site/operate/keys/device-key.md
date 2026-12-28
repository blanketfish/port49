---
title: "Rotate a TACACS+ key"
description: "Add a new key for your devices, move the devices to it, and take the old one away, without locking any device out."
---

# Rotate a TACACS+ key {#device-keys}

Replace the TACACS+ key, the secret that port49d and your devices share. Nothing restarts. A device on
[TLS](../../install/tls.md) has no TACACS+ key.

## If it leaked {#leaked}

1. **Close the access that leaked it,** or the new one leaks too.
2. **Shut the old key out.** Do the steps below, but [with these changes](#leaked-steps). Unchanged, they let the leaked key work until its last day.
3. **Look at what was done with it:** [logins that port49 doesn't know](#leaked-steps).

## 1. Make the new key {#add-a-version-with-a-new-file}

Every version is a new file, with [the next number](#next-number) in its name. Never edit a key file: after port49d's next restart, devices
can't log in ([alert](../../reference/alerts.md#port49_key_secret_files_changed)). [`port49d key device`](../../reference/commands/port49d.md#port49d-key-device) makes the file.

=== "systemd"

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo port49d key device example-v2
    ```

    Save a copy with your other secrets, and put the file on every other port49d server:

    ```sh title="On the port49d server"
    sudo cat /etc/port49/keys/example-v2 | ssh host 'umask 077; cat > example-v2'     # on the first host
    ssh -t host 'sudo install -o root -g port49d -m 0440 example-v2 /etc/port49/keys/example-v2 && shred -u example-v2'
    ```

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    docker run --rm -v port49_port49d-keys:/k --entrypoint port49d port49-setup:dev \
      key device tacacs_v2 --dir /k --device-owner 0 --device-group 65532
    ```

    In the policy its path is `/etc/port49/keys/tacacs_v2`. Save a copy with your other secrets:

    ```sh title="On the port49d server, in the Compose folder"
    (umask 077; docker compose cp port49d:/etc/port49/keys/tacacs_v2 - > local/tacacs_v2.tar)
    ```

    To put it back after a lost volume, unpack it with `tar -C local/keys -xf local/tacacs_v2.tar`, and run `docker compose run --rm setup`.

=== "Helm"

    Put your saved `~/port49-secrets` back first. **Where you run kubectl and helm**, make the key:

    ```sh title="Where you run kubectl and helm"
    port49d key device core_v2 --dir ~/port49-secrets --device-owner "$(id -un)" --device-group "$(id -gn)"
    ```

    **With External Secrets,** save it in Vault:

    ```sh title="Where you run kubectl and helm"
    vault kv put -mount=secret -cas=0 port49/devices/core-v2 value=@"$HOME/port49-secrets/core_v2"
    ```

    Then add an entry to the ExternalSecret `port49-device-keys`:

    ```yaml title="external-secret.yaml"
        - secretKey: core_v2
          remoteRef: {key: port49/devices/core-v2, property: value}
    ```

    Apply the file you edited at install. An entry that is missing in it is removed from the Secret, and a port49d that needs it doesn't start again. Run the second line again until it
    lists `core_v2`:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 apply -f external-secret.yaml
    kubectl -n port49 describe secret port49-device-keys
    ```

    **By hand,** make the Secret again, with a `--from-file` line for every key that the policy names, the old one too. Without one of them port49d doesn't start:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-device-keys \
      --from-file=core_v1="$HOME/port49-secrets/core_v1" \
      --from-file=core_v2="$HOME/port49-secrets/core_v2" \
      --dry-run=client -o yaml | kubectl apply -f -
    ```

    In the policy its path is `/etc/port49/keys/core_v2`. Save `~/port49-secrets` again, and delete it here.

## 2. Name it in the policy

!!! warning "File first, policy line second"
    Put the key file in place first, then add the policy line that names it. To remove a key, take the policy line out first, then the file.
    A port49d that restarts while the policy names a missing file doesn't start (`lstat ...: no such file`)
    ([systemd](../../troubleshoot/wont-start-systemd.md#a-key-file-is-missing-after-a-restart), [containers](../../troubleshoot/wont-start-containers.md#a-key-file-is-missing-after-a-restart), [Helm](../../troubleshoot/wont-start-helm.md#a-key-file-is-missing-after-a-restart)).

On **your computer**, edit `policy.yaml`, with your own names (the Compose stack calls the key set `k`). The new key becomes `current`. The old one moves to `accept`.

<a id="next-number"></a>Use the next number after the highest one you have ever used, also if that key is long gone.

```yaml title="policy.yaml"
keys:
  example:
    current: {version: 2, secret_ref: "file:/etc/port49/keys/example-v2"}
    accept:
      - {version: 1, secret_ref: "file:/etc/port49/keys/example-v1", retire_after: "2027-01-31"}
```

- [`secret_ref`](../../reference/config/policy.md#keys-name-current-secret_ref): the key's file
- [`retire_after`](../../reference/config/policy.md#keys-name-accept-retire_after): the last day (UTC) the old key works. Leave yourself enough time to change
  every device.

## 3. Put the policy in place

Follow [Put a policy in place](../policy/put-in-place.md). port49d logs `version N added`, with your number. If the key's file is missing, it tries again every 30 seconds.

Go to step 4 only when every port49d has logged the line. One that restarted after the change doesn't write it: there, no `refused` in the log is enough. After a
[`refused`](../policy/put-in-place.md#refused) the old policy is still in force, and nothing has changed for your devices.

## 4. Change the devices

Read the new TACACS+ key from its file, and set it on each device ([device pages](../../install/device/index.md)).
[Ansible](../../use/ansible.md) does many at once. [`port49 keys show`](../../reference/commands/port49.md#port49-keys-show) says which key a device needs.

## 5. See who still has the old key {#phase-out-the-old-version}

1. On every port49d server, save the log since before step 3. Get older logs from your log system.

    === "systemd"

        On **the port49d server**:

        ```sh title="On the port49d server"
        sudo journalctl -u port49d -o cat | jq -R -c 'fromjson? | select(has("event"))' > port49d-a.log
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose logs --no-log-prefix port49d | jq -R -c 'fromjson? | select(has("event"))' > port49d-a.log
        ```

    === "Helm"

        **Where you run kubectl and helm**. This writes one file for each port49d pod, such as `port49d-0.log`:

        ```sh title="Where you run kubectl and helm"
        for pod in $(kubectl -n port49 get pods -l app.kubernetes.io/component=port49d -o name); do
          kubectl -n port49 logs "$pod" | jq -R -c 'fromjson? | select(has("event"))' > "port49d-${pod##*-}.log"
        done
        ```

2. Copy all the files to your policy folder, each with a name of its own, such as `port49d-b.log` for the second server. Give them to
   [`port49 keys status`](../../reference/commands/port49.md#port49-keys-status). With NetBox or Nautobot,
   [export the inventory](../../install/devices/move-from-a-file.md#export) first.

    On **your computer**:

    ```sh title="On your computer, in your policy folder"
    port49 keys status --policy policy.yaml --inventory inventory.yaml port49d-*.log
    ```

It lists the version that each device used last:

| Beside a device | What to do |
|---|---|
| the old version | Give it the new key, for every port49d server it uses. |
| `(never seen in the log)` | It may have the old key. Log in to it once, then run the report again. |
| `refused by port49d` | Nobody can log in there through port49. Fix the reason shown, then run the report again. |
| `(set to TLS in the inventory)` | Check that it has logged in over TLS, or give it the new key. |
| `(not in the inventory)` | Nothing, if you removed it. |

!!! warning "Don't go on with an incomplete report"
    If it says that it couldn't read a line or place a record, a device with the old key may be hidden there ([every case](../../agents/operate.md#device-keys)).

## 6. Take the old key away

1. Take the `accept:` lines out of the policy, and put it in place. port49d logs `version 1 removed`.
2. Then delete the old file.

    === "systemd"

        On **every port49d server**:

        ```sh title="On the port49d server"
        sudo rm /etc/port49/keys/example-v1
        ```

    === "Containers"

        In **the Compose folder**, delete it in `local/` first, or the next `up` puts it back:

        ```sh title="On the port49d server, in the Compose folder"
        rm -f local/keys/tacacs_v1
        docker run --rm -v port49_port49d-keys:/k alpine:3.22 rm /k/tacacs_v1
        ```

    === "Helm"

        **With External Secrets,** take the entry `core_v1` out of the ExternalSecret, and apply the file as in step 1. Otherwise the old key comes back.

        **By hand,** take the old key out of the Secret. **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 patch secret port49-device-keys --type=json \
          -p '[{"op": "remove", "path": "/data/core_v1"}]'
        kubectl -n port49 describe secret port49-device-keys
        ```

## After a leak: what changes {#leaked-steps}

- **Nobody seems to be using the key:** in step 2, write today as the last day. Change the devices at once, then do step 6.
- **Someone is using it now:** in step 2, leave out the `accept:` lines. port49d refuses the old key as soon as the policy is in place. Until a device has the new key, only
  [break-glass](../../troubleshoot/break-glass.md) gets in. First check on one device that you can get in with break-glass.
- **At the end,** no line in `keys:` may name the leaked file. If one stays, a later edit of `key_groups:` can give that key to devices again.
- **What was done with it:** whoever has the key can read TACACS+ traffic they capture, and can answer a device in port49d's place. In each device's own log, look for logins that
  port49's [decision log](../../reference/decision-log.md) doesn't have.

## A device can't log in afterwards

[Find out which key it uses](../../troubleshoot/one-login-fails.md#which-key).

We haven't tested the whole procedure with Helm.
