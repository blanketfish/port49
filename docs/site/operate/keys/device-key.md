---
title: "Rotate a TACACS+ key"
description: "Add a new key for your devices, move the devices to it, and take the old one away, without locking any device out."
---

# Rotate a TACACS+ key {#device-keys}

Replace the TACACS+ key, the secret that port49d and your devices share. Nothing restarts. A device on
[TLS](../../install/tls.md) has no TACACS+ key.

## If it leaked {#leaked}

1. **Close the access that leaked it,** or the new one leaks too.
2. **Shut the old key out.** The steps below keep it working until its last day, for whoever has it too. So change them:
    - **Nobody seems to be using it:** in step 2, write today as the last day. Change the devices at once, then do step 6.
    - **Someone is using it now:** in step 2, leave out the `accept:` lines. port49d refuses the old key as soon as the policy is in place. Until a device has the
      new key, only [break-glass](../../troubleshoot/break-glass.md) gets in. First check on one device that you can get in with break-glass.
3. **Look at what was done with it.** Whoever has it can read TACACS+ traffic they capture, and can answer a device in port49d's place. In each device's own log, look for logins that
   port49's [decision log](../../reference/decision-log.md) doesn't have.

At the end, no line in `keys:` may name the leaked file. If one stays, a later edit of `key_groups:` can give that key to devices again.

## 1. Make the new key {#add-a-version-with-a-new-file}

Every version is a new file, with [the next number](#next-number) in its name. Never edit a key file: at its next restart port49d takes the change, and devices
can't log in ([alert](../../reference/alerts.md#port49_key_secret_files_changed)).

[`port49d key device`](../../reference/commands/port49d.md#port49d-key-device) makes it, and never prints it.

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

    Then add an entry to the ExternalSecret `port49-device-keys`, and apply the file. Run the second line again until it lists `core_v2`:

    ```yaml title="deploy/helm/port49/examples/external-secret.yaml"
        - secretKey: core_v2
          remoteRef: {key: port49/devices/core-v2, property: value}
    ```

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 apply -f deploy/helm/port49/examples/external-secret.yaml
    kubectl -n port49 describe secret port49-device-keys
    ```

    **By hand,** make the Secret again. Write one `--from-file` line for every key that the policy names, the old one too. port49d doesn't start without a key that the policy names:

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

On **your computer**, edit `policy.yaml`. The new key becomes `current`. The old one moves to `accept`, with the last day it may be used. Use your own names. The Compose stack calls the key set `k`.

<a id="next-number"></a>Use the next number after the highest one you have ever used, also if that key is long gone. The example goes from 1 to 2.

```yaml title="policy.yaml"
keys:
  example:
    current: {version: 2, secret_ref: "file:/etc/port49/keys/example-v2"}
    accept:
      - {version: 1, secret_ref: "file:/etc/port49/keys/example-v1", retire_after: "2027-01-31"}
```

- [`secret_ref`](../../reference/config/policy.md#keys-name-current-secret_ref): the key's file
- [`retire_after`](../../reference/config/policy.md#keys-name-accept-retire_after): the last day (UTC) the old key works. After it, port49d refuses
  devices that still have the old key, so leave yourself enough time.

## 3. Put the policy in place

Follow [Put a policy in place](../policy/put-in-place.md). port49d logs `version N added`, with your number. If the key's file is missing, it tries again every 30 seconds.

If the line doesn't come, look for `refused` in the log: the old policy is still in force, and nothing has changed for your devices
([what to do](../policy/put-in-place.md#refused)). Go to step 4 only when every port49d has logged the line. One that
restarted after the change doesn't write it: there, no `refused` in the log is enough.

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

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 logs port49-port49d-0 | jq -R -c 'fromjson? | select(has("event"))' > port49d-a.log
        ```

        Do the same for each other port49d pod.

2. Give all the files to [`port49 keys status`](../../reference/commands/port49.md#port49-keys-status). With NetBox or Nautobot,
   [export the inventory](../../install/devices/move-from-a-file.md#moving-from-a-file) first.

    On **your computer**:

    ```sh title="On your computer, in your policy folder"
    port49 keys status --policy policy.yaml --inventory inventory.yaml port49d-a.log port49d-b.log
    ```

It lists the version that each device used last:

| Beside a device | What to do |
|---|---|
| the old version | Give it the new key. |
| `(never seen in the log)` | It may have the old key. Log in to it once, then run the report again. |
| `refused by port49d` | Nobody can log in there through port49. Fix the reason shown, then run the report again. |
| `(set to TLS in the inventory)` | Check that it has logged in over TLS, or give it the new key. |
| `(not in the inventory)` | Nothing, if you removed it. |

!!! warning "Don't go on with an incomplete report"
    If it couldn't read a line, or can't tell which device a record is from, a device with the old key may be hidden there. It says what to do
    ([every case](../../agents/operate.md#device-keys)).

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

        **With External Secrets,** take the entry `core_v1` out of the ExternalSecret, and apply the file as in step 1. Otherwise the old key comes back. **By hand,** make the Secret
        again as in step 1, without the old key's `--from-file` line.

## A device can't log in afterwards

1. Capture a login attempt of the device, here `10.0.0.5`, and stop the capture with Ctrl-C. Do it on **the port49d server**. With Helm, do it on the node that runs the port49d pod:

    ```sh title="On the port49d server"
    sudo tcpdump -s 0 -w leaf1.pcap 'tcp dst port 49 and src host 10.0.0.5'
    ```

2. Ask [`port49d keys-diagnose`](../../reference/commands/port49d.md#port49d-keys-diagnose) which key the device uses:

    === "systemd"

        On **the port49d server**:

        ```sh title="On the port49d server"
        sudo -u port49d port49d keys-diagnose --device leaf1 --capture - < leaf1.pcap
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose exec -T port49d port49d keys-diagnose --device leaf1 --capture - < leaf1.pcap
        ```

    === "Helm"

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec -i port49-port49d-0 -- port49d keys-diagnose --config /etc/port49/config/port49d.yaml --device leaf1 --capture - < leaf1.pcap
        ```

We haven't run the container and Helm commands of step 2.

We haven't tested the whole procedure with systemd or Helm.
