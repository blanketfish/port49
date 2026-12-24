---
title: Rotate a device key
description: Add a new shared key for your devices, switch to it, and retire the old one, without locking any device out.
---

# Rotate a device key {#device-keys}

This page rotates the secret that port49d shares with your RFC 8907 devices. At the end every device uses the new key and
the old one is gone. It is a policy edit with no restart, and no open connection is closed. A device on
[TLS](../../install/tls.md) has no shared key.

## How keys are named

A device's key is a named **key set** in the policy's `keys:` block. A set has these versions:

- one `current` version;
- any number of `accept` versions that still admit a device;
- `retired` versions, kept so a log line can name the key a device tried.

Key groups, the inventory pin and the device's own record decide which set a device is admitted under. Every key and field
is in the [policy reference](../../reference/config/policy.md).

```yaml title="policy.yaml"
keys:
  core:
    current: {version: 2, secret_ref: "file:/etc/port49/keys/core-v2"}
    accept:
      - {version: 1, secret_ref: "file:/etc/port49/keys/core-v1", retire_after: "2027-01-31"}
```

The keys that matter:

- [`current.version`](../../reference/config/policy.md#keys-name-current-version): the version new packets are checked with first
- [`current.secret_ref`](../../reference/config/policy.md#keys-name-current-secret_ref): where the key file is
- [`accept`](../../reference/config/policy.md#keys-name-accept-version): older versions that still admit a device
- [`retire_after`](../../reference/config/policy.md#keys-name-accept-retire_after): the last day an accepted version works

!!! warning "File first, policy line second"
    Put the key file in place first, then add the policy line that names it. To remove a key, take the policy line out
    first, then the file.

    The other order is a 3am outage. A policy line naming a file that is not there makes port49d refuse its start
    (`lstat ...: no such file`). On a restart it crash-loops until you restore the file or take the line out.

    - systemd: `Restart=` keeps retrying and the journal repeats the line.
    - Compose: `docker compose ps` shows a restarting container, and `docker compose logs port49d` the line.
    - Helm: the pod shows `CrashLoopBackOff`, and `kubectl logs --previous` repeats the line.

## Add a version with a new file {#add-a-version-with-a-new-file}

port49d reads each key file once, when the version comes into force, and holds what it read. So a new version is a new file,
never an edit.

1. Make the new key as a **new file**, owned and moded as [the secret-file rule](../../how-it-works/secret-files.md#the-secret-file-rule)
   says. Give each version its own name, such as `core-v1` and `core-v2`. The policy's `secret_ref` points at the file.

    The key is 32 hex characters you can type into the device's CLI (`tacacs-server key`, `key`, `secret`). The
    newline the file ends in is dropped when it is read, so type the key in from the file.

    === "systemd"

        Command reference: [`port49d key device`](../../reference/commands/port49d.md#port49d-key-device).

        ```sh title="On the port49d server"
        sudo port49d key device core-v2   # a new name for every version
        ```

        The command prints where the key is and never the key. It refuses a name that exists (`<path> exists; pick a new key
        id`, exit 1). It writes `/etc/port49/keys/core-v2`, `root:port49d` 0440. If you run several port49d hosts, copy the file to each
        of them before step 2, over a private channel, and install it with the same owner and mode:

        ```sh title="On the port49d server"
        sudo install -o root -g port49d -m 0440 core-v2 /etc/port49/keys/core-v2 && shred -u core-v2
        ```

        A running port49d that gets the policy line without the file keeps the policy it has and tries again every 30
        seconds. A port49d that restarts in that state does not start. Save a copy of the file with your other secrets.

    === "Containers"

        Run these in the Compose folder (`deploy/compose/`), with the project name `port49` (`docker compose -p` changes the
        volume prefix). The command prints where the key is and never the key, and refuses a name that exists. The name `tacacs_v2` is an example:
        use the name your policy gives the new version.

        ```sh title="On the port49d server, in the Compose folder"
        docker run --rm -v port49_port49d-keys:/k --entrypoint port49d port49-setup:dev \
          key device tacacs_v2 --dir /k --device-owner 0 --device-group 65532
        ```

        The file is `0:65532`, 0440, in the `port49d-keys` volume. The policy names it as
        `file:/run/port49/keys/tacacs_v2`.

        Then save a copy with your other secrets, with the stack running:

        ```sh title="On the port49d server, in the Compose folder"
        (umask 077; docker compose cp port49d:/run/port49/keys/tacacs_v2 - > local/tacacs_v2.tar)
        ```

        `local/tacacs_v2.tar` is a tar archive of the one file, mode 0600, and nothing of it reaches the terminal. git
        ignores `local/` in that directory and nowhere else. Move the archive to where you keep your other secrets.

        Each Compose host runs its own stack, so a device that lists port49d on two hosts needs the same key file in each
        host's `port49d-keys` volume. We haven't tested copying a key between hosts.

    === "Helm"

        The device keys Secret holds one entry per key version. Give each version its own name, such as `core_v1` and
        `core_v2`. The policy's `secret_ref` points at it. Never overwrite a version that is still in use.

        Put `~/port49-secrets` from the install back from where you saved it, because the Secret needs the old keys too.
        Then make the new key there:

        Command reference: [`port49d key device`](../../reference/commands/port49d.md#port49d-key-device).

        ```sh title="Where you run kubectl and helm"
        port49d key device core_v2 --dir ~/port49-secrets --device-owner "$(id -un)" --device-group "$(id -gn)"
        ```

        Recreate the Secret `port49-device-keys` with both `--from-file` entries, never a literal. If you use an
        ExternalSecret, add the remote key and an entry to it instead.

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 create secret generic port49-device-keys \
          --from-file=core_v1="$HOME/port49-secrets/core_v1" \
          --from-file=core_v2="$HOME/port49-secrets/core_v2" \
          --dry-run=client -o yaml | kubectl apply -f -
        ```

        Then save `~/port49-secrets` again, and delete it here. With another release name, replace `port49-` at the start of
        the Secret's name.

2. Edit the policy: the new version becomes `current`, and the old one moves to `accept` with a `retire_after` date.
   Pick a date after which you can have changed every device. From midnight (UTC) after that date, a device still on
   the old key can't log in through port49 ([what happens](device-key-retire.md#what-happens-at-the-deadline)). Run
   [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) and [`port49 policy diff`](../../reference/commands/port49.md#port49-policy-diff) in CI. `policy test` refuses a `secret_ref` outside `key_secret_refs`, and
   `diff` names any version that now points at a different reference.
3. Apply the policy. A new version is in force for the next packet.

    === "systemd"

        `sudo systemctl reload port49d port49-broker` on each host. Both also read the policy on their watch interval.
        [Change the policy or the inventory file](../policy/change.md) says how to see that it
        is in force.

    === "Containers"

        `docker compose up -d` copies `config/policy.yaml` into both `-etc` volumes. port49d reads it at
        [`policy.watch_interval`](../../reference/config/port49d.md#policy-watch_interval) (5 s here), so `port49_key_secret_files_changed` stays 0.
        [Change the policy or the inventory file](../policy/change.md) says how to see
        that it is in force.

    === "Helm"

        Keep `--reuse-values`. Without it, `helm upgrade` resets every other setting of the release to the chart's defaults.

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values --set-file policy=policy.yaml
        ```

        No pod restarts, and it takes [up to about 2 minutes](../policy/change.md).

4. Put the new key on each device. The key line is on each [platform page](../../install/device/index.md). For many devices at
   once, see [Ansible](../../automate/ansible.md). [`port49 keys show --policy FILE --inventory FILE DEVICE`](../../reference/commands/port49.md#port49-keys-show)
   says which key set a device is admitted under, by which rule, and which version to provision. It never prints the secret.
   With NetBox or Nautobot you have no inventory file: make one with
   [`port49 inventory export`](../../install/devices/netbox-nautobot.md#moving-from-a-file) (step 2 of that section).
5. Watch the old version empty out, then remove it: [Retire the old device key](device-key-retire.md).

## Never edit a key file in place

Never point an existing version at another reference either. port49d refuses a policy that gives a version a different
`secret_ref` than the one it has held since it started. A rewritten file sets `port49_key_secret_files_changed` above 0 (alert
[port49_key_secret_files_changed](../../reference/alerts.md#port49_key_secret_files_changed)). Put the new bytes in a new file
under a new version.

A running port49d isn't harmed by a policy line that is early. The policy already serving stays in force, and the refusal is
tried again every 30 seconds until the file reads or the policy file changes (a SIGHUP tries at once). On Kubernetes this is
normal for a couple of minutes after you add a key to a Secret.

??? info "When a held key file changes or goes missing"
    port49d keeps the bytes it holds and says `keys.<name> version N: <path> has changed since port49d read it` (or `... can
    no longer be read (...); port49d keeps the secret it read, but a restart will refuse to start until the file is back or
    the policy no longer names the version`).

    A restart would take the new bytes on that replica alone, leaving two replicas
    with two secrets for one version.

!!! warning "If a key leaked"
    Also take its `secret_ref` out of the policy's `keys:`. Otherwise an edit of `key_groups:` alone can give devices the
    leaked key again.
