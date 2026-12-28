---
title: Put a policy in place
description: Test a change to the policy, put it in place for each install method, and check that every port49d and broker has it.
---

# Put a policy in place

Load a new policy on every port49d and broker, without a restart.

An inventory file goes in the same way: use `inventory.yaml` where the steps say `policy.yaml`. If your devices come from NetBox or Nautobot, change
them there instead ([Add, change or remove a device](../devices/change.md)).

!!! warning "Never restart port49d to push a file through"
    A restart skips checks that protect you, such as the one that refuses a file that shuts out many devices at once. If port49 refuses your file, it
    keeps the old one and logins go on. Correct the file and put it in place again.

## Steps

1. On **your computer**, test the file, and compare it with the one in use (here `old-policy.yaml`):

    ```sh title="On your computer, in your policy folder"
    port49 policy test --policy policy.yaml --inventory inventory.yaml
    port49 policy diff --old old-policy.yaml --new policy.yaml --inventory inventory.yaml
    ```

    You should see `0 failed` from [`policy test`](../../reference/commands/port49.md#port49-policy-test). Read what
    [`policy diff`](../../reference/commands/port49.md#port49-policy-diff) lists, and check that you keep your own access. If either one ends with exit code 1, see
    [Test and review a change](test-and-review.md).

2. Put the file in place.

    === "systemd"

        Copy `policy.yaml` to `/etc/port49/` on every port49d and broker server. If port49-inventory runs on a server of its own, copy it there too: it
        [reads the same policy](../../reference/config/port49-inventory.md#policy_file). Then, on **every port49d and broker server**:

        ```sh title="On the port49d and broker servers"
        sudo systemctl reload port49d port49-broker
        ```

        This restarts nothing. Both also notice a changed file by themselves within about 10 seconds.

    === "Containers"

        Put the file in `config/policy.yaml`. `setup` copies it to where port49d and the broker read it. Then, in **the Compose folder**, let both check it
        ([`port49d check-config`](../../reference/commands/port49d.md#port49d-check-config),
        [`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config)):

        ```sh title="On the port49d server, in the Compose folder"
        docker compose run --rm setup
        docker compose run --rm --no-deps port49d check-config
        docker compose run --rm --no-deps port49-broker check-config
        ```

        port49d and the broker notice the new file by themselves within about 10 seconds. Nothing restarts.

    === "Helm"

        In `values.yaml`, replace the text under `policy: |` with your new file, each line indented by two spaces. An inventory file goes under `inventory: |`.

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        ```

        No pod restarts. It takes up to about 2 minutes, because Kubernetes first has to update the file in the pods.

3. Check that every process uses it. This prints the hash of your file and the last line each process wrote about its policy:

    === "systemd"

        On **every port49d and broker server**:

        ```sh title="On the port49d and broker servers"
        sha256sum /etc/port49/policy.yaml
        for unit in port49d port49-broker; do
          sudo journalctl -u "$unit" -b | grep -E 'policy (and inventory )?reload|is the policy in force again' | tail -n 1
        done
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the port49d server, in the Compose folder"
        sha256sum config/policy.yaml
        for svc in port49d port49-broker; do
          docker compose logs "$svc" | grep -E 'policy (and inventory )?reload|is the policy in force again' | tail -n 1
        done
        ```

    === "Helm"

        `helm upgrade` succeeds even if port49 refuses the file, so always check.

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        sha256sum policy.yaml
        for pod in $(kubectl -n port49 get pods -o name | grep -E 'port49d|broker'); do
          kubectl -n port49 logs "$pod" | grep -E 'policy (and inventory )?reload|is the policy in force again' | tail -n 1
        done
        ```

        Another hash? The pods don't have the new file yet: wait until two minutes have passed, and run it again. A pod that started after the change has no such line.

    You should see one line for each process, with your hash and `reloaded`, `in force again` or `unchanged ... in force`. For an inventory file, look for
    `inventory reloaded` in the log. The hashes there aren't your file's.

## If a process says `refused` {#refused}

The line gives the reason. The policy from before stays in use, and logins go on. Correct the file and put it in place again.

If it says `a version's reference never changes, so add a new version instead`, that version of a TACACS+ key had another file before. Give the new key
[the next number you have never used](../keys/device-key.md#next-number), in the policy and in its file's name.

One refusal is expected: when you [take the usernames out for a directory](../../install/sign-in/groups.md#4-take-the-usernames-out-of-the-policy), the broker
refuses the file until you restart it with the directory.

After 5 minutes the alert
[port49_policy_file_refused](../../reference/alerts.md#port49_policy_file_refused) tells you too.

When you need it: with Helm, a change to `config.port49d` or `config.broker` restarts pods, and a change to the policy doesn't. If you change both, put the
policy in place first and check it, then change the config. Only for usernames and a directory, change both at once.
