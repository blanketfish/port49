---
title: Put a policy in place
description: Test a change to the policy, put it in place for each install method, and check that every port49d and broker has it.
---

# Put a policy in place

At the end, every port49d and broker uses your new policy, and you have seen each one say so. Nothing restarts.

An inventory file goes in the same way: use `inventory.yaml` where the steps say `policy.yaml`. If your devices come from NetBox or Nautobot, change
them there instead ([Add, change or remove a device](../devices/change.md)).

!!! warning "Never restart port49d to push a file through"
    A restart skips checks that protect you, such as the one that refuses a file that shuts out many devices at once. If port49 refuses your file, it
    keeps the old one and logins go on. Correct the file and put it in place again.

## Steps

1. Test the file, and compare it with the one in use (here `old-policy.yaml`):

    ```sh title="In your policy repository"
    port49 policy test --policy policy.yaml --inventory inventory.yaml --config port49d.yaml
    port49 policy diff --old old-policy.yaml --new policy.yaml --inventory inventory.yaml
    ```

    You should see `0 failed` from [`policy test`](../../reference/commands/port49.md#port49-policy-test). Read what
    [`policy diff`](../../reference/commands/port49.md#port49-policy-diff) lists, and check that you keep your own access. If either one ends with exit code 1, see
    [Test and review a change](test-and-review.md).

2. Put the file in place.

    === "systemd"

        Copy `policy.yaml` to `/etc/port49/` on every port49d and broker server. If port49-inventory runs on a server of its own, copy it there too: it
        [reads the same policy](../../reference/config/port49-inventory.md#policy_file). Then, on each port49d and broker server:

        ```sh title="On the port49d and broker servers"
        sudo systemctl reload port49d port49-broker
        ```

        This restarts nothing. Both also notice a changed file by themselves within about 10 seconds.

    === "Containers"

        Put the file in `config/policy.yaml`. `setup` copies it to where port49d and the broker read it. Then let both check it
        ([`port49d check-config`](../../reference/commands/port49d.md#port49d-check-config),
        [`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config)):

        ```sh title="On the port49d server, in the Compose folder"
        docker compose run --rm setup
        docker compose run --rm --no-deps port49d check-config
        docker compose run --rm --no-deps port49-broker check-config
        ```

        port49d and the broker notice the new file by themselves within about 10 seconds. Nothing restarts.

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values --set-file policy=policy.yaml
        ```

        No pod restarts. It takes up to about 2 minutes, because Kubernetes first has to update the file in the pods. For an inventory file, the option is
        `--set-file inventory=inventory.yaml`.

3. Check that every process uses it. This prints the hash of your file and the last line each process wrote about its policy:

    === "systemd"

        ```sh title="On the port49d and broker servers"
        sha256sum /etc/port49/policy.yaml
        for unit in port49d port49-broker; do
          sudo journalctl -u "$unit" -b | grep -E 'policy (and inventory )?reload|is the policy in force again' | tail -n 1
        done
        ```

    === "Containers"

        ```sh title="On the port49d server, in the Compose folder"
        sha256sum config/policy.yaml
        for svc in port49d port49-broker; do
          docker compose logs "$svc" | grep -E 'policy (and inventory )?reload|is the policy in force again' | tail -n 1
        done
        ```

    === "Helm"

        `helm upgrade` succeeds even if port49 refuses the file, so always check.

        ```sh title="Where you run kubectl and helm"
        sha256sum policy.yaml
        for pod in port49-port49d-0 port49-port49d-1 port49-broker-0 port49-broker-1; do
          kubectl -n port49 logs "$pod" | grep -E 'policy (and inventory )?reload|is the policy in force again' | tail -n 1
        done
        ```

        A pod that started after the change has no such line.

    You should see one line for each process, with your hash and `reloaded`, `in force again` or `unchanged ... in force`. For an inventory file, look for
    `inventory reload` instead.

## If a process says `refused`

The line gives the reason. The policy from before stays in use, and logins go on. Correct the file and put it in place again. After 5 minutes the alert
[port49_policy_file_refused](../../reference/alerts.md#port49_policy_file_refused) tells you too.

When you need it: with Helm, a change to `config.port49d` or `config.broker` restarts pods, and a change to the policy doesn't. If you change both, put the
policy in place first and check it, then change the config.
