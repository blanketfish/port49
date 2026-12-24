---
title: Put a policy in place
description: Test a change to the policy, put it in place for each install method, and check that every port49d and broker has it.
---

# Put a policy in place

Use this page to change a rule, a role, a grant or an inventory file. At the end every port49d and broker runs the new file,
and you have seen it say so. Do this as a change of its own, not together with an upgrade. If your devices come from NetBox or
Nautobot, the inventory file isn't used: change the device there ([Add, change or remove a device](../devices/change.md)).

!!! warning "Never restart port49d to push a file through"
    At a start, port49d doesn't compare the file with the one before. A start can lock out every device that the file leaves
    out. After a refusal the old file stays in force, so logins go on. Fix the file and apply it again instead.

## Steps

1. Edit the file in your policy repository, and test it before it goes anywhere. Command reference:
   [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) and
   [`port49 policy diff`](../../reference/commands/port49.md#port49-policy-diff). [Reviewing a change](test-and-review.md#review-a-policy-change) says
   what to look for.

    ```sh title="In your policy repository"
    port49 policy test --policy policy.yaml --inventory inventory.yaml --config port49d.yaml
    port49 policy diff --old main-policy.yaml --new policy.yaml --inventory inventory.yaml
    ```

    `port49d.yaml` is a copy of the file your port49d reads (`/etc/port49/port49d.yaml` with systemd). Without it `policy test`
    checks key paths against the wrong folder.

    You should see `policy test` end with a count and `0 failed`. `policy diff` prints a line for each change in access. It exits 0 when
    no widening or new person needs an answer, and 1 when one does: [Reviewing a change](test-and-review.md#review-a-policy-change) says what answers each line.

2. Put the file in place.

    === "systemd"

        Copy `policy.yaml` (and `inventory.yaml`, if you use one) to `/etc/port49/` on every port49d and broker host, and
        `policy.yaml` to the port49-inventory host too, if it is another one: port49-inventory judges what to publish with the same
        policy ([`policy_file`](../../reference/config/port49-inventory.md#policy_file)). Then on each port49d and broker host:

        ```sh title="On the port49d and broker servers"
        sudo systemctl reload port49d port49-broker
        ```

        This restarts nothing. Both also read a changed file by themselves within seconds.

    === "Containers"

        Edit `config/policy.yaml` or `config/inventory.yaml` on the host. A file edited inside a volume is reverted at the next
        `up`. `setup` copies the files into the volumes, so run it first. Check the files it copied ([`port49d check-config`](../../reference/commands/port49d.md#port49d-check-config), [`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config)): `check-config` reads the volume, not `config/`.

        ```sh title="On the port49d server, in the Compose folder"
        docker compose run --rm setup
        docker compose run --rm --no-deps port49d check-config
        docker compose run --rm --no-deps port49-broker check-config
        docker compose up -d
        ```

        `up -d` runs `setup` again and leaves the running containers alone. port49d and the broker read the files again by themselves
        within seconds, with no restart.

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
          --set-file policy=policy.yaml --set-file inventory=inventory.yaml
        ```

        This restarts no pod. **It takes up to about 2 minutes.** Kubernetes first updates the files in the pods, then port49d
        and the brokers read them and need two equal reads, 5 seconds apart.

3. Check that the file is in force. Take the hash of your file, then look for it in the log of every process.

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

        `helm upgrade` succeeds even if port49 refuses the new file, so always check.

        ```sh title="Where you run kubectl and helm"
        sha256sum policy.yaml
        for pod in port49-port49d-0 port49-port49d-1 port49-broker-0 port49-broker-1; do
          kubectl -n port49 logs "$pod" | grep -E 'policy (and inventory )?reload|is the policy in force again' | tail -n 1
        done
        ```

        A pod that started after the edit has no such line, because it read the file at its start.

    You should see one line for each process. `reloaded`, `in force again` or `unchanged ... in force` with your hash means the
    file is in force. For an inventory file, look for `inventory reload` instead.

## If a process says `refused`

The line gives the reason. The policy before it stays in force, logins go on, and the alert
[port49_policy_file_refused](../../reference/alerts.md#port49_policy_file_refused) fires after 5 minutes. For an inventory, the
metric `port49_inventory_file_refused` is 1 while port49 refuses one. Fix the file and apply it again.

## Helm: what a change to a value does

| You change | What happens |
|---|---|
| `policy`, `inventory` | No restart. port49d and the brokers read the file again. |
| `inventory`, with `inventoryService.sync` filled | Nothing. The devices come from NetBox or Nautobot. |
| `inventoryService` and `config.inventory` | port49-inventory restarts. Logins go on. |
| `inventoryService.signingPublicKey` or `inventoryService.url` | port49d and the brokers restart, one after the other. Follow [A lost or leaked inventory key](../../fix/inventory-key.md). |
| A device key in its Secret | No restart. Follow [Rotate a device key](../keys/device-key.md). |
| `config.port49d`, and values that end up in `port49d.yaml` | port49d's pods restart, one after the other. |
| `config.broker`, and values that end up in `port49-broker.yaml` | The brokers restart, one after the other. |

A change of the policy and of the config in one upgrade is a restart, so do the policy first, and the config once the new policy
is in force.
