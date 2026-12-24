---
title: Remove many devices
description: Why port49 refuses an inventory that removes more than a tenth of your devices, and how to remove many on purpose.
---

# Remove many devices

port49 refuses an inventory that takes more than 10% of your devices out of service. This page explains the limit, how to
remove many devices on purpose, and how to check a change before it ships.

## The limit: `max_removed_percent`

A partly available source, a mistyped filter or a short NetBox page would otherwise silently lock the fleet out. So every
sync, and every inventory reload in port49d, is **refused** when it takes more than [`max_removed_percent`](../../reference/config/port49-inventory.md#safety-max_removed_percent) of the devices in
force out of service. A device counts when it is removed, newly refused admission, left with no address, or
[left with no scope that a grant uses](#nobody-can-log-in).

- The default is **10**, on the service (`safety.max_removed_percent`, or a source's own `safety:`) and in port49d
  ([`inventory.max_removed_percent`](../../reference/config/port49d.md#inventory-max_removed_percent)).
- `0` refuses every removal. `100` turns the limit off.
- One device in a reload of an inventory file always passes while another stays, so a fleet of fewer than ten devices can still
  remove one. From two devices on, the percentage decides. The sync and the reload of the service's document have no such
  exception: they run unattended, and one device per sync would empty a fleet step by step.
- A device that gets another shared key, transport or address doesn't count here. Those are
  [held](held-changes.md).
- A refused change keeps the last good snapshot serving. It raises `port49_inventory_sync_refused` on the service, or
  `port49_inventory_file_refused` or `port49_inventory_bundle_refused` in port49d. An empty inventory, and one the policy
  admits no device of, are refused whatever the limit says. To take the last device off port49, stop port49d: the device then uses its local account.

## Remove many devices on purpose {#a-deliberate-large-removal}

Decommissioning more than a tenth of the fleet is a planned change. Do it in daytime, with the source's owner reachable.
Raise **both** limits, in this order. The service has one, and port49d and the broker each have one.

!!! warning "Put the limits back afterwards"
    While they are at 100, one wrong edit can take every device out of port49, and nobody can log in through it. Step 4 puts them back.


1. If the devices come from the service, raise [`safety.max_removed_percent`](../../reference/config/port49-inventory.md#safety-max_removed_percent) (or the source's own) in
   `port49-inventory.yaml` and restart the service.
2. Raise the limit in `port49d.yaml` and in `port49-broker.yaml`, and make both read it. The setting is
   [`inventory.max_removed_percent`](../../reference/config/port49d.md#inventory-max_removed_percent) in each. It also limits what a
   policy edit does to admission, so it applies to an edit that newly refuses or quarantines devices.

    === "systemd"

        Add `inventory: {max_removed_percent: 100}` to both files in `/etc/port49/`, then make both read it:

        ```sh title="On the port49d and broker servers"
        sudo systemctl reload port49d port49-broker
        ```

        **You should see** in the log of both: `SIGHUP: inventory.max_removed_percent is now 100% (was 10%)`.

    === "Containers"

        Add `inventory: {max_removed_percent: 100}` to `config/port49d.yaml` and to `config/port49-broker.yaml`. Copy them into the volumes, check them ([`port49d check-config`](../../reference/commands.md#port49d-check-config), [`port49-broker check-config`](../../reference/commands.md#port49-broker-check-config)), and send both processes SIGHUP.
        `kill` prints `Killed`, and the containers stay up:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose run --rm setup
        docker compose run --rm --no-deps port49d check-config
        docker compose run --rm --no-deps port49-broker check-config
        docker compose kill -s SIGHUP port49d port49-broker
        ```

        **You should see** in the log of both: `SIGHUP: inventory.max_removed_percent is now 100% (was 10%)`.

    === "Helm"

        A pod reads the limit when it starts, so a change of the limit restarts the pods, one after the other. Logins go on. Your other values stay:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
          --set config.port49d.inventory.max_removed_percent=100 \
          --set config.broker.inventory.max_removed_percent=100
        kubectl -n port49 rollout status statefulset/port49-port49d
        kubectl -n port49 rollout status statefulset/port49-broker
        ```

3. Make the change, as [Change the policy or the inventory file](../policy/change.md) says, and watch every process apply it.
4. **Lower both back**, and make both read the lower limit. In the service, set its limit back and restart it. With systemd, take the line out of both files in `/etc/port49/` and run `sudo systemctl reload port49d port49-broker` again. With containers, take the line out of both files and run the four commands of step 2 again. With Helm, set both back with `helm upgrade --reuse-values --set config.port49d.inventory.max_removed_percent=10 --set config.broker.inventory.max_removed_percent=10`.

Keep the default at 10, not 100. A service's first sync after its state is lost has no earlier bundle to compare to. So port49d's limit is then the only thing between a partial NetBox page and most of the fleet leaving admission.

## Check a change before it ships

[`port49 inventory diff`](../../reference/commands.md#port49-inventory-diff) runs the same check offline, on a workstation or in CI. For a ten-device `old.yaml` and a `new.yaml`
without the last two devices:

```sh title="In your policy repository"
port49 inventory diff --policy policy.yaml old.yaml new.yaml
```

Look for the final `refused:` line and a nonzero exit:

```text title="You should see"
bundle sha256:<digest> → sha256:<digest>: +0 device(s), -2, 0 changed
  device removed edge1 (cisco_iosxe)
  device removed edge2 (cisco_iosxe)
  scope all_devices: edge1 left
  scope all_devices: edge2 left
refused: the new inventory removes 2 of 10 devices and refuses 0 more (20%), more than inventory.max_removed_percent (10%); fix the file, or, if the change is meant, raise inventory.max_removed_percent in port49d.yaml and send SIGHUP, which re-reads it with the reload
```

It exits 1 on a refusal. With `--max-removed-percent 20` the same files end with `ok: port49d would take the new inventory
(inventory.max_removed_percent 20%)` and exit 0.

## A device that nobody can log in to {#nobody-can-log-in}

A device can lose every grant without leaving the inventory. Its platform or an attribute such as `site` or `region` changes
in NetBox or Nautobot, and no scope that a grant uses selects it any more. Nothing is wrong with the device, but nobody can
log in to it through port49. port49 says so, once for the change:

```text title="You should see"
! nobody can log in to mx1 any more: no scope with a grant selects it now. Check its platform and attributes in the source, or change the scope
```

The line is in [`port49 inventory diff`](../../reference/commands.md#port49-inventory-diff), in the [log](../../fix/index.md#read-the-log) of port49-inventory and of port49d, and in the answer of
[`port49 inventory sync`](../../reference/commands.md#port49-inventory-sync) (`no_access` in `--json`). With many devices it counts them and names the first ten.

A few devices are published. Many are refused, as a removal is: such a device counts toward [`max_removed_percent`](../../reference/config/port49-inventory.md#safety-max_removed_percent), on the
service and in port49d, each device under one reason only. The refusal names them:

```text title="You should see"
the new inventory removes 12 of 400 devices and refuses 0 more, and nobody could log in to 40 more (13%), more than inventory.max_removed_percent (10%); nobody could log in to: mx01, mx02, mx03, mx04, mx05 and 35 more, because no scope with a grant selects them now; ...
```

What to do: check the device's platform and attributes in the source of truth. If the change is a mistake, fix it there. If
you took the device out of every scope on purpose, nothing more is needed.

These never count:

- a device that had no grant before;
- a device port49d couldn't serve, because it was refused or had no address;
- a device whose grant expired;
- a device that a policy edit alone left without a grant. [`port49 policy diff`](../../reference/commands.md#port49-policy-diff) shows those.
