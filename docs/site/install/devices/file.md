---
title: Devices from a file
description: List your devices in one YAML file that port49d reads, which suits a lab, a pilot or a small network.
---

# From a file

You'll have your devices in one YAML file. port49d reads it again when you change it, without a restart. If your devices are
in NetBox or Nautobot, use [that way](netbox-nautobot.md) instead.

On a new install, leave the file as it is (`devices: []`) and go on to [Write your first policy](../first-policy.md). Come back
to these steps when a [device page](../device/index.md) tells you to add its device ([why](index.md#set-up-later)).

## Add a device {#set-it-up}

!!! warning "List every address the device may connect from"
    port49d gives an address it doesn't know no answer, and the device uses its local accounts. The address is often a loopback. Fix it on
    the device with `ip tacacs source-interface` or its equivalent.

1. On **your computer**, replace `devices: []` in `inventory.yaml`:

    ```yaml title="inventory.yaml"
    devices:
      - {name: leaf1, platform: arista_eos, addresses: [192.0.2.1], attributes: {site: east}}
      - {name: edge1, platform: cisco_iosxe, addresses: [192.0.2.21], attributes: {site: west}}
    ```

    - [`name`](../../reference/config/inventory.md#devices-name): each device needs its own.
    - [`platform`](../../reference/config/inventory.md#devices-platform): the name on its device page.
    - [`addresses`](../../reference/config/inventory.md#devices-addresses): each address belongs to one device only.
    - [`attributes`](../../reference/config/inventory.md#devices-attributes): anything your policy uses to choose devices,
      such as `site` or `role`.

2. Check that [`key_groups`](../../reference/config/policy.md#key_groups-match-cidr) in your policy covers each address. It says
   which TACACS+ key a device has. The policy that came with port49 covers only an example network. port49d can't serve a device
   without a key, and refuses a file in which no device has one.

3. Put the file on every port49d and broker server:

    === "systemd"

        On **every port49d and broker server**, run this in the folder with your `inventory.yaml`:

        ```sh title="On the port49d and broker servers"
        sudo install -m 0644 inventory.yaml /etc/port49/inventory.yaml
        sudo systemctl reload port49d port49-broker
        ```

    === "Containers"

        In **the Compose folder**, edit `config/inventory.yaml`, then:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose run --rm setup
        ```

    === "Helm"

        In `values.yaml`, replace the text under `inventory: |` with your file, each line indented by two spaces. Then:

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        ```

4. Look for `inventory reloaded` in the [log](../../troubleshoot/index.md#read-the-log) of port49d and of the broker. With Helm it can take
   two minutes, otherwise seconds.

If the log says `refused`, port49d goes on with the old list. The line says why. The usual reasons are a typing mistake, a name or
an address that is there twice, or [too many removed devices](../../operate/devices/remove-many.md).

If a device gets no answer, look for `unadmitted_source` in the log. It means that the device connects from an address that isn't
in the file.

Next: [Write your first policy](../first-policy.md)
