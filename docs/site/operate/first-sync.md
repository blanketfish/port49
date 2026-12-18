---
title: First sync from NetBox or Nautobot
description: Set up port49-inventory, so that port49 takes its devices from NetBox or Nautobot, step by step, on a new install or a running one.
---

# First sync from NetBox or Nautobot

`port49-inventory` reads your devices from NetBox or Nautobot and gives them to port49d and the broker. You need it once, on
one host. These steps are for [systemd](systemd/install.md), and port49 is installed there already.

If port49-inventory or NetBox is down, logins go on with the last devices.

## 1. Make a token

1. In NetBox or Nautobot, make a user for port49 with **view** permission on
   [these objects](../admin/inventory.md#token-permissions), and nothing else.
2. Make a token for that user. It needs no write access.
3. Give each device that people log in to a platform and a primary IP, the address from which it connects to port49d.

## 2. Put the files in place

The package makes the user `port49-inventory` and the directories. On the service's host you need:

| File | Owner and mode | Holds |
|---|---|---|
| `/etc/port49-inventory/server.pem` | `root:root` 0644 | the service's certificate |
| `/etc/port49-inventory/server-key.pem` | `port49-inventory:port49-inventory` 0400 | its key |
| `/etc/port49-inventory/netbox-token` | `port49-inventory:port49-inventory` 0400 | the token |
| `/etc/port49-inventory/netbox-ca.pem` | `root:root` 0644 | the CA of NetBox's or Nautobot's certificate, also if it is a public one |
| `/etc/port49/etcd/ca.pem` | `root:root` 0644 | etcd's CA, the same file as for port49d |
| `/etc/port49/policy.yaml` | `root:root` 0644 | port49d's policy. If port49d runs on other hosts, roll the file out to this one too. |

**The certificate.** Issue it from etcd's CA, as a server certificate only, with the name that port49d and the broker will use in the
URL. They then trust it without a setting, and they show the service the certificates they already have.

Put the token in its file without showing it in the shell's history:

```sh
sudo install -o port49-inventory -g port49-inventory -m 0400 /dev/stdin /etc/port49-inventory/netbox-token
```

Paste the token, press Enter, then Ctrl-D.

**The signing key.** port49d and the broker accept only devices signed with it. Make it once:

```sh
sudo -u port49-inventory port49d key inventory --dir /etc/port49-inventory/signing
sudo install -m 0644 /etc/port49-inventory/signing/signing.pub /etc/port49/inventory-signing.pub
```

Copy `/etc/port49/inventory-signing.pub` to each port49d and broker host. `signing.key` stays here. Keep a safe copy of it, as of
your other secrets.

## 3. Configure the service

```sh
sudo install -m 0644 /usr/share/doc/port49-server/examples/config/port49-inventory.yaml /etc/port49-inventory/
```

Change `url` to your NetBox. For Nautobot, set `type: nautobot` too. The rest fits the files above:

```yaml
--8<-- "deploy/systemd/config/port49-inventory.yaml"
```

Your policy's `key_groups` must match the devices, by address, site, role or name. port49d has no shared key for a device that none of them
matches, so its logins fail.

## 4. Start it

```sh
sudo -u port49-inventory port49-inventory check-config
sudo systemctl enable --now port49-inventory
port49-inventory healthcheck --ready
sudo journalctl -u port49-inventory -b | grep 'published bundle'
```

`check-config` ends with `the offline checks pass`. The log line says how many devices came:

```text
port49-inventory: sync (startup): published bundle 1 (sha256:...): first bundle: +412 device(s); 0 quarantined
```

Compare the number with the one in NetBox. To see devices that were left out, and why, run:

```sh
sudo port49-inventory sync --show-left-out
```

If there is no such line, the log says what failed. The service tries again after 5 minutes. To try at once, run
`sudo port49-inventory sync`.

## 5. Moving from an inventory file {#moving-from-a-file}

Skip this on a new install.

1. Look for three things that a file can have and NetBox can't give port49:

    - **`key_ref` on a device.** Add a key group with the device's name to the policy: `{match: {name: edge-sw1}, key_ref: example}`.
    - **`key_groups` in the file.** Move them to the policy.
    - **`transport: tls`.** [Set the field in NetBox](../admin/inventory.md#synced-transport) first, or the device goes back to its shared key
      and its logins fail.

2. Compare the two lists. On a port49d host:

    ```sh
    sudo port49 inventory export --service https://port49-inventory.example.com:8445 \
      --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
      --verify-key /etc/port49/inventory-signing.pub --out netbox.yaml
    sudo port49 inventory diff --policy /etc/port49/policy.yaml --config /etc/port49/port49d.yaml \
      /etc/port49/inventory.yaml netbox.yaml
    ```

    If a device is removed in this list, its logins will stop. Add it to NetBox, or make sure that you don't need it.
    If the last line says `refused`, port49d would refuse the move too.

3. Keep `/etc/port49/inventory.yaml` for the [way back](#going-back).

You don't have to move all hosts at once. After step 6, port49d and the broker go on with the old devices until they have compared them with the new ones. If
too many devices would go or change, they keep the old ones, the alert
[port49_inventory_bundle_refused](../reference/alerts.md#port49_inventory_bundle_refused) fires, and the log names the devices and says what
to do.

## 6. Point port49d and the broker at it

In `/etc/port49/port49d.yaml` and `/etc/port49/port49-broker.yaml`, remove the `inventory_file` line and add:

```yaml
inventory:
  service:
    url: https://port49-inventory.example.com:8445
    verify_key_files: [/etc/port49/inventory-signing.pub]
```

If the file has an `inventory:` block already, put `service:` into it. If your stores are in memory, or the service's certificate comes from
another CA, set [`ca_file`, `tls_cert_file` and `tls_key_file`](../reference/config/port49d.md#inventory-service-ca_file) too.

Then, on one host after the other:

```sh
sudo -u port49d port49d check-config
sudo -u port49-broker port49-broker check-config
sudo systemctl restart port49d port49-broker
port49d healthcheck --ready && port49-broker healthcheck --ready
curl -s 127.0.0.1:9049/metrics 127.0.0.1:9050/metrics | grep '^port49_inventory_bundle_sequence'
```

The last command prints a number above 0 for both when they have the devices from NetBox. That takes up to 30 seconds. On a new install,
port49d opens its TACACS+ ports and the broker its API only then.

## 7. Log in

```sh
port49 ssh leaf-01 -- show version
```

Use a device that is only in NetBox, if you have one.

Then add `port49-inventory` to [Prometheus](monitoring.md#scraping). Without it, no alert tells you that a sync fails.

## Later: allow a held change {#allow-a-held-change}

If more than 3 devices get another address, shared key or transport within an hour, port49 holds them back, because a mistake in NetBox could lock
you out of all of them. They go on working as before. The alert
[port49_inventory_changes_held](../reference/alerts.md#port49_inventory_changes_held) tells you. To look at them and let them through:

```sh
sudo port49-inventory sync --dry-run
sudo port49-inventory sync --allow-changes ID
```

The first command prints the devices and the ID. [Held changes](../admin/inventory.md#held-changes) has the details.

You need no certificate on this host. To do it from another computer, see
[Who may read and who may sync](../admin/inventory.md#who-may-sync).

## Going back to a file {#going-back}

1. If devices changed in NetBox since the move, save them with `port49 inventory export` as in [step 5](#moving-from-a-file), and put the file in
   place. Otherwise take your old file.

    ```sh
    sudo install -m 0644 netbox.yaml /etc/port49/inventory.yaml
    ```

2. In both configs, remove `service:` and its lines, and set `inventory_file: /etc/port49/inventory.yaml` again.
3. Run `check-config` for both and restart them, one host after the other.
4. Stop the service: `sudo systemctl disable --now port49-inventory`.

## Replacing etcd's CA {#replacing-etcds-ca}

port49-inventory checks port49d's and the broker's certificates with etcd's CA, and they check its certificate with the same one. So
port49-inventory needs the new CA before any of these certificates changes:

1. Put both CA certificates, the old and the new one, into `/etc/port49/etcd/ca.pem` on every port49 host, and restart port49-inventory, port49d
   and the broker. etcd's members need both too, in their `trusted-ca-file`.
2. Replace the certificates of etcd's members, port49d, the broker and port49-inventory.
3. When none from the old CA is left, take it out of the files, and restart them again.
