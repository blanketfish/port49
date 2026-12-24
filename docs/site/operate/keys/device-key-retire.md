---
title: Retire the old device key
description: See which devices still use the old shared key, and retire it on its deadline without locking a device out.
---

# Retire the old device key {#phase-out-the-old-version}

This page follows [Rotate a device key](device-key.md). At the end no device still uses the old version and it
is out of the policy.

## What happens at the deadline

`retire_after` is the last day (UTC) an `accept` version admits a device.

1. From midnight after it, the version admits no device.
2. A device's next packet on it is a struck failure, and the connection is reset at once.
3. Its next connections meet the strike backoff (`held_refused`).

A policy edit that removes a version or moves it to `retired` resets connections on it at their next packet, with no strike.
[`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) reports an `accept` version with no `retire_after` as indefinitely accepted, which is what rotation
exists to prevent.

The alerts [port49_key_retirement_within_7d](../../reference/alerts.md#port49_key_retirement_within_7d) and
[port49_key_retirement_within_1d](../../reference/alerts.md#port49_key_retirement_within_1d) fire before a device is locked
out. The gauge `port49_key_version_devices{key_ref,version}` says how many devices use each version, and
`port49_key_retirement_seconds` says how long is left ([metrics](../../reference/metrics.md)). A key held by exactly one device
is reported under `key_ref="single_device"` and `version="any"`, because a metric label never names a device. The name is
reserved ([inventory](../../reference/config/inventory.md)).

## See who is still on the old version

Run this wherever you have the policy, the inventory and the logs. Pass every port49d's log, rotated files too, from before
the rotation began. A log left out can hide a device that is still on the old version. The command stops at a compressed
file, so unpack those first.

With NetBox or Nautobot you have no inventory file: make one with
[`port49 inventory export`](../../install/devices/netbox-nautobot.md#moving-from-a-file). To get each port49d's log as a file,
keep only its decision records:

=== "systemd"

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -o cat | jq -R -c 'fromjson? | select(has("event"))' > port49d-a.log
    ```

=== "Containers"

    ```sh title="On the port49d server, in the Compose folder"
    docker compose logs --no-log-prefix port49d | jq -R -c 'fromjson? | select(has("event"))' > port49d-a.log
    ```

=== "Helm"

    Do this for every port49d pod (`port49-port49d-0`, `-1`, ...).

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 logs port49-port49d-0 | jq -R -c 'fromjson? | select(has("event"))' > port49d-0.log
    ```

An earlier log, from before a restart or a pod's replacement, is in your log system, not on the host. Pass it too. Copy
the files to where you run the report.

Command reference: [`port49 keys status`](../../reference/commands/port49.md#port49-keys-status).

```sh title="In your policy repository"
port49 keys status --policy policy.yaml --inventory inventory.yaml port49d-a.log port49d-a.log.1 port49d-b.log
```

You should see each device and the version it last presented. The command infers the version from each device's latest
validated login.

!!! warning "Don't retire a key on an incomplete report"
    If the report says a line or a file could not be read, a login it didn't count may have used the old key. A live log's
    last line is often half written, so run the report again first.

## What the marks mean

| Mark | What it means | What to do |
|---|---|---|
| `(not in the inventory)` | The device was removed or renamed. Its old records are still in the logs you passed. | Nothing, once you know it is gone. |
| `(set to TLS in the inventory)` | The device needs no new key once every port49d has loaded that inventory, because port49d then refuses its shared key. It doesn't say the device has connected over TLS. | Check that it has, or give it the new key. If you have to set it back to `tcp`, it needs a key that is still accepted. |
| `refused by port49d` | Nobody can log in to the device through port49: for example no key group matches it, or it is [quarantined](../../how-it-works/the-inventory.md#quarantine). A new key alone doesn't help. | Fix the reason shown beside it, then run the report again. The key it used last still counts as in use. |
| `(never seen in the log)` | It may still have the old key. | Log in to it once, then run the report again. |

When the log hides part of a name, the `(set to TLS ...)` mark can be on two or more devices, such as `A or B (set to TLS in
the inventory)`. Check each of them.

The mark stays while you pass the old logs, because a login over TLS uses no key. To check a device, look in the decision log
for a login on it with `device.transport: tls`. When each marked device has one, you can retire the key.

## Large fleets

Add `--list`. It prints only the devices to log in to once, one name a line, for a script to read. Those are the devices
never seen in the logs, and those that may have sent a record the report can't place.

A device known to be on the old version is not among them, since it needs the new key first. One that port49d refuses is not
either, because a login can't work there. A note on stderr counts them. So an empty list doesn't mean the rotation is done.

??? info "When the report can't tell which device a record is from"
    The log hides part of a name that looks like it holds a secret, so two names can read the same. A renamed device is in
    the log under its old name. The report then uses the device's address.

    Where that doesn't settle it, the version the record used counts as in use, and the report says why:

    - `cannot be told apart in the log`: any of the devices it lists may have sent it.
    - `logged from its address under another name`: the device was probably renamed.
    - `logged from an address that is not theirs in the inventory`: the device was probably renumbered.
    - `logged by a device that was since removed, or renamed and given a new address`: it could be any device the log never
      shows under its present name, or one that was added, given an address or moved to another platform after the record.

    Under each reason the report names the devices to log in to. Log in to each one once, then run the report again with the
    new log added. The report names ten at most. `--list` prints every one.

## A device can't log in after the rotation

Run this on the port49d host. It takes a capture of the device's first packet, tries every version port49d holds (retired
ones too) and says which one validates. It prints no byte of the packet or of a key:

Command reference: [`port49d keys-diagnose`](../../reference/commands/port49d.md#port49d-keys-diagnose).

```sh title="On the port49d server"
port49d keys-diagnose --device NAME --capture FILE
```
