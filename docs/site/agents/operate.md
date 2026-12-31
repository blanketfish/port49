---
title: "Keys, people and servers: every case"
description: What port49 does with each key and certificate in every case, what a rotation waits for, and what we measured.
---

# Keys, people and servers: every case

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

## TACACS+ keys {#device-keys}

The steps are on [Rotate a TACACS+ key](../operate/keys/device-key.md).

### What port49d does with a key version

- port49d reads each version's file once and keeps it. A version can never be given another `secret_ref`: port49d refuses such a policy.
- If a held file changes, port49d keeps the old bytes, logs `has changed since port49d read it` and sets
  [`port49_key_secret_files_changed`](../reference/alerts.md#port49_key_secret_files_changed) above 0. A restart would take the new bytes on that server
  alone. If the file is gone, a running port49d goes on, and a restart refuses to start.
- A policy that names a missing file is refused, and the policy in force stays. port49d tries again every 30 seconds, and at once on a SIGHUP. On
  Kubernetes this is normal for up to two minutes after you add a key to a Secret.
- `retire_after` is the last day (UTC) of an `accept` version. From midnight after it, a device's packet on that version is reset and counts as a
  strike, and its next connections wait (`held_refused`).
- An edit that removes a version, or moves it to `retired`, resets connections on it at their next packet, without a strike. port49 doesn't refuse
  such an edit, because it is right after a leak.
- `port49_key_version_devices{key_ref,version}` counts the devices on each version, and `port49_key_retirement_seconds` the time left. A key that
  only one device has is counted under `key_ref="single_device"`, `version="any"`, because a metric never names a device. That name is
  [reserved](../reference/config/inventory.md).

### What `port49 keys status` can't tell

Run on your computer, `port49 keys status` asks the broker. port49d stores the version each device used in etcd, so a restart doesn't clear it, and a device counts after its next login. Times can be 10 minutes behind. It needs the `read_key_status` right. It says "can go" only with proof, and a device it has not seen is "not seen yet". An old version is held back while a device has not used the current version from an address, or used the old one after the current one at the same port49d, or at another port49d long after the first new use (a device with a key for each port49d that was changed at one only, two devices behind one address). Each reason names the device, the address when it has several, the port49d and how long ago, and says what ends it: give the device the new version and log in once through that port49d, take an address that is no longer used out of the inventory, wait until a time 24 hours after the use, or ask again in a few minutes. A device that has changed is counted as "changed, waiting", not as still using the version. An ordinary change is "can go" within about 15 minutes of the last device's first use of the new key. After 24 hours a use that was only doubtful is let go, and "can go" says "Check leaf-01 first" for each (five at most, all of them in `--devices`, `--json` and `--csv`). "Can go" also says which addresses port49 has never seen a device use; they do not hold it back. A port49d that the device has not used since the change can't be seen: give the device the new key for every port49d it knows. A use in the last day from an address the inventory doesn't give the device, or by a name it lacks or has under another key, holds it back too: the broker's inventory may be behind. A port49d that stopped cleanly and starts again unable to reach etcd still shows as stopped. With one port49d on the memory store a restart empties it, and with a session store for each region it covers one region: run it in each. For those cases and a broker that is down, the report below reads the logs.

[The log report](../reference/commands/port49.md#port49-keys-status) takes the version from each device's last valid login. It needs every port49d's log
since before the rotation, rotated files too, and it stops at a compressed file.

- A live log's last line is often half written. Run the report again.
- `(set to TLS in the inventory)`: a login over TLS uses no key, so the mark stays while old logs are passed. A `device.transport: tls` record shows
  that the device has connected over TLS. A device set back to `tcp` needs a key that is still accepted.
- `refused by port49d`: no key group matches the device, or it is [quarantined](../start/background/identities.md#quarantine). The key it used last still
  counts as in use.

The log hides a part of a name that looks like a secret, so two names can read the same. The report then uses the address. Where that doesn't settle it, the
version counts as in use, and the report says why:

- `cannot be told apart in the log`: any of the devices listed may have sent it.
- `logged from its address under another name`: probably renamed.
- `logged from an address that is not theirs in the inventory`: probably given a new address.
- `logged by a device that was since removed, or renamed and given a new address`: it could be any device that the log never shows under its present name.

Log in once to each device it names, then run it again with the new log. It names ten at most. `--list` prints every one, one a line, for a script. That
list leaves out devices known to have the old key and devices port49d refuses, so an empty list doesn't mean that the rotation is done.

## Who still has an old TACACS+ key, from the logs {#keys-from-logs}

`port49 keys status` also reads port49d's logs. Use that when the broker is down.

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
   [`port49 keys status`](../reference/commands/port49.md#port49-keys-status). With NetBox or Nautobot,
   [export the inventory](../install/devices/move-from-a-file.md#export) first.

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
    If it says that it couldn't read a line or place a record, a device with the old key may be hidden there ([every case](#device-keys)).

## The encryption key: what still needs the old one {#rotation-waits}

The steps are on [Rotate the encryption key](../operate/keys/encryption-key.md).

port49 writes with `encryption.current`, and opens records under either key. After step 2 each kind of record leaves the old key in its own time:

| Record | When it no longer needs the old key |
|---|---|
| Tokens, and the records that make a repeated request safe | 20 minutes |
| Receipts | [`receipt_max_age`](../reference/config/port49d.md#receipt_max_age), 2 hours |
| Each process's copy of the directory | [`session.stale_after`](../reference/config/port49d.md#session-stale_after), 4 hours |
| Sessions (contexts) | [`session.max_session_age_default`](../reference/config/port49d.md#session-max_session_age_default) plus [`session.grace_window`](../reference/config/port49d.md#session-grace_window), 12 hours and 10 minutes |
| A person's group membership record | 24 hours. Every check reads this record before it writes it again, so one under the old key fails until it ends. |
| Second factors, and the mark of the enrollment store | One complete pass of the broker, every [`refresh_interval`](../reference/config/port49d.md#broker-refresh_interval), writes them under the new key. `the re-seal could not open N second factors` or `the re-seal of second factors stopped` mean that it isn't done. |
| Directory pins (the link from a principal to its directory entry; only with a directory store of its own) | The same pass. They never end by themselves, so check the metrics below. Its time limit is half of `refresh_interval`, so a large fleet can need several passes. |

The longest of these is the wait before step 3. The times are the defaults.

The broker that runs the store's upkeep (`port49_store_upkeep_held` is 1) reports the pins:

- The metrics are absent until the first complete pass after a start, and always on a single shared store. A broker that handed the work to another
  one keeps its last values until it restarts.
- `port49_directory_entries_under_previous_key`: pins still under the old key after the last complete pass. It must be 0 before step 3.
- `port49_directory_entries_reencrypt_last_complete_timestamp_seconds`: when that pass ended. A pass that ended before step 2's last restart proves nothing.
- `port49_directory_entries_unreadable`: pins that neither key opens. Those people can't sign in
  ([alert](../reference/alerts.md#port49_directory_entries_unreadable), [what to do](../reference/log-lines.md#a-directory-pin-is-not-re-sealed-or-does-not-open)).

While step 2 rolls out, regions with different `current` keys write the pins back and forth, so finish step 2 promptly.

If step 3 comes too early, tokens under the old key are dropped (`port49_crypt_open_failures_total{record="token"}`), sessions are denied
`store_unavailable`, and people can't sign in with a password, because a second factor that can't be read never counts as "not enrolled". Put the old key
back as `encryption.previous` and restart. Only if that key is gone, run
[`port49 directory reset-second-factor`](../reference/commands/port49.md#port49-directory-reset-second-factor) for each person.

There is one `previous` slot, so step 1 of the next rotation drops the key it held. Begin one only after the last one's step 3.

## The issuing CA

The steps are on [Rotate the issuing CA](../operate/keys/issuing-ca.md). A broker reads these files in `broker.state_dir` only when it starts. With Helm they are
the keys of the Secret `port49-issuing-ca`, which every broker reads in place from [`broker.issuing_ca_dir`](../reference/config/port49d.md#broker-issuing_ca_dir)
(five files, read twice until both reads agree), and `port49d key issuing-ca stage`, `switch` and `finish` replace the second `rotate-issuing-ca`:

| File | What it is |
|---|---|
| `issuing-ca.pem`, `issuing-ca.key` | the CA it issues with |
| `issuing-ca-next.pem`, `issuing-ca-next.key` | the new CA, before the switch. Other brokers get only the `.pem`. |
| `issuing-ca-previous.pem` | the old CA, still trusted after the switch |

- A pod that waits for its Secret has no metrics, so port49's alerts do not fire for it; use your cluster's alert for pods that are not ready.
- With `issuing_ca_dir` set, a broker whose CA is missing, unreadable or not a pair refuses to start, and `init-issuing-ca` and `rotate-issuing-ca` refuse and name `port49d key issuing-ca`. `forget-issuing-ca` does not refuse: it only changes the store's record, and it is the step after a restore from an older snapshot. An expired CA or one not valid yet still starts.
- The second `rotate-issuing-ca` is the switch. It is refused while an earlier `issuing-ca-previous.pem` is there. If it was interrupted, run it again.
- After the switch, a broker that restarts with the old files refuses to start and says that it `is behind a promotion`. So the files go to every broker
  before any restart.
- With an expired CA the broker runs, issues nothing, and accepts no certificate that this CA issued.

## etcd's certificates

The steps are on [etcd's certificates](../operate/keys/etcd-certificates.md).

| Who | When it reads new files |
|---|---|
| etcd member, its certificate and key | at each new connection |
| etcd member, its CA file | at a restart |
| port49d and the broker, certificate and key for etcd | every minute, and at SIGHUP ([all such files](../reference/config/port49d.md#read-again)). An expired certificate refuses the start. |
| port49d and the broker, `ca_file` for etcd | at a restart. An expired CA in the file refuses the start. |
| port49-inventory, certificate and key | every minute |
| port49-inventory, `client_ca_file` (at most two CAs) | at a restart |

## A rolling restart on Kubernetes

A port49d pod that stops serves for `port49d.preStopSeconds` more, so that the route to it goes away first. On kind with MetalLB over BGP
([lab register](lab-register.md#l85)):

- The route left the router 6.6 seconds after the listener closed.
- Without the wait, one login of 42 was lost past its retry. With 15 seconds, none of 55.
