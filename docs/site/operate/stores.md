---
title: Stores
description: The directory and session stores port49 keeps state in, how to set them up for one site or several regions, and and where each is kept.
---

# Stores

This page sets up port49's two stores, the [directory store and the session store](../start/words-we-use.md),
for a trial, one site or several regions. If a store is down now, go to
[etcd is down, full or damaged](../fix/etcd.md).

## The two roles

port49 keeps its state in two stores, each with a `backend`: `memory` (one process, lost when it stops) or
`etcd`. What each holds is on [What the stores do](../how-it-works/stores.md). The keys are in the
[`port49d` reference](../reference/config/port49d.md#stores).

## The memory store

The memory store is for a trial. It lives in one process's RAM and is lost when that process stops.
Revocations must survive a restart, so port49d saves them to [`broker.revocations_file`](../reference/config/port49d.md#broker-revocations_file) and reads that file at
start.

1. Create the file once, on the server, before the first start:

    ```sh title="On the port49d server"
    port49d init-revocations --config /etc/port49/port49d.yaml
    ```

2. After that, port49d reads the file at every start. It never creates `broker.revocations_file` itself.
3. A missing or unreadable file stops the start. A fresh empty file would quietly undo every revocation.
4. `init-revocations` refuses when the file exists, so a second run changes nothing.

!!! warning "Never run `init-revocations` from the unit's `ExecStartPre=`"
    If the file is lost, `ExecStartPre=` would create an empty one at the next start and hide the loss. Every
    person you had revoked could then log in. Run it once, by hand.

An etcd install sets no `broker.revocations_file` and does not run the command.

## Single site

Leave `stores.session` out. The session store is then the directory store: one etcd, and its records live
under one prefix:

```yaml title="/etc/port49/port49d.yaml"
stores:
  directory:
    backend: etcd
    etcd:
      endpoints:
        - https://etcd-1.example.net:2379
        - https://etcd-2.example.net:2379
        - https://etcd-3.example.net:2379
      ca_file: /etc/port49/etcd-ca.pem
      daemon:
        cert_file: /etc/port49/etcd-daemon.pem
        key_file: /etc/port49/etcd-daemon-key.pem
```

A `stores.session` you do name must reach a different cluster, or the same one with the same keys in both
blocks. Two blocks that reach one cluster and prefix under different names are refused at start. The disk
and clock the etcd members need are in [Requirements](../reference/requirements.md).

## Several regions

Stretch one directory etcd across the regions, one member in each, and give each region a session etcd of
its own. Each region runs its own port49d and port49-broker.

```yaml title="/etc/port49/port49d.yaml"
stores:
  directory:
    backend: etcd
    etcd:
      endpoints: [https://etcd-dir-a.example.net:2379, https://etcd-dir-b.example.net:2379, https://etcd-dir-c.example.net:2379]
      ca_file: /etc/port49/etcd-ca.pem
      daemon: {cert_file: /etc/port49/etcd-daemon.pem, key_file: /etc/port49/etcd-daemon-key.pem}
  session:
    backend: etcd
    etcd:
      endpoints: [https://etcd-sess-a.example.net:2379, https://etcd-sess-b.example.net:2379, https://etcd-sess-c.example.net:2379]
      ca_file: /etc/port49/etcd-ca.pem
      prefix: /port49/
      daemon: {cert_file: /etc/port49/etcd-daemon.pem, key_file: /etc/port49/etcd-daemon-key.pem}
```

Rules for several regions:

- **List every member.** The list is static: there is no member discovery, so a member replaced at a new
  address needs a config change and a restart. With one endpoint, a reboot of that member sends the region's
  devices to break-glass.
- **Put the port49d of one region only in a device's server list.** A token lives in the session etcd of the
  region that minted it, so another region's port49d finds none and answers `FAIL` (`token_not_found`). Most
  devices do not go on to break-glass after a `FAIL` ([why](../fix/break-glass.md#no-token-way-in)).
- **Never mix backends.** A split starts on fresh stores: there is no migration from one store to two.
- **Keep the session etcd in the region.** At start each process scans every live context, 500 to a page,
  under [`bulk_timeout`](../reference/config/port49d.md#stores-session-etcd-bulk_timeout) (30 seconds). That takes about contexts / 500 times the round trip to the session etcd.

## One set of encryption keys everywhere

Every region holds the same `encryption:` keys. What happens when a process lacks the current key id is on
[What the stores do](../how-it-works/stores.md#one-set-of-encryption-keys-everywhere). The rotation steps, in
every region and in order, are on [Key rotation](../admin/key-rotation-encryption.md#the-encryption-key).

## When someone's directory entry is re-created {#forgetting-a-directory-membership}

port49 ties each principal to the directory entry it first saw for them. If an administrator deletes and
re-creates a person's directory entry, port49 refuses them until you tell it the new entry is the same
person.

1. You see the person refused, with `directory: user:... is pinned to entry ... and is now claimed by ...`
   in the log.
2. Confirm the new entry belongs to the same person.
3. From a region that reaches the directory, as an admin with a key press, run on a workstation:

    ```sh title="On your workstation"
    port49 directory forget <principal>
    ```

4. Every region picks it up at the next time it verifies that person. Look for the person logging in again.

!!! warning "Run it again after an etcd restore"
    A restore from a backup older than the forget brings the old link back. Run
    [`port49 directory forget`](../reference/commands.md#port49-directory-forget) again after the restore. port49d tells a restore from its own record of the
    store's last state, with or without etcd's `--bump-revision`, and says so in
    [port49_store_restore_detected](../reference/alerts.md#port49_store_restore_detected). The steps are on
    [backup and restore](backup-and-restore.md).

??? info "A region that cannot reach the directory"
    In that region the command is refused (`store_unavailable`). Run it from one that reaches the directory.
    A region that could not reach the directory when you ran it keeps refusing the re-created entry until its link comes back.
    A person already tied to an entry is served meanwhile from the copy that region last read.

