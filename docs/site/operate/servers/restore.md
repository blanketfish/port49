---
title: Restore from a backup
description: The steps to restore etcd from a snapshot without letting a revoked person back in.
---

# Restore from a backup

Use these steps to restore etcd from a snapshot, on any deployment. You will end with etcd restored, every
revocation back in force, and no restored token usable. [What a restore does](../../how-it-works/restore.md)
explains why the steps run in this order.

A restore is the one routine operation that can admit a person you [revoked](../../start/words-we-use.md).
Do the steps in order. A step marked **Check** is a stop: do not go on until the check passes. If you restore
Helm volumes with Velero, see [Restoring with Velero](#restoring-with-velero).

1.  **Stop what could reach the restored store.**

    **On Helm, first suspend every GitOps controller** (Argo CD auto-sync or self-heal, Flux) that manages
    `port49` or `port49-etcd`. The commands are in the [Velero runbook](../../install/velero.md), in the paragraph
    before its step 1. Resume it after step 6.

    A StatefulSet cannot serve loopback only (step 2), so on Helm the brokers held at 0 are the only guard. A
    controller that puts the replicas back lets a broker reach the restored store before the delete and before
    the revocations are re-issued, and **can admit a revoked principal**.

    **Stop every `port49-broker`.** On systemd, run `systemctl stop port49-broker` on every broker host. With
    containers, stop the `port49-broker` service. On Helm, scale the broker StatefulSet to 0.

    port49d may run on: while the store is down it closes its listeners, so devices use their local login.
    **Also stop every port49d** in any of these cases, because port49d may then not see the restore, and the
    delete below must land before it reaches the store:

    - the restore also restored the spool directory or [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir);
    - a port49d's spool is new;
    - you cannot serve the restored store on loopback only (a StatefulSet cannot).

2.  **Restore with `--bump-revision` and `--mark-compacted`** on each member, from the same snapshot:
    `etcdutl snapshot restore <snapshot> --data-dir <new dir> --bump-revision 1000000000 --mark-compacted`,
    with the member flags your cluster uses (`--name`, `--initial-cluster`,
    `--initial-advertise-peer-urls`).

    Start the members serving clients on **loopback only**, for example
    `--listen-client-urls https://127.0.0.1:2379 --advertise-client-urls https://127.0.0.1:2379`. Leave the
    TLS flags unchanged, and the peer URLs as they were, so quorum forms. On systemd and containers, no
    port49d or broker can reach the restored store yet. On Helm only the stopped StatefulSets keep them off it.

    If the store was restored without `--bump-revision` anyway, also restart every port49d only after step
    5's first broker has logged its put-back line. Otherwise two things go wrong:

    - a port49d restarted before then loads the restored marks, so it enforces none of the revocations the
      restore lost;
    - a port49d started after the restore seals below what a port49d that ran across it knows, so its
      logins are denied `store_unavailable` until that process writes at the key.

3.  **Delete the unspent tokens and the judged records,** on the loopback address, as etcd's root. Use your
    store prefix ([`stores.session.etcd.prefix`](../../reference/config/port49d.md#stores-session-etcd-prefix), `/port49/` by default):

    ```sh title="On an etcd server"
    etcdctl --endpoints https://127.0.0.1:2379 del --prefix /port49/v1/t/
    etcdctl --endpoints https://127.0.0.1:2379 del /port49/v1/meta/judged
    etcdctl --endpoints https://127.0.0.1:2379 del /port49/v1/meta/judged_bundle
    ```

    Add the `--cacert`, `--cert` and `--key` of etcd's root identity. In a container, run `etcdctl` in the
    member's own network namespace. **Check:** all three returned. Only then restart the members on their
    usual client URLs.

    On Helm the one-shot Job `restore-unspent` runs these three deletes from etcd's own image, as etcd's
    root. The Velero runbook uses it.

4.  **Re-issue the revocations no broker's `marks.json` holds,** while every broker is still stopped. These
    are:

    - those made while every broker was down, since no broker saw them;
    - if no broker's [`state_dir`](../../reference/config/port49-inventory.md#state_dir) survived the restore, every revocation made since the snapshot.

    Run [`port49-broker revoke --offline --principal <principal>`](../../reference/commands.md#port49-broker-revoke) on a broker host as the broker's user
    (`sudo -u port49-broker`; as root it refuses and names the line). With containers, run
    `docker compose run --rm --no-deps port49-broker revoke --offline --principal <principal>`. On Helm,
    `deploy/helm/port49/scripts/revoke-offline.sh` does the same from the repository root. It leaves the
    brokers at the 0 it finds.

5.  **Check [`broker.policy_file`](../../reference/config/port49d.md#broker-policy_file) on every broker host** before any broker starts. Step 3 deleted
    `meta/judged`, so the reload guard at a broker's start has no judged bundle to check against. The first
    start says `no bundle has been judged on this keyspace; this start is not judged against one` and goes
    on. A policy file the guard would have refused is not caught. Confirm each host holds the policy you
    mean to serve.

    **Start the brokers, first a broker whose [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir) survived the restore.** The first broker
    puts back only the revocations its own `marks.json` holds that the store lacks, and names them. A broker
    on an empty or new [`state_dir`](../../reference/config/port49-inventory.md#state_dir) that runs first puts back none of the revocations made since the snapshot:
    its line says `had no marks.json at this start`. If no broker's `state_dir` survived, step 4 had to
    re-issue them all.

    The first broker also applies every mark to the restored contexts and purges the unspent tokens.
    **Check:** a broker printed `every unspent token is purged`. If none did, delete the restored tokens
    again as root (step 3). Then start any port49d you stopped.

6.  **Lift again,** with [`port49 revoke --lift`](../../reference/commands.md#port49-revoke), any revocation that was lifted since the snapshot and that
    the put-back line named.

7.  **Run [`port49 directory forget`](../../reference/commands.md#port49-directory-forget) again** for every principal you forgot since the snapshot: a restore
    brings the old link to its directory entry back
    ([Someone's directory entry was re-created](../people/recreated-directory-entry.md)).

8.  If a replay fails `token_not_found` with the log line
    `etcd: superseded record "<prefix>v1/meta/superseded_all" does not decode`, delete that one key as
    etcd's root (`etcdctl del <prefix>v1/meta/superseded_all`). The next purge writes it again. That is
    availability, never an admission.

A restored snapshot also brings back every context it held. A revocation by principal or certificate that
ended one is denied again at once by the marks. One that a self or key revocation ended has no mark and is
live again until its idle TTL: revoke it again.

The lines and metrics a restore leaves, and what to do about each, are in
[Log lines](../../fix/log-lines.md#the-session-store-was-restored-from-a-snapshot).

## Restore the enrollment store {#restore-the-enrollment-store}

Only for directory password sign-in. Use this when people's second factors are lost and you have an export from [`port49-broker export-enrollments`](../../reference/commands.md#port49-broker-export-enrollments).

1. Import it, as an admin with a key press, on your workstation:

    ```sh title="On your workstation"
    port49 directory import < enrollments-<date>.json
    ```

    [`port49 directory import`](../../reference/commands.md#port49-directory-import) refuses when the store holds a second factor enrolled or reset after the export was taken, because it would undo it.
2. To import anyway, add `--replace`. Those changes are lost, and an authenticator that was reset since the export works again.

An export sealed under a key the broker does not hold is refused, and the message tells you to set that key as `encryption.previous`.

!!! warning "Unmeasured"
    The Helm export has been run only against a freshly initialised store, which holds the creation mark
    and no enrolled person. We haven't tested an export that holds enrolled people. The systemd timer
    has not been run on a real host: run it once by hand before you rely on it.

## Restoring with Velero

A Velero restore that includes `port49-etcd` is a store restore. It cannot use `--bump-revision`, so
[the 5-minute window](../../how-it-works/restore.md#the-revision-bump-and-the-5-minute-band) applies and step 3's delete is required. The
procedure, the bucket warning and the evidence are on [Back up with Velero](../../install/velero.md).
