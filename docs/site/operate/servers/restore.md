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

**First, find the snapshot.** It is the file you restore from. See [Turn on backups and monitoring](../../install/backups-and-monitoring.md) for how each install makes it.

=== "systemd"

    On an etcd server, in `/var/backups/port49`, as `etcd-<date>.db`. The timer keeps 14 days.

=== "Containers"

    Wherever your own snapshot job writes. The stack ships none.

=== "Helm"

    On the PVC of the backup CronJob (`port49-etcd-snapshot`, if you turned it on). A snapshot that only sits on the host of the
    etcd it came from is lost with it: copy it off.

1.  **Stop what could reach the restored store.**

    **On Helm, first suspend every GitOps controller** (Argo CD auto-sync or self-heal, Flux) that manages
    `port49` or `port49-etcd`. Note the Argo CD sync policy first (`argocd app get <app> -o json`). We haven't tested
    these two commands. The [Velero runbook](../../install/velero.md), in the paragraph before its step 1, says what to
    do for a parent Application. Resume it after step 6.

    ```sh title="Where you run kubectl and helm"
    argocd app set <app> --sync-policy none
    flux suspend helmrelease <name> -n <namespace>
    ```

    Use the line of the tool you have.

    A StatefulSet cannot serve loopback only (step 2), so on Helm the brokers held at 0 are the only guard. A
    controller that puts the replicas back lets a broker reach the restored store before the delete and before
    the revocations are re-issued, and **can admit a revoked principal**.

    **Stop every `port49-broker`.**

    === "systemd"

        ```sh title="On the broker server"
        sudo systemctl stop port49-broker
        ```

    === "Containers"

        ```sh title="On the broker server, in the Compose folder"
        docker compose stop port49-broker
        ```

    === "Helm"

        Write down the number of replicas first, to put them back in step 5.

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 get statefulset/port49-broker -o jsonpath='{.spec.replicas}{"\n"}'
        kubectl -n port49 scale statefulset/port49-broker --replicas=0
        ```

        With another release name, replace `port49-` at the start of each name.

    port49d may run on: while the store is down it closes its listeners, so devices use their local login.
    **Also stop every port49d** in any of these cases, because port49d may then not see the restore, and the
    delete below must land before it reaches the store:

    - the restore also restored the spool directory or [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir);
    - a port49d's spool is new;
    - you cannot serve the restored store on loopback only. A StatefulSet cannot, and neither can containers: **on Helm and
      containers, always stop port49d.**

    === "systemd"

        ```sh title="On the port49d server"
        sudo systemctl stop port49d
        ```

    === "Containers"

        ```sh title="On the port49d server, in the Compose folder"
        docker compose stop port49d
        ```

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 get statefulset/port49-port49d -o jsonpath='{.spec.replicas}{"\n"}'
        kubectl -n port49 scale statefulset/port49-port49d --replicas=0
        ```

        Write down the number it printed, to put the replicas back in step 5.

2.  **Restore with `--bump-revision` and `--mark-compacted`** on each member, from the same snapshot, with the member
    flags your cluster uses (`--name`, `--initial-cluster`, `--initial-advertise-peer-urls`).

    === "systemd"

        Do this on each etcd server. The example is for `etcd-1`: on the others use `etcd-2` and `etcd-3`, and that member's own names. The shipped unit
        reads `/etc/etcd/etcd-1.yaml` and ignores any other flag, so the settings go in that file. `etcdutl` comes in the same download as `etcd` and
        `etcdctl` ([step 2 of the install](../../install/systemd.md#2-set-up-etcd)).

        Do each round on all three etcd servers before you start the next one. A restored member next to an old one would not form a cluster.

        1. **Stop.** Stop the member on each server:

            ```sh title="On an etcd server"
            sudo systemctl stop etcd@etcd-1
            ```
        2. **Restore.** Copy the same snapshot file to all three servers first. Run this as root, because the snapshot is root's and mode 0600, then give the folder to `etcd`.
           Take `--initial-cluster` and the other `initial-` values from `/etc/etcd/etcd-1.yaml`, with this member's own `--name` and peer URL:

            ```sh title="On an etcd server"
            sudo etcdutl snapshot restore /var/backups/port49/etcd-<date>.db \
              --name etcd-1 \
              --initial-cluster etcd-1=https://etcd-1.example.com:2380,etcd-2=https://etcd-2.example.com:2380,etcd-3=https://etcd-3.example.com:2380 \
              --initial-advertise-peer-urls https://etcd-1.example.com:2380 \
              --initial-cluster-token port49 \
              --data-dir /var/lib/etcd/etcd-1.restored \
              --bump-revision 1000000000 --mark-compacted
            sudo chown -R etcd:etcd /var/lib/etcd/etcd-1.restored
            ```

            You should see `restored snapshot` in the output.
        3. **Edit the file.** In `/etc/etcd/etcd-1.yaml`, write down the values of `data-dir`, `listen-client-urls` and `advertise-client-urls`, then set them to the
           new folder and to loopback only, which keeps every port49d and broker away from the restored store. Leave the TLS settings and the
           peer URLs as they are, so the members find each other:

            ```text title="/etc/etcd/etcd-1.yaml"
            data-dir: /var/lib/etcd/etcd-1.restored
            listen-client-urls: https://127.0.0.1:2379
            advertise-client-urls: https://127.0.0.1:2379
            ```
        4. **Start all three,** one right after the other. `systemctl start` returns at once, but a member that runs alone isn't healthy: it waits for a second one. `etcdctl` needs etcd's root identity: set `ETCDCTL_CACERT`, `ETCDCTL_CERT` and `ETCDCTL_KEY` as in step 2 of the install first:

            ```sh title="On an etcd server"
            sudo systemctl start etcd@etcd-1
            ETCDCTL_ENDPOINTS=https://127.0.0.1:2379 etcdctl endpoint health
            ```

            You should see `is healthy` on each server within a minute. If one says it is unhealthy, look at `sudo journalctl -u etcd@etcd-1 -b` before you go on.

        The member's certificate must carry `IP:127.0.0.1`, or `etcdctl` in step 3 refuses it. The example in [Before you start](../../install/index.md#the-certificates) adds it. If
        yours doesn't, issue the member certificates again with it, replace them on each server, and restart the members one at a time before you need a restore.

        We tested these commands on three etcd 3.6.15 members, run as one ordinary user on loopback ports, with the same settings as the shipped files. We
        haven't tested them under systemd, as root with the `chown`, or with the client URLs switched from the names to loopback.

    === "Containers"

        Step 1 stopped every broker and port49d, so nothing reaches the restored store. `etcdutl snapshot restore` refuses a
        folder that isn't empty, and each member's volume is its data folder, so restore into a new folder, keep the old data
        in `before-restore`, and put the restored data in its place. Put the snapshot's path in `SNAP`. `--user 0` is needed
        because the snapshot is root's, mode 0600.

        ```sh title="On the port49d server, in the Compose folder"
        export SNAP=/path/to/etcd-<date>.db
        docker compose stop etcd-1 etcd-2 etcd-3
        for n in 1 2 3; do
          docker compose run -T --rm --no-deps --user 0 -v "$SNAP:/snap.db:ro" --entrypoint etcdutl etcd-$n \
            snapshot restore /snap.db --data-dir /var/lib/etcd/restored \
            --name etcd-$n --initial-advertise-peer-urls https://etcd-$n:2380 \
            --initial-cluster etcd-1=https://etcd-1:2380,etcd-2=https://etcd-2:2380,etcd-3=https://etcd-3:2380 \
            --initial-cluster-token port49-compose-restored \
            --bump-revision 1000000000 --mark-compacted
        done
        ```

        The etcd image has no shell, so move the data with the `setup` service's image, which mounts the three volumes:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose run -T --rm --no-deps --entrypoint sh setup -c '
          set -e
          for n in 1 2 3; do cd /vol/etcd-$n-data
            mkdir before-restore && mv member before-restore/
            mv restored/member . && rmdir restored
            chown -R 65532:65532 .
          done'
        docker compose start etcd-1 etcd-2 etcd-3
        ```

        If `mkdir before-restore` fails, an earlier try already moved the old data there. Stop, look at what
        `before-restore` and the volume hold, and don't delete `before-restore` until you know which one is the original data.

        **Check:** the three members are healthy, the revision is above 1,000,000,000 and auth is still on (use the etcdctl
        shell of [Make room in a full etcd](../../fix/etcd.md#make-room-containers-helm)). etcd logs one warning, "found
        invalid file under data directory", for `before-restore`. That is expected. When everything works, delete that folder:
        it holds the old tokens and sessions. We tested these steps on a small etcd, without port49d and the broker running on
        the restored store, and we haven't tested etcds on several hosts.

    === "Helm"

        **We haven't tested these steps** for the chart's example etcd. Restore each member's data volume (the StatefulSet's
        claims) with the same `etcdutl` command, from etcd's own image. A Velero restore of the Helm volumes is
        [tested](../../install/velero.md): use it if you have one. The StatefulSets are stopped, so nothing reaches the restored
        store.

    If the store was restored without `--bump-revision` anyway, also restart every port49d only after step
    5's first broker has logged its put-back line. Otherwise two things go wrong:

    - a port49d restarted before then loads the restored marks, so it enforces none of the revocations the
      restore lost;
    - a port49d started after the restore seals below what a port49d that ran across it knows, so its
      logins are denied `store_unavailable` until that process writes at the key.

3.  **Delete the unspent tokens and the judged records,** as etcd's root. Use your store prefix
    ([`stores.session.etcd.prefix`](../../reference/config/port49d.md#stores-session-etcd-prefix), `/port49/` by default):

    === "systemd"

        On one etcd server, with the `ETCDCTL_CACERT`, `ETCDCTL_CERT` and `ETCDCTL_KEY` of etcd's root identity from step 2 of the install set. Point
        `ETCDCTL_ENDPOINTS` at loopback for these three commands only. A `--endpoints` flag beside the variable makes etcdctl stop with an error:

        ```sh title="On an etcd server"
        ETCDCTL_ENDPOINTS=https://127.0.0.1:2379 etcdctl del --prefix /port49/v1/t/
        ETCDCTL_ENDPOINTS=https://127.0.0.1:2379 etcdctl del /port49/v1/meta/judged
        ETCDCTL_ENDPOINTS=https://127.0.0.1:2379 etcdctl del /port49/v1/meta/judged_bundle
        ```

        **Check:** each command printed a number (`0` if the key was already gone), and none an error. Also check the revision. It must be above 1,000,000,000:

        ```sh title="On an etcd server"
        ETCDCTL_ENDPOINTS=https://127.0.0.1:2379 etcdctl endpoint status -w json | grep -o '"revision":[0-9]*'
        ```

        Only then put the client URLs back, one member at a time. In `/etc/etcd/etcd-1.yaml`, set `listen-client-urls` and `advertise-client-urls` to the
        values you wrote down (keep the new `data-dir`), then restart that member, and check it before you go on to the next:

        ```sh title="On an etcd server"
        sudo systemctl restart etcd@etcd-1
        etcdctl endpoint health
        ```

        Use the `ETCDCTL_*` variables of the install step 2 for this check. You should see `is healthy` for the member's usual URL. After the third, `etcdctl endpoint health --cluster` lists all three.

        When port49 works again, delete the old data folder on each server (the `data-dir` you wrote down). It holds the old tokens and sessions.

    === "Containers"

        Open the etcdctl shell of [Make room in a full etcd](../../fix/etcd.md#make-room-containers-helm), which already has
        root's identity and the three members as endpoints, and run:

        ```sh title="On an etcd server"
        etcdctl del --prefix /port49/v1/t/
        etcdctl del /port49/v1/meta/judged
        etcdctl del /port49/v1/meta/judged_bundle
        ```

        **Check:** all three returned.

    === "Helm"

        The one-shot Job `restore-unspent` runs these three deletes from etcd's own image, as etcd's root. Run it from a
        checkout of the release you run. Edit `PREFIX` in the file if your store prefix is not `/port49/`:

        ```sh title="Where you run kubectl and helm"
        kubectl apply -f deploy/helm/port49/examples/velero/restore-unspent.yaml
        kubectl -n port49-etcd wait --for=condition=complete job/restore-unspent --timeout=4m
        kubectl -n port49-etcd logs job/restore-unspent --all-containers
        kubectl -n port49-etcd delete job/restore-unspent
        ```

        **Check:** the `wait` returns. If it times out, read the log: it says why. Don't go on.

4.  **Re-issue the revocations no broker's `marks.json` holds,** while every broker is still stopped. These
    are:

    - those made while every broker was down, since no broker saw them;
    - if no broker's [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir) survived the restore, every revocation made since the snapshot.

    Run [`port49-broker revoke --offline --principal <principal>`](../../reference/commands/port49-broker.md#port49-broker-revoke) on a broker host as the broker's user
    (`sudo -u port49-broker`; as root it refuses and names the line). With containers, run
    `docker compose run --rm --no-deps port49-broker revoke --offline --principal <principal>`. On Helm, run the
    script `deploy/helm/port49/scripts/revoke-offline.sh` from a checkout of the release you run. Pause a GitOps
    controller first, or it scales the brokers back while the command runs. It leaves the brokers at the 0 it finds.

    ```sh title="Where you run kubectl and helm"
    deploy/helm/port49/scripts/revoke-offline.sh port49 port49 -- --principal user:bob@example.com
    deploy/helm/port49/scripts/revoke-offline.sh port49 port49 -- --list
    ```

    The two names are the namespace and the Helm release.

5.  **Check [`broker.policy_file`](../../reference/config/port49d.md#broker-policy_file) on every broker host** before any broker starts. Step 3 deleted
    `meta/judged`, so the reload guard at a broker's start has no judged bundle to check against. The first
    start says `no bundle has been judged on this keyspace; this start is not judged against one` and goes
    on. A policy file the guard would have refused is not caught. Confirm each host holds the policy you
    mean to serve.

    **Start the brokers** (`sudo systemctl start port49-broker`, `docker compose start port49-broker`, or on Helm
    `kubectl -n port49 scale statefulset/port49-broker --replicas=<the number you wrote down>`), **first a broker whose [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir) survived the restore.** The first broker
    puts back only the revocations its own `marks.json` holds that the store lacks, and names them. A broker
    on an empty or new [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir) that runs first puts back none of the revocations made since the snapshot:
    its line says `had no marks.json at this start`. If no broker's `state_dir` survived, step 4 had to
    re-issue them all.

    The first broker also applies every mark to the restored contexts and purges the unspent tokens.
    **Check:** a broker's [log](../../fix/index.md#read-the-log) says `every unspent token is purged`. If none did, delete the restored tokens
    again as root (step 3). Then start any port49d you stopped.

6.  **Lift again,** with [`port49 revoke --lift`](../../reference/commands/port49.md#port49-revoke), any revocation that was lifted since the snapshot and that
    the put-back line named.

7.  **Run [`port49 directory forget`](../../reference/commands/port49.md#port49-directory-forget) again** for every principal you forgot since the snapshot: a restore
    brings the old link to its directory entry back
    ([Someone's directory entry was re-created](../people/recreated-directory-entry.md)).

8.  If a replay fails `token_not_found` with the log line
    `etcd: superseded record "<prefix>v1/meta/superseded_all" does not decode`, delete that one key as
    etcd's root (`etcdctl del <prefix>v1/meta/superseded_all`). The next purge writes it again. That is
    availability, never an admission.

A restored snapshot also brings back every context it held. One that a revocation by principal or certificate
ended is denied again at once by the marks. One that a self or key revocation ended has no mark and is
live again until its idle TTL: revoke it again.

The lines and metrics a restore leaves, and what to do about each, are in
[Log lines](../../fix/log-lines.md#the-session-store-was-restored-from-a-snapshot).

## Restore the enrollment store {#restore-the-enrollment-store}

Only for directory password sign-in. Use this when people's second factors are lost and you have an export from [`port49-broker export-enrollments`](../../reference/commands/port49-broker.md#port49-broker-export-enrollments).

1. Import it, as an admin with a key press, on your workstation:

    ```sh title="On your workstation"
    port49 directory import < enrollments-<date>.json
    ```

    [`port49 directory import`](../../reference/commands/port49.md#port49-directory-import) refuses when the store holds a second factor enrolled or reset after the export was taken, because it would undo it.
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
