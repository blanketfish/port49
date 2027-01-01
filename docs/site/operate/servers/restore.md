---
title: Restore from a backup
description: The steps to restore etcd from a snapshot without letting a revoked person back in.
---

# Restore from a backup

Put etcd back from a snapshot. If you skip a step, people you [revoked](../people/revoke.md) can get back in, and old tokens work again.

!!! danger "Do the steps in order, and stop when a check fails"
    Steps 1 to 4 keep port49 away from the restored etcd, which doesn't know your last revocations.

Until step 5 nobody can log in through port49. Devices use their local login, so have the [break-glass](../../troubleshoot/break-glass.md) passwords at hand.

## What you need

- **The snapshot,** the newest from before the damage ([where each install keeps it](../../install/backups.md)). Copy it out of the backup folder first, to `/root/` for
  example, because the backup job deletes files after 14 days.
- **The [encryption keys](../keys/encryption-key.md#backups-and-exports-need-every-key-that-sealed-their-records)** from the time of the snapshot.
- **etcd's `root` certificate and key.**
- **With systemd, member certificates that carry `127.0.0.1`.** On **every etcd server**, this must print `IP Address:127.0.0.1`. If it doesn't,
  [renew that certificate](../keys/etcd-certificates.md#renew) first:

    ```sh title="On an etcd server"
    sudo openssl x509 -in /etc/etcd/pki/etcd-1.pem -noout -ext subjectAltName
    ```

If your backup is from Velero, use [its own steps](https://github.com/blanketfish/port49/blob/main/deploy/helm/port49/examples/velero/README.md#restore) instead.

## 1. Stop port49

=== "systemd"

    On **every port49d and broker server**:

    ```sh title="On the port49d and broker servers"
    sudo systemctl stop port49-broker port49d
    ```

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose stop port49-broker port49d
    ```

=== "Helm"

    First suspend every GitOps controller that manages `port49` or `port49-etcd`. Otherwise it starts the brokers again too early, and a revoked person can
    get in. **Where you run kubectl and helm**, use the line for your tool (we haven't tested them), and first write down Argo CD's sync policy:

    ```sh title="Where you run kubectl and helm"
    argocd app set <app> --sync-policy none
    flux suspend helmrelease <name> -n <namespace>
    ```

    **Must the policy or the encryption key change?** Do it now: a `helm upgrade` later would start every pod at once.

    - Check the policy in `values.yaml`.
    - If you changed the encryption key after this snapshot, put the old key back in the Secret `port49-encryption`, and name it as
      [`encryption.previous`](../keys/encryption-key.md#step-2-swap-the-two). If the old key leaked, [leave it out](#old-key-leaked).

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
    ```

    Don't run `helm upgrade` again until step 6. If you turned on `autoscaling`, delete the HorizontalPodAutoscaler. Write down how many of each you run, which the first command shows, and stop both:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get statefulset port49-broker port49-port49d
    kubectl -n port49 scale statefulset/port49-broker statefulset/port49-port49d --replicas=0
    ```

## 2. Restore etcd

Every member gets the same snapshot. Finish each step on all three before the next.

Keep `--bump-revision` and `--mark-compacted`: they let port49 tell old tokens from new ones ([why](../../agents/restores.md#the-revision-bump-and-the-5-minute-band)).

=== "systemd"

    The examples are for `etcd-1`. On the other servers use that member's name and address.

    1. Copy the snapshot to `/root/` on all three servers, and on **every etcd server**, stop each member:

        ```sh title="On an etcd server"
        sudo systemctl stop etcd@etcd-1
        ```

    2. Restore into a new folder. Take the `initial-` values from `/etc/etcd/etcd-1.yaml`:

        ```sh title="On an etcd server"
        sudo /usr/local/bin/etcdutl snapshot restore /root/etcd-<time>.db \
          --name etcd-1 \
          --initial-cluster etcd-1=https://etcd-1.example.com:2380,etcd-2=https://etcd-2.example.com:2380,etcd-3=https://etcd-3.example.com:2380 \
          --initial-advertise-peer-urls https://etcd-1.example.com:2380 \
          --initial-cluster-token port49 \
          --data-dir /var/lib/etcd/etcd-1.restored \
          --bump-revision 1000000000 --mark-compacted
        sudo chown -R etcd:etcd /var/lib/etcd/etcd-1.restored
        ```

    3. In `/etc/etcd/etcd-1.yaml`, write down the old values of these three settings, then change them. Only this server can then reach the member:

        ```text title="/etc/etcd/etcd-1.yaml"
        data-dir: /var/lib/etcd/etcd-1.restored
        listen-client-urls: https://127.0.0.1:2379
        advertise-client-urls: https://127.0.0.1:2379
        ```

    4. Start all three, one right after the other: `sudo systemctl start etcd@etcd-1`.

    5. Check each one, as etcd's root, with the `ETCDCTL_CACERT`, `ETCDCTL_CERT` and `ETCDCTL_KEY` of
       [the install](../../install/systemd.md#2-set-up-etcd):

        ```sh title="On an etcd server"
        export ETCDCTL_ENDPOINTS=https://127.0.0.1:2379
        etcdctl endpoint health
        etcdctl endpoint status -w json | grep -o '"revision":[0-9]*'
        ```

=== "Containers"

    1. In **the Compose folder**, restore each member into a new folder in its volume:

        ```sh title="On the port49d server, in the Compose folder"
        export SNAP=/root/etcd-<time>.db
        if sudo test -f "$SNAP"; then
          docker compose stop etcd-1 etcd-2 etcd-3 &&
          docker compose run -T --rm --no-deps --entrypoint sh setup -c 'rm -rf /vol/etcd-[123]-data/restored' &&
          for n in 1 2 3; do
            docker compose run -T --rm --no-deps --user 0 -v "$SNAP:/snap.db:ro" --entrypoint etcdutl etcd-$n \
              snapshot restore /snap.db --data-dir /var/lib/etcd/restored \
              --name etcd-$n --initial-advertise-peer-urls https://etcd-$n:2380 \
              --initial-cluster etcd-1=https://etcd-1:2380,etcd-2=https://etcd-2:2380,etcd-3=https://etcd-3:2380 \
              --initial-cluster-token port49-compose-restored \
              --bump-revision 1000000000 --mark-compacted || break
          done
        else
          echo "There is no file $SNAP. Nothing was changed."
        fi
        ```

    2. Move the old data aside and the restored data in, then start etcd:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose run -T --rm --no-deps --entrypoint sh setup -c '
          for n in 1 2 3; do cd /vol/etcd-$n-data || exit 1
            [ ! -e before-restore ] || { echo "etcd-$n: before-restore is there already, from an earlier restore. Nothing was moved."; exit 1; }
            [ -f restored/member/snap/db ] || { echo "etcd-$n has no restored data. Nothing was moved."; exit 1; }
          done
          set -e
          for n in 1 2 3; do cd /vol/etcd-$n-data
            mkdir before-restore
            mv member before-restore/
            mv restored/member .
            rmdir restored
            chown -R 65532:65532 .
          done' && docker compose start etcd-1 etcd-2 etcd-3
        ```

        **If it says `Nothing was moved`,** etcd's data is as it was. With `no restored data`, do step 1 again and read its error. To go back
        instead, start etcd if it is stopped: `docker compose start etcd-1 etcd-2 etcd-3`.

        **To restore once more,** from another snapshot for example, first keep the data from before under another name. Then do both steps again:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose run -T --rm --no-deps --entrypoint sh setup -c '
          for n in 1 2 3; do cd /vol/etcd-$n-data && mv before-restore "before-restore-$(date +%Y%m%dT%H%M%S)"; done'
        ```

    3. Open the [etcdctl shell](../../troubleshoot/etcd.md#make-room-containers-helm), and check:

        ```sh title="On the port49d server, in the Compose folder"
        etcdctl endpoint health
        etcdctl endpoint status -w json | grep -o '"revision":[0-9]*'
        ```

=== "Helm"

    We have no tested commands for this. Scale `statefulset/etcd` in `port49-etcd` to 0, run
    the `etcdutl` command of the systemd tab against each member's data volume from a pod with etcd's image, and scale it back to 3.

**Check:** every member `is healthy`, and every revision is above 1,000,000,000. A revision of 1 means that etcd is empty. Don't go on.

## 3. Delete the old tokens

Tokens used since the snapshot are unused again in it. Delete them and key-use records before port49 starts. If you changed
[`prefix`](../../reference/config/port49d.md#stores-session-etcd-prefix), use yours in place of `/port49/`.

=== "systemd"

    On **one etcd server**, in the same shell:

    ```sh title="On an etcd server"
    etcdctl del --prefix /port49/v1/t/
    etcdctl del --prefix /port49/v1/ku/d/
    etcdctl del /port49/v1/meta/judged
    etcdctl del /port49/v1/meta/judged_bundle
    ```

    **Check:** each printed a number (0 is fine), and none an error. Only then put the old `listen-client-urls` and `advertise-client-urls` back, and keep the
    new `data-dir`. Do one member at a time, and check it before the next:

    ```sh title="On an etcd server"
    sudo systemctl restart etcd@etcd-1
    ETCDCTL_ENDPOINTS=https://etcd-1.example.com:2379 etcdctl endpoint health
    ```

=== "Containers"

    In **the Compose folder**, go on in the same etcdctl shell:

    ```sh title="On the port49d server, in the Compose folder"
    etcdctl del --prefix /port49/v1/t/
    etcdctl del --prefix /port49/v1/ku/d/
    etcdctl del /port49/v1/meta/judged
    etcdctl del /port49/v1/meta/judged_bundle
    ```

    **Check:** each printed a number (0 is fine), and none an error.

=== "Helm"

    A Job does it. **Where you run kubectl and helm**, in the `port49` folder, run:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49-etcd delete job restore-unspent --ignore-not-found
    kubectl apply -f deploy/helm/port49/examples/velero/restore-unspent.yaml
    kubectl -n port49-etcd wait --for=condition=complete job/restore-unspent --timeout=4m
    kubectl -n port49-etcd logs job/restore-unspent --all-containers
    ```

    **Check:** `condition met`. `timed out waiting for the condition`? Run the last line by itself: the log says why.

## 4. Revoke again

Each broker keeps its own list of revocations in its [`state_dir`](../../reference/config/port49d.md#broker-state_dir), and puts missing ones back when it starts. It can't know
those that were made while every broker was down. If you lost every broker's `state_dir`, it knows none.

1. List who was revoked, reset or enrolled since the snapshot, from the brokers' log in your log system or on each server. A revocation made with every broker
   down is only in its own output.

    On **the broker server**:

    ```sh title="On the broker server"
    sudo journalctl -u port49-broker -o cat --since "<time of the snapshot>" |
      jq -R -c 'fromjson? | select(.event=="revoke" or .event=="reset_second_factor" or .event=="enroll") |
        {ts, event, verdict, reason, principal, revocation, reset_second_factor}'
    ```

    With containers, read `docker compose logs --no-log-prefix port49-broker` instead. `revocation_undone` means that access was given back.

2. Revoke each one that the brokers can't know, while they are all still stopped. For a certificate, use `--cert-issuer` and
   `--cert-serial`. The command is [`port49-broker revoke`](../../reference/commands/port49-broker.md#port49-broker-revoke):

    === "systemd"

        On **the broker server**:

        ```sh title="On the broker server"
        sudo -u port49-broker port49-broker revoke --offline --principal user:bob@example.com
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the broker server, in the Compose folder"
        docker compose run --rm --no-deps port49-broker revoke --offline --principal user:bob@example.com
        ```

    === "Helm"

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        deploy/helm/port49/scripts/revoke-offline.sh port49 port49 -- --principal user:bob@example.com
        ```

## 5. Start port49

1. Check the policy file ([`policy_file`](../../reference/config/port49d.md#policy_file)) **on every broker host** before any broker starts. At this one start, port49
   doesn't compare it with the last one, and logs `no bundle has been judged on this keyspace`.
2. **If you changed the encryption key after this snapshot,** with Helm you did this in step 1. With systemd and containers, put the old key's file back and name it as
   [`encryption.previous`](../../reference/config/port49d.md#encryption-previous), on every port49d and broker, before you start anything. `current` stays the new key. Without
   it, password sign-ins are refused with `enrollment_store_lost`. Later, take `previous` out again as in [step 3 of the rotation](../keys/encryption-key.md#before-step-3). With containers,
   `docker compose run --rm setup` puts the file back if `local/secrets/` still has it. Otherwise use the
   [copy you saved](../keys/encryption-key.md#put-back).

    <span id="old-key-leaked"></span>**Did the old key leak?** Leave it out, and let everyone enroll again once a broker runs:
    [`port49 directory reset-second-factor --all`](../../reference/commands/port49.md#port49-directory-reset-second-factor).
3. **If you rotated the issuing CA after this snapshot,** [make etcd forget the old one](#issuing-ca-changed) when a broker asks for it.
4. Start **one** broker, one that still has its `state_dir`.

    === "systemd"

        On **the broker server**:

        ```sh title="On the broker server"
        sudo systemctl start port49-broker
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the broker server, in the Compose folder"
        docker compose start port49-broker
        ```

    === "Helm"

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 scale statefulset/port49-broker --replicas=1
        ```

5. **Check** its [log](../../troubleshoot/index.md#read-the-log). It must say `every unspent token is purged`, and it names each revocation it put back. If nothing changed in etcd since
   the snapshot, it doesn't say so: then the numbers that step 3 printed are enough. Otherwise stop the broker and do [step 3](#3-delete-the-old-tokens) again. If it says
   `had no marks.json at this start`, its list was empty: stop it, and revoke everything on your list from step 4.
6. **[Reset the second factor](../people/reset-second-factor.md) again** of each person on your list who was reset: their old one works again. Who enrolled since
   enrolls again at once. At `enrollment_closed`, reset them too.
7. Start the other brokers, then every port49d, never port49d first: it lets in people revoked after the snapshot until a broker puts them back. With Helm, scale
   to the numbers you noted.
8. [Check that everything is healthy](../check-health.md).

### If you rotated the issuing CA after the snapshot {#issuing-ca-changed}

The snapshot remembers the old CA, so a broker refuses to start and names two fingerprints: `is not the one the store records`. Make etcd forget the old CA. Its certificates then
stop working, and people sign in again. **If the old CA leaked, or you aren't sure,** put back nothing of it, neither key nor certificate.

1. Stop the broker again: it keeps restarting by itself. Keep every broker stopped, and check that all have the CA you want: the same `issuing-ca.pem`, or with Helm the Secret
   `port49-issuing-ca`.
2. On one broker, run [`port49-broker forget-issuing-ca`](../../reference/commands/port49-broker.md#port49-broker-forget-issuing-ca) once, with the `sha256:` value that the message says the store
   records:

    === "systemd"

        On **the broker server**:

        ```sh title="On the broker server"
        sudo systemctl stop port49-broker
        sudo -u port49-broker port49-broker forget-issuing-ca --current sha256:<the value from the message>
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the broker server, in the Compose folder"
        docker compose stop port49-broker
        docker compose run --rm --no-deps port49-broker forget-issuing-ca --current sha256:<the value from the message>
        ```

    === "Helm"

        **Where you run kubectl and helm**, this script stops the brokers, runs the command and starts them again:

        ```sh title="Where you run kubectl and helm"
        deploy/helm/port49/scripts/forget-issuing-ca.sh port49 port49 --current sha256:<the value from the message>
        ```

3. Go on with the start.

## 6. Bring back what changed since the snapshot

- **Access you had given back:** if the broker put an old revocation back, undo it again with
  [`port49 revoke --undo`](../../reference/commands/port49.md#port49-revoke).
- **Single sessions you had ended,** with `--device`, `--mine` or a logout: they are open again. End them again.
- **Re-created directory entries:** run [`port49 directory forget`](../../reference/commands/port49.md#port49-directory-forget) again for each.
- **Helm:** resume the GitOps controller. Without one, a `helm upgrade` brings back a deleted autoscaler.
- **The old data:** when all is well, delete the old `data-dir` on each etcd server, or `before-restore` in each volume, and your copy of the snapshot.

If people get `token_not_found` and the log names `superseded_all`, see [what a restore does](../../agents/restores.md#superseded-all).

We ran the container steps on a test stack, and the systemd tab's etcd commands only in plain containers. We haven't run the
Helm steps for a changed policy or encryption key.

## Restore the enrollment store {#restore-the-enrollment-store}

Use this only if people sign in with a directory password, their second factors are lost, and you have an export from
[`port49-broker export-enrollments`](../../reference/commands/port49-broker.md#port49-broker-export-enrollments).

On **your computer**:

```sh title="On your computer"
port49 directory import-enrollments < enrollments-<date>.json
```

[`port49 directory import-enrollments`](../../reference/commands/port49.md#port49-directory-import-enrollments) needs admin rights and your security key. It refuses if someone enrolled or was reset after the
export. `--replace` imports anyway: those changes are lost, and an authenticator you had reset works again.

If it lacks the export's encryption key, the message names it. Set that key as `encryption.previous`.

!!! warning "Unmeasured"
    We haven't tested an import with enrolled people.
