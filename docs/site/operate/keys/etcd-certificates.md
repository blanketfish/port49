---
title: "etcd's certificates"
description: Renew the certificates that etcd, port49d and the broker use between them, and replace the CA that signs them, without losing etcd.
---

# etcd's certificates

Renew the certificates for port49's etcd, or replace the CA that signs them. Made with our
[example](../../install/index.md#the-certificates), the certificates last a year and the CA ten.

!!! warning "Nothing warns you about `root`"
    Alerts warn before a member's certificate ends ([30 days](../../reference/alerts.md#port49_store_member_cert_expiring)) and before the CA's
    ([90 days](../../reference/alerts.md#port49_store_ca_cert_expiring)). port49 can't see `root`'s: when it ends, the
    [etcd backups](../../install/backups.md) fail, and that failure raises an alert. Put its date in your calendar.

## If it leaked {#leaked}

1. **Close the access that leaked it,** or the new one leaks too.
2. **Shut the old one out:** [replace the CA](#replace-the-ca), all three steps without a pause, also if only one certificate leaked. A renewal doesn't help: etcd
   accepts the old certificate until it ends.
3. **Look at the revocations.** Someone may have changed them. Compare [`port49 revoke --list`](../../reference/commands/port49.md#port49-revoke) with your own records.
   [Reset the second factor](../people/reset-second-factor.md) of everyone you had reset.

## See when they end

=== "systemd"

    On **an etcd server**:

    ```sh title="On an etcd server"
    for f in /etc/etcd/pki/*.pem; do case $f in *-key.pem) ;; *) echo "$f $(openssl x509 -in "$f" -noout -enddate)";; esac; done
    ```

    `root`'s certificate is where the backup job reads it. Look at `/etc/port49/etcd/*.pem` on the port49d and broker servers the same way, as root.

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    for f in local/etcd/*.pem; do case $f in *-key.pem) ;; *) echo "$f $(openssl x509 -in "$f" -noout -enddate)";; esac; done
    ```

=== "Helm"

    **Where you run kubectl and helm**:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49-etcd get secret etcd-tls -o jsonpath='{.data.etcd-0\.crt}' | base64 -d | openssl x509 -noout -enddate
    ```

    Do the same for `etcd-1.crt` and `etcd-2.crt`, and for `tls.crt` in the Secrets `port49-etcd-root` (namespace `port49-etcd`),
    `port49-etcd-port49d` and `port49-etcd-broker` (namespace `port49`).

## Renew the certificates {#renew}

Do this a month before they end. The CA stays the same. The same steps bring back certificates that have already ended.

1. On your CA, make each certificate again, with the same names and the commands of
   [the example](../../install/index.md#the-certificates). Give each etcd member `IP:127.0.0.1` too: a [restore](../servers/restore.md) needs it.
2. Put the new files in place of the old ones, each certificate with its key, and with the same owner and mode.

    === "systemd"

        - On each etcd server: `/etc/etcd/pki/etcd-1.pem` and `etcd-1-key.pem` (`etcd-2`, `etcd-3` on the others).
        - On each port49d and broker server, in `/etc/port49/etcd/`: `port49d.pem`, `port49-broker.pem` and their keys.
        - Where the backup job runs: `root`'s certificate and key.

    === "Containers"

        Put them all in `local/etcd/`. Then, in **the Compose folder**, copy them into the volumes:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose up -d
        ```

    === "Helm"

        Put the new files in `~/port49-pki`.

        **With External Secrets,** save port49d's and the broker's in Vault with the same commands as in [the install](../../install/helm.md#3-make-the-secrets), and have the Secrets
        filled now. **Where you run kubectl and helm**, run the last line again until every time is new:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 annotate externalsecret port49-etcd-ca port49-etcd-port49d port49-etcd-broker force-sync="$(date +%s)" --overwrite
        kubectl -n port49 get externalsecret -o custom-columns=NAME:.metadata.name,FILLED:.status.refreshTime
        ```

        **By hand,** make each other Secret again with the command that made it
        ([steps 2, 3 and 5 of the install](../../install/helm.md#2-set-up-etcd)) and `--dry-run=client -o yaml | kubectl apply -f -` at its end. This is also the way for
        etcd's own, `etcd-tls` and `port49-etcd-root`. The backup job has its own `port49-etcd-root` in the namespace `port49`.

3. port49d and the broker take the new certificate within two minutes and keep their open connections. To end the connections made with the old one too, restart both, one at a time:

    === "systemd"

        On **every port49d and broker server**:

        ```sh title="On the port49d and broker servers"
        sudo systemctl restart port49d port49-broker
        ```

        Wait a few seconds, then check:

        ```sh title="On the port49d and broker servers"
        curl 127.0.0.1:9049/readyz && curl 127.0.0.1:9050/readyz
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose restart port49-broker port49d
        ```

        Wait a few seconds, then check:

        ```sh title="On the port49d server, in the Compose folder"
        curl 127.0.0.1:9049/readyz && curl 127.0.0.1:9050/readyz
        ```

    === "Helm"

        Wait two minutes first, so that etcd's pods have the new files.

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 rollout restart statefulset/port49-broker statefulset/port49-port49d
        kubectl -n port49 rollout status statefulset/port49-broker
        kubectl -n port49 rollout status statefulset/port49-port49d
        ```

4. Check that [each store answers](../check-health.md#store-status), and
   [take a backup by hand](../../install/backups.md#1-back-up-etcd). It proves that `root`'s new certificate works.

port49-inventory's certificate comes from the same CA. It reads a new one within a minute, without a restart. Replace its [two files](../../reference/config/port49-inventory.md#tls_cert_file). With External Secrets, save them as `port49/inventory/tls`.
With containers, put them in `local/etcd/` and run `docker compose up -d`, as in step 2. With Helm, make the Secret `port49-inventory-tls` again with
[the command of the install](../../install/devices/netbox-nautobot.md#2-put-the-files-in-place) and `--dry-run=client -o yaml | kubectl apply -f -` at its end.

## Replace the CA {#replace-the-ca}

Do this before the CA ends. port49d and the broker don't start with an expired CA in their file, even beside a valid one.

**Has it ended already?** Then nothing can connect anyway. Put only the new CA and the new certificates in place everywhere, and restart etcd first. We haven't tested this.

On **your CA**, make the new CA. First move `~/port49-pki` to `~/port49-pki-old`. Then run [the script for etcd](../../install/index.md#etcds-certificates) again: it makes the new CA
and every certificate for step 2. The broker's own files stay in the old folder: copy them back. For step 1, join the two CA certificates:

```sh title="On your CA"
cat ~/port49-pki-old/etcd-ca.pem ~/port49-pki/etcd-ca.pem > ~/port49-pki/etcd-ca-both.pem
```

In each step, change one etcd member or server at a time, and check that it is healthy before the next one.

1. **Trust both.** Put the old and the new CA certificate, one after the other, in every file that holds the CA:

    | Where | systemd | Containers | Helm |
    |---|---|---|---|
    | etcd's members | `/etc/etcd/pki/ca.pem` | `local/etcd/ca.pem` | `ca.crt` in the Secret `etcd-tls` |
    | port49d, the broker | `/etc/port49/etcd/ca.pem` | the same file | `ca.crt` in the Secret `port49-etcd-ca` |
    | port49-inventory | its [`client_ca_file`](../../reference/config/port49-inventory.md#client_ca_file) | the same file | the same Secret |
    | the backup job | the file in its `ETCDCTL_CACERT` | the same file | `ca.crt` in each `port49-etcd-root` |
    | NetBox or Nautobot, if it sends [webhooks](../devices/start-a-sync.md#webhook) | the CA file the webhook names | the same | the same |

    Then restart everything, in this order: etcd's members, port49-inventory, the broker, port49d.

    === "systemd"

        `sudo systemctl restart etcd@etcd-1` on an etcd server, then the port49 services as in the section above.

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose up -d
        for s in etcd-1 etcd-2 etcd-3 port49-broker port49d; do docker compose restart $s; sleep 20; done
        ```

        If you run it, restart `port49-inventory` before the broker.

    === "Helm"

        A patch changes `ca.crt` and leaves the rest of each Secret as it is. **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        patch_ca() { kubectl -n $1 create secret generic $2 --dry-run=client -o json --from-file=ca.crt="$HOME/port49-pki/etcd-ca-both.pem" \
          | kubectl -n $1 patch secret $2 --patch-file /dev/stdin; }
        patch_ca port49-etcd etcd-tls; patch_ca port49-etcd port49-etcd-root; patch_ca port49 port49-etcd-root
        patch_ca port49 port49-etcd-ca     # leave this line out with External Secrets
        ```

        **With External Secrets,** a refresh would undo that patch. Save the file in Vault and have the Secret filled, as in step 2 of [Renew](#renew):

        ```sh title="Where you run kubectl and helm"
        vault kv put -mount=secret port49/etcd/ca value=@"$HOME/port49-pki/etcd-ca-both.pem"
        ```

        After two minutes:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49-etcd delete pod etcd-0
        ```

        Wait until [`store-status`](../check-health.md#store-status) says `3/3 members`. Then do the same with `etcd-1`, and then `etcd-2`. Don't use `rollout restart`
        here: the example etcd has no readiness check, so Kubernetes wouldn't wait for each member.

        Then restart port49's own programs, one after the other:

        ```sh title="Where you run kubectl and helm"
        for s in port49-inventory port49-broker port49-port49d; do     # leave out port49-inventory if you don't run it
          kubectl -n port49 rollout restart statefulset/$s && kubectl -n port49 rollout status statefulset/$s
        done
        ```

2. **Renew every certificate,** port49-inventory's too, from the new CA, as in [the section above](#renew).
3. **Take the old CA out** of the files of step 1, and restart everything in the same order. With Helm, step 2 did the first part; with External Secrets, save `etcd-ca.pem` as `port49/etcd/ca` again.

Check it as in the section above. A server that you forgot can't connect, and its log names the certificate.

## After a leak {#leaked-steps}

The leaked key works until every etcd member has restarted in step 3 of [Replace the CA](#replace-the-ca).

With the key of `root`, the broker or the CA, someone may have changed the revocations. Revoke again what is missing in `port49 revoke --list`.

We haven't tested either procedure with External Secrets, or replacing the CA while port49-inventory runs.
