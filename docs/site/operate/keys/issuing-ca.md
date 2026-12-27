---
title: Rotate the issuing CA
description: Replace the certificate authority inside the broker, with an overlap so that people stay signed in.
---

# Rotate the issuing CA {#the-issuing-ca}

Replace the CA that the broker signs people's certificates with. Nobody has to sign in again. You have one only if people sign in with OIDC or a
directory password. The CA lasts five years, and [an alert](../../reference/alerts.md#port49_issuing_ca_expiring) warns 90 days before it ends.

The CA is two files in each broker's [state directory](../../reference/config/port49d.md#broker-state_dir), `issuing-ca.pem` and
`issuing-ca.key`. Every broker must have the same two, or it doesn't start.

!!! danger "If a broker lost its CA, don't rotate, and never run `init-issuer` again"
    Copy both files from another broker or a backup. A second `init-issuer` makes a different CA.
    [`port49-broker forget-issuer`](../../reference/commands/port49-broker.md#port49-broker-forget-issuer) is only for when every broker lost
    it and no copy exists: then every certificate ends, and everyone signs in again.

## Rotate it {#rotate-issuer}

You make the new CA on one broker, let every broker trust it, and then switch. The command is
[`port49-broker rotate-issuer`](../../reference/commands/port49-broker.md#port49-broker-rotate-issuer), run twice **on the same broker**.
**The second run switches.** If you aren't sure that the first one worked, look for `issuing-ca-next.pem` in the state directory before you run it again. Restart brokers one
at a time, and check that etcd is up first: a broker waits for it at the start.

=== "systemd"

    1. On **the broker server**, make the new CA. Copy its certificate, not its key, to every other broker server:

        ```sh title="On the broker server"
        sudo -u port49-broker port49-broker rotate-issuer
        sudo cat /var/lib/port49-broker/issuing-ca-next.pem | ssh host 'cat > issuing-ca-next.pem'
        ssh -t host 'sudo install -o port49-broker -g port49-broker -m 0600 issuing-ca-next.pem /var/lib/port49-broker/'
        ```

    2. Restart every broker, this one too: `sudo systemctl restart port49-broker`. Each logs `trusting the staged next CA too`. Go on only when all do.
    3. Switch to the new CA, and copy three files to every other broker server:

        ```sh title="On the broker server"
        sudo -u port49-broker port49-broker rotate-issuer
        for f in issuing-ca-previous.pem issuing-ca.key issuing-ca.pem; do
          sudo cat /var/lib/port49-broker/$f | ssh host "umask 077; cat > $f"
        done
        ssh -t host 'sudo install -o port49-broker -g port49-broker -m 0600 issuing-ca-previous.pem issuing-ca.key issuing-ca.pem /var/lib/port49-broker/ &&
          sudo rm -f /var/lib/port49-broker/issuing-ca-next.pem && shred -u issuing-ca*'
        ```

    4. When every server has the files, restart every broker again.
    5. A day later, remove the old CA on every broker server, and restart each:

        ```sh title="On the broker server"
        sudo rm /var/lib/port49-broker/issuing-ca-previous.pem
        ```

=== "Containers"

    The stack has one broker, so there is nothing to copy.

    1. In **the Compose folder**, make the new CA, and let the broker trust it:

        ```sh title="On the broker server, in the Compose folder"
        docker compose exec port49-broker port49-broker rotate-issuer
        docker compose restart port49-broker
        ```

    2. Switch to it:

        ```sh title="On the broker server, in the Compose folder"
        docker compose exec port49-broker port49-broker rotate-issuer
        docker compose restart port49-broker
        ```

    3. A day later, remove the old CA:

        ```sh title="On the broker server, in the Compose folder"
        docker run --rm -v port49_broker-state:/a alpine:3.22 rm /a/issuing-ca-previous.pem
        docker compose restart port49-broker
        ```

=== "Helm"

    The broker's image has no shell, so a small pod opens each broker's volume. These commands are for two brokers and the release
    `port49`. **Where you run kubectl and helm**, save this as `volumes.sh`:

    ```sh title="Where you run kubectl and helm"
    set -e
    for n in 0 1; do
      node=$(kubectl -n port49 get pod port49-broker-$n -o jsonpath='{.spec.nodeName}')
      kubectl apply -f - <<EOF
    apiVersion: v1
    kind: Pod
    metadata: {name: issuer-$n, namespace: port49}
    spec:
      nodeName: $node
      restartPolicy: Never
      activeDeadlineSeconds: 900
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: sh
          image: alpine:3.22
          command: [sleep, "900"]
          securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
          volumeMounts: [{name: data, mountPath: /data}]
      volumes: [{name: data, persistentVolumeClaim: {claimName: data-port49-broker-$n}}]
    EOF
    done
    kubectl -n port49 wait --for=condition=Ready pod/issuer-0 pod/issuer-1 --timeout=3m
    ```

    1. Make the new CA. Run this once:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec port49-broker-0 -- port49-broker rotate-issuer --config /etc/port49/config/port49-broker.yaml
        ```

    2. Copy its certificate, not its key, to every other broker (`issuer-1`, and any more you run):

        ```sh title="Where you run kubectl and helm"
        sh volumes.sh &&
        kubectl -n port49 exec issuer-0 -- tar c -C /data/state issuing-ca-next.pem |
          kubectl -n port49 exec -i issuer-1 -- tar x -C /data/state &&
        for n in 0 1; do kubectl -n port49 exec issuer-$n -- sha256sum /data/state/issuing-ca-next.pem; done
        ```

        **You should see** the same sum for each broker. If not, run this block again. Then restart the brokers:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 delete pod issuer-0 issuer-1
        kubectl -n port49 rollout restart statefulset/port49-broker
        kubectl -n port49 rollout status statefulset/port49-broker
        ```

        Each broker logs `trusting the staged next CA too`. Go on only when all do.
    3. Switch to the new CA. Run this once too:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec port49-broker-0 -- port49-broker rotate-issuer --config /etc/port49/config/port49-broker.yaml
        ```

    4. Copy three files:

        ```sh title="Where you run kubectl and helm"
        sh volumes.sh &&
        kubectl -n port49 exec issuer-0 -- tar c -C /data/state issuing-ca-previous.pem issuing-ca.key issuing-ca.pem |
          kubectl -n port49 exec -i issuer-1 -- tar x -C /data/state &&
        kubectl -n port49 exec issuer-1 -- rm -f /data/state/issuing-ca-next.pem &&
        for n in 0 1; do kubectl -n port49 exec issuer-$n -- sha256sum /data/state/issuing-ca.pem; done
        ```

        **You should see** the same sum for each broker. If not, run this block again: a broker without the new files doesn't start. Then restart the brokers:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 delete pod issuer-0 issuer-1
        kubectl -n port49 rollout restart statefulset/port49-broker
        kubectl -n port49 rollout status statefulset/port49-broker
        ```

    5. A day later, run `volumes.sh` again, remove `/data/state/issuing-ca-previous.pem` in both pods the same way, delete the pods and restart
       the brokers.

    We ran the copy commands in plain containers, and haven't tested these steps on a cluster.

"A day" covers the longest [`certificate_lifetime`](../../reference/config/port49d.md#broker-identity-issuance-certificate_lifetime), 24 hours. People still
hold certificates from the old CA until then.

## Check it

Every broker logs `issuing as ... (sha256:...)` at its start, with the same new fingerprint on each. A broker that says it `is behind a promotion` missed the copy
in the switch step. For `issuance: this broker's issuing CA (...)`, see the page for [systemd](../../troubleshoot/wont-start-systemd.md#the-broker-refuses-its-issuing-ca),
[containers](../../troubleshoot/wont-start-containers.md#the-broker-refuses-its-issuing-ca) or [Helm](../../troubleshoot/wont-start-helm.md#the-broker-refuses-its-issuing-ca).

## If the CA's key leaked {#leaked}

Whoever has the CA's private key can make a certificate in anyone's name. Do the steps without the day's wait: once every broker has restarted with the new CA,
remove `issuing-ca-previous.pem` on each and restart it. Don't remove it sooner, or a broker won't start. Everyone has to sign in again. Sessions that are already open on devices go on: close the ones you don't recognise there.

## If the CA has already expired

Do the same steps. Nobody can sign in with OIDC or a directory password until the switch is done. The brokers do start with the expired CA, and
log that it has `expired`.

You don't have to wait a day before the last step. Once every broker has restarted with the new CA, remove `issuing-ca-previous.pem` on each and
restart it. Don't remove it sooner, or a broker won't start.
