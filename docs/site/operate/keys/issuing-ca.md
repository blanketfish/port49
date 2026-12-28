---
title: Rotate the issuing CA
description: Replace the certificate authority inside the broker, with an overlap so that people stay signed in.
---

# Rotate the issuing CA {#the-issuing-ca}

This page replaces the CA that the broker signs people's certificates with. At the end every broker uses the new CA, and nobody signed in again. You need it only if people sign in with OIDC or a password. The CA lasts five years, and
[an alert](../../reference/alerts.md#port49_issuing_ca_expiring) warns 90 days before it ends.

With systemd and containers the CA is two files in each broker's [state directory](../../reference/config/port49d.md#broker-state_dir),
`issuing-ca.pem` and `issuing-ca.key`. With Helm it is the Secret `port49-issuing-ca`. Every broker must have the same CA, or it doesn't start.

!!! danger "If a broker lost its CA, don't rotate, and never run `init-issuing-ca` again"
    Copy both files from another broker or a backup. A second `init-issuing-ca` makes a different CA.
    [`port49-broker forget-issuing-ca`](../../reference/commands/port49-broker.md#port49-broker-forget-issuing-ca) is only for when every broker lost
    it and no copy exists: then every certificate ends, and everyone signs in again. With Helm, see [If the CA is lost](#if-the-ca-is-lost).

## Rotate it {#rotate-issuing-ca}

You make the new CA on one broker, let every broker trust it, and then switch. With systemd and containers run
[`port49-broker rotate-issuing-ca`](../../reference/commands/port49-broker.md#port49-broker-rotate-issuing-ca) twice **on the same broker**. Restart brokers one
at a time, with etcd up.

=== "systemd"

    1. Make the new CA. Copy its certificate, not its key, to every other broker server:

        ```sh title="On the broker server"
        sudo -u port49-broker port49-broker rotate-issuing-ca
        sudo cat /var/lib/port49-broker/issuing-ca-next.pem | ssh host 'cat > issuing-ca-next.pem'
        ssh -t host 'sudo install -o port49-broker -g port49-broker -m 0600 issuing-ca-next.pem /var/lib/port49-broker/'
        ```

    2. Restart every broker, this one too: `sudo systemctl restart port49-broker`. Each logs `trusting the staged next CA too`. Go on only when all do.
    3. Switch to the new CA, and copy three files to every other broker server:

        ```sh title="On the broker server"
        sudo -u port49-broker port49-broker rotate-issuing-ca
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

    1. Make the new CA, and let the broker trust it:

        ```sh title="On the broker server, in the Compose folder"
        docker compose exec port49-broker port49-broker rotate-issuing-ca
        docker compose restart port49-broker
        ```

    2. Switch to it:

        ```sh title="On the broker server, in the Compose folder"
        docker compose exec port49-broker port49-broker rotate-issuing-ca
        docker compose restart port49-broker
        ```

    3. A day later, remove the old CA:

        ```sh title="On the broker server, in the Compose folder"
        docker run --rm -v port49_broker-state:/a alpine:3.22 rm /a/issuing-ca-previous.pem
        docker compose restart port49-broker
        ```

=== "Helm"

    Three [`port49d key issuing-ca`](../../reference/commands/port49d.md#port49d-key-issuing-ca) steps. Each block changes the Secret, then restarts the brokers, joined by `&&`: a failed step stops what follows.

    === "Kubernetes Secret"

        1. [`stage`](../../reference/commands/port49d.md#port49d-key-issuing-ca-stage) adds the new CA. Every broker then trusts it, and signs with the old one.
           Each logs `trusting the staged next CA too`. Go on only when all do:

            ```sh title="Where you run kubectl and helm"
            kubectl -n port49 get secret port49-issuing-ca -o json | port49d key issuing-ca stage | kubectl replace -f - &&
              kubectl -n port49 rollout restart statefulset/port49-broker &&
              kubectl -n port49 rollout status statefulset/port49-broker
            ```

        2. [`switch`](../../reference/commands/port49d.md#port49d-key-issuing-ca-switch) makes it the CA that signs. The old certificate stays, so sessions go on:

            ```sh title="Where you run kubectl and helm"
            kubectl -n port49 get secret port49-issuing-ca -o json | port49d key issuing-ca switch | kubectl replace -f - &&
              kubectl -n port49 rollout restart statefulset/port49-broker &&
              kubectl -n port49 rollout status statefulset/port49-broker
            ```

        3. A day later, [`finish`](../../reference/commands/port49d.md#port49d-key-issuing-ca-finish) removes the old one:

            ```sh title="Where you run kubectl and helm"
            kubectl -n port49 get secret port49-issuing-ca -o json | port49d key issuing-ca finish | kubectl replace -f - &&
              kubectl -n port49 rollout restart statefulset/port49-broker &&
              kubectl -n port49 rollout status statefulset/port49-broker
            ```

    === "Secrets manager"

        The command refuses a Secret that External Secrets fills. Change the copy in your secrets manager instead: one secret, `port49/issuing-ca`.
        After each step, sync and look:

        ```sh title="Where you run kubectl and helm"
        vault kv get -mount=secret -format=json -field=data port49/issuing-ca | port49d key issuing-ca stage | vault kv put -mount=secret port49/issuing-ca - &&
          kubectl -n port49 annotate externalsecret port49-issuing-ca force-sync="$(date +%s)" --overwrite &&
          kubectl -n port49 describe secret port49-issuing-ca
        ```

        Then restart the brokers as in the other tab, only when `describe` lists the files you expect.

        Use `switch` and `finish` the same way, with `-cas=<the version you read>` on `vault kv put`. After `finish`, destroy the older versions (`vault kv destroy`):
        they hold the old key. We haven't run the `vault` lines against a real Vault.

"A day" covers the longest [`certificate_lifetime`](../../reference/config/port49d.md#broker-identity-issuance-certificate_lifetime), 24 hours.

## Check it

Every broker logs `issuing as ... (sha256:...)` at its start, with the same new fingerprint. For `issuance: this broker's issuing CA (...)`, see the page for [systemd](../../fix/wont-start-systemd.md#the-broker-refuses-its-issuing-ca),
[containers](../../fix/wont-start-containers.md#the-broker-refuses-its-issuing-ca) or [Helm](../../fix/wont-start-helm.md#the-broker-refuses-its-issuing-ca).

## If the CA's key leaked, or the CA has expired {#leaked}

A leaked key makes a certificate in anyone's name. Do the same steps without the day's wait: once every broker has restarted with the
new CA, remove the old one (`issuing-ca-previous.pem` on each broker, or `finish` with Helm) and restart. Not sooner, or a broker won't start.
Everyone signs in again. Close open device sessions you don't recognise.

An expired CA starts and logs `expired`. Nobody signs in with OIDC or a password until the switch is done.

## If the CA is lost {#if-the-ca-is-lost}

With Helm, put the Secret `port49-issuing-ca` back from your secrets manager or a backup: pods that wait for it start by themselves. Only when no copy
exists, [`new`](../../reference/commands/port49d.md#port49d-key-issuing-ca-new) makes another CA, and the script makes the store forget the old one. Every
certificate of the old CA stops working:

```sh title="Where you run kubectl and helm"
kubectl -n port49 delete secret port49-issuing-ca --ignore-not-found &&
    port49d key issuing-ca new | kubectl -n port49 create -f -
deploy/helm/port49/scripts/forget-issuing-ca.sh port49 port49 --current sha256:<the old fingerprint, from a broker's log>
```

With [External Secrets](../../install/secret-managers.md), change the secrets manager's copy instead: it would overwrite this Secret.

