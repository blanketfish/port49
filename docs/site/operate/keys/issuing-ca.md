---
title: Rotate the issuing CA
description: Replace the certificate authority inside the broker, with an overlap so that people stay signed in.
---

# Rotate the issuing CA {#the-issuing-ca}

Replace the CA that the broker signs people's certificates with. Nobody has to sign in again. You have one only if people sign in with OIDC or a
directory password. The CA lasts five years, and [an alert](../../reference/alerts.md#port49_issuing_ca_expiring) warns 90 days before it ends.

With systemd and containers the CA is two files in each broker's [state directory](../../reference/config/port49d.md#broker-state_dir),
`issuing-ca.pem` and `issuing-ca.key`. With Helm it is the Secret
`port49-issuing-ca`. Every broker must have the same CA, or it doesn't start.

!!! danger "If a broker lost its CA, don't rotate, and never run `init-issuing-ca` again"
    Copy both files from another broker or a backup, unless that CA leaked: never put a leaked one back. A second `init-issuing-ca` makes a different CA.
    [`forget-issuing-ca`](../../reference/commands/port49-broker.md#port49-broker-forget-issuing-ca) is right once every broker holds the CA you want: every certificate of the recorded CA then
    ends. With Helm, see [If the CA is lost](#if-the-ca-is-lost).

## Rotate it {#rotate-issuing-ca}

You make the new CA on one broker, let every broker trust it, and then switch. With systemd and containers run
[`port49-broker rotate-issuing-ca`](../../reference/commands/port49-broker.md#port49-broker-rotate-issuing-ca) twice **on the same broker**. **The second run switches.** If you
aren't sure that the first one worked, look for `issuing-ca-next.pem` in the state directory before you run it again. Restart brokers one at a time, with etcd up.

=== "systemd"

    1. On **the broker server**, make the new CA. Copy its certificate, not its key, to every other broker server:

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

    1. In **the Compose folder**, make the new CA, and let the broker trust it:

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

    [`port49d key issuing-ca`](../../reference/commands/port49d.md#port49d-key-issuing-ca) has three steps. Each block changes the Secret and restarts the brokers. If a block stops
    halfway, run it again: a step that is done says so, changes nothing, and the restart still comes.

    === "Kubernetes Secret"

        1. [`stage`](../../reference/commands/port49d.md#port49d-key-issuing-ca-stage) adds the new CA. Every broker then trusts it, and signs with the old one.
           Each logs `trusting the staged next CA too`. Go on only when all do. Run every block **where you run kubectl and helm**:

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

        The command refuses a Secret that External Secrets fills: [rotate in your secrets manager](../../install/secret-managers.md#rotate-the-issuing-ca).

"A day" covers the longest [`certificate_lifetime`](../../reference/config/port49d.md#broker-identity-issuance-certificate_lifetime), 24 hours. People still
hold certificates from the old CA until then.

## Check it

Every broker logs `issuing as ... (sha256:...)` at its start, with the same new fingerprint on each. For `issuance: this broker's issuing CA (...)`, see the page for [systemd](../../troubleshoot/wont-start-systemd.md#the-broker-refuses-its-issuing-ca),
[containers](../../troubleshoot/wont-start-containers.md#the-broker-refuses-its-issuing-ca) or [Helm](../../troubleshoot/wont-start-helm.md#the-broker-refuses-its-issuing-ca).

## If the CA's key leaked, or the CA has expired {#leaked}

A leaked key makes a certificate in anyone's name. First close the access that leaked it, or the new CA leaks too.
A staged key leaked with it: remove both staged files, then stage again:

| Install | Remove the staged files |
|---|---|
| Helm | `kubectl -n port49 patch secret port49-issuing-ca --type=json -p '[{"op":"remove","path":"/data/issuing-ca-next.pem"},{"op":"remove","path":"/data/issuing-ca-next.key"}]'` |
| External Secrets | write the secret again without those two fields |
| systemd | On every broker server: `sudo rm -f /var/lib/port49-broker/issuing-ca-next.pem /var/lib/port49-broker/issuing-ca-next.key` |
| Containers | On the broker server: `docker run --rm -v port49_broker-state:/a alpine:3.22 rm -f /a/issuing-ca-next.pem /a/issuing-ca-next.key` |

Then do the same steps without the day's wait: once every broker has restarted with the new CA, remove the old one (`issuing-ca-previous.pem`, or `finish`
with Helm) and restart. Not sooner. Everyone signs in again. Close open device sessions you don't recognise.

An expired CA starts and logs `expired`. Nobody signs in with OIDC or a password until the switch is done.

## If the CA is lost {#if-the-ca-is-lost}

With Helm, put the Secret `port49-issuing-ca` back from your secrets manager or a backup: pods that wait for it start by themselves. Don't, if that CA
leaked or you aren't sure, or when no copy exists: [`new`](../../reference/commands/port49d.md#port49d-key-issuing-ca-new) makes another, and the script makes the store
forget the old one. Every certificate of the old CA stops working. **Where you run kubectl and helm**:

```sh title="Where you run kubectl and helm"
kubectl -n port49 delete secret port49-issuing-ca --ignore-not-found &&
    port49d key issuing-ca new | kubectl -n port49 create -f - &&
    deploy/helm/port49/scripts/forget-issuing-ca.sh port49 port49 --current sha256:<the old fingerprint, from a broker's log>
```

With [External Secrets](../../install/secret-managers.md), put the new CA into the manager instead (`vault kv put` with `-cas=<current version>`), then run the script.

