---
title: Replace the broker's HTTPS certificate
description: Give the broker a new certificate for the address people connect to, from the same CA or from another one.
---

# Replace the broker's HTTPS certificate

Give the broker a new certificate before the old one ends. People's computers check it each time they connect. When it ends, everyone's
session ends too, and nobody gets a token for any device.

An [alert](../../reference/alerts.md#port49_broker_tls_certificate_expiring) warns 30 days before.

## If it leaked {#leaked}

1. **Close the access that leaked it,** or the new one leaks too.
2. **Shut the old certificate out.** A new one alone doesn't: whoever has the key can pose as the broker until the old one ends.
   [Revoke it, or move to another CA](#leaked-steps).
3. **Look at who signed in since the leak.** If people sign in with a directory password, have each of them change it.

## With the same CA {#with-the-same-ca}

1. Issue a certificate with the same names, and a new private key.
2. Put both files in place together. The broker takes them within two minutes, with no restart, and keeps the connections that are open. Send it SIGHUP to make it look at once:

    === "systemd"

        On **every broker server**, replace `/etc/port49/broker/broker.pem` and `broker-key.pem`, with the same owner and mode. Then:

        ```sh title="On the broker server"
        sudo -u port49-broker port49-broker check-config && sudo systemctl kill -s HUP port49-broker
        ```

    === "Containers"

        In **the Compose folder**, replace `local/broker/broker.pem` and `broker-key.pem`. Then:

        ```sh title="On the broker server, in the Compose folder"
        docker compose run --rm setup
        docker compose kill -s HUP port49-broker
        ```

    === "Helm"

        **With External Secrets,** save the new files in Vault as in [the install](../../install/helm.md#3-make-the-secrets), and have the Secret filled now.
        **Where you run kubectl and helm**, run the second line again until the time is new:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 annotate externalsecret port49-broker-tls force-sync="$(date +%s)" --overwrite
        kubectl -n port49 get externalsecret port49-broker-tls -o custom-columns=NAME:.metadata.name,FILLED:.status.refreshTime
        ```

        **By hand,** make the Secret
        `port49-broker-tls` again with the command of the install and `--dry-run=client -o yaml | kubectl apply -f -` at its end. Keep every entry it had.

        Kubernetes hands the new Secret to the pods within about two minutes, and each broker takes it within one more. Don't restart the brokers.

3. Wait for the broker to take it (with Helm, up to three minutes). Then, on **your computer**, check that the broker shows the new one. `Could not find certificate` or the old date means that it isn't taken yet: try again. If the broker's log says `can't be read again` or `is not used`, it names why, and the old certificate stays in use. Correct the files before the next restart: the broker doesn't start with them. With several brokers, put
   each server's own name in `-connect`.

    ```sh title="On your computer"
    openssl s_client -connect broker.example.com:8443 </dev/null 2>/dev/null | openssl x509 -noout -enddate
    ```

[`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config) finds a missing file or a wrong mode. It doesn't read the private key, so it can't tell you that the key
belongs to another certificate. The broker's log does, within two minutes.

## From another CA {#another-ca}

People's computers know only the old CA. Teach them the new one first, or everyone's session ends and nobody can come back.

1. Put the old and the new CA certificate, one after the other, in a file `broker-ca-bundle.pem`. Name it in
   [`broker.tls_ca_bundle_file`](../../reference/config/port49d.md#broker-tls_ca_bundle_file), and restart the brokers.

    === "systemd"

        On **every broker server**, save the file as `/etc/port49/broker/broker-ca-bundle.pem`, mode 0644. Then:

        ```yaml title="/etc/port49/port49-broker.yaml"
        broker:
          tls_ca_bundle_file: /etc/port49/broker/broker-ca-bundle.pem
        ```

        ```sh title="On the broker server"
        sudo -u port49-broker port49-broker check-config && sudo systemctl restart port49-broker
        ```

    === "Containers"

        In **the Compose folder**, save the file as `local/broker/broker-ca-bundle.pem`, and name it in the config:

        ```yaml title="config/port49-broker.yaml"
        broker:
          tls_ca_bundle_file: /etc/port49/broker/broker-ca-bundle.pem
        ```

        `setup` doesn't copy this file, so the second command does. It has to be there before the restart:

        ```sh title="On the broker server, in the Compose folder"
        docker compose run --rm setup &&
          docker compose run --rm --no-deps --entrypoint sh setup -c \
            'install -m 0644 /src/local/broker/broker-ca-bundle.pem /vol/broker-etc/broker/' &&
          docker compose run --rm --no-deps port49-broker check-config &&
          docker compose restart port49-broker
        ```

    === "Helm"

        Save the file as `~/port49-pki/broker-ca-bundle.pem`, and put it in the Secret `port49-broker-tls`.

        **With External Secrets,** save it in Vault. **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        vault kv put -mount=secret port49/broker/ca-bundle value=@"$HOME/port49-pki/broker-ca-bundle.pem"
        ```

        Then add an entry to the ExternalSecret `port49-broker-tls`:

        ```yaml title="external-secret-install.yaml"
            - secretKey: broker-ca-bundle.pem
              remoteRef: {key: port49/broker/ca-bundle, property: value}
        ```

        Apply the file you edited at install. An entry that is missing in it is removed from the Secret, and a broker that needs it doesn't start again. Run the second line again until it lists
        `broker-ca-bundle.pem`:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 apply -f external-secret-install.yaml
        kubectl -n port49 describe secret port49-broker-tls
        ```

        **By hand:**

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 create secret generic port49-broker-tls --dry-run=client -o json --from-file="$HOME/port49-pki/broker-ca-bundle.pem" \
          | kubectl -n port49 patch secret port49-broker-tls --patch-file /dev/stdin
        ```

        Then name it in the config:

        ```yaml title="values.yaml"
        config:
          broker:
            broker:
              tls_ca_bundle_file: /etc/port49/broker/broker-ca-bundle.pem
        ```

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
        kubectl -n port49 rollout status statefulset/port49-broker
        ```

2. Wait until everyone has run [`port49 login`](../../reference/commands/port49.md#port49-login) once more. Their computer then saves both CAs.
3. Change the certificate, as in [the steps above](#with-the-same-ca).
4. People run `port49 login` again. They need no new file. Give the new CA file to anyone who didn't log in during step 2, and to every script.
5. When everyone has the new CA, take the setting out and restart the brokers. With systemd and Helm, run the last commands of step 1 again. With containers,
   in **the Compose folder**: `docker compose run --rm setup && docker compose restart port49-broker`.

## After a leak: shut the old certificate out {#leaked-steps}

- **Your CA has a revocation list:** [replace the certificate](#with-the-same-ca), with a new private key, and revoke the old one at your CA. port49's client refuses a revoked
  certificate. Set [`broker_crl: require`](../../reference/config/client.md#broker_crl) too, so that it also refuses when it can't read the list.
- **You made the CA with our example, or the CA's own key leaked:** no list helps. [Move to another CA](#another-ca) at once, and replace the file that
  [`broker_ca`](../../reference/config/client.md#broker_ca) names on every computer and in every script. A computer that still has the old file can still be fooled.

We ran both procedures with containers, except the command that copies the bundle in step 1. We haven't tested them with systemd or Helm.
