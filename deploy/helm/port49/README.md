# port49 Helm chart

The chart runs `port49d` and `port49-broker` as two StatefulSets, a PVC per replica, against an etcd you
supply.

<!-- --8<-- [start:install] -->
Install port49d (the TACACS+ server) and the broker (the program that signs people in) in your cluster, two pods of each, with their own
three-member etcd.

You need everything on [Before you start](https://blanketfish.github.io/port49/latest/install/), above all [the certificates](https://blanketfish.github.io/port49/latest/install/#the-certificates).

Run the commands **where you run kubectl and helm**, in the `port49` folder from step 1. The examples use the namespace and release
name `port49`, and `port49-etcd` for etcd.

## 1. Get the software

1. Get the release:

    ```sh title="Where you run kubectl and helm"
    git clone https://github.com/blanketfish/port49.git && cd port49
    git checkout v<version>
    ```
2. Download `port49-server_<version>_linux_<arch>.tar.gz` from the [GitHub release](https://github.com/blanketfish/port49/releases) into this folder.
3. Check that port49's release workflow built it, and the image from the source you have. This needs the `gh` CLI, logged in to GitHub:

    ```sh title="Where you run kubectl and helm"
    gh attestation verify port49-server_<version>_linux_<arch>.tar.gz --repo blanketfish/port49 \
      --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref refs/tags/v<version>
    gh attestation verify oci://ghcr.io/blanketfish/port49:<version> --repo blanketfish/port49 \
      --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref refs/tags/v<version> \
      --source-digest "$(git rev-parse HEAD)"
    ```

    **You should see:** `Verification succeeded`, twice. Then unpack `port49d` and put it in your `PATH`.
4. Make both namespaces. The chart prepares its volumes as root, so its namespace must allow the Pod Security level `baseline`. In a
   `restricted` one, no pod starts:

    ```sh title="Where you run kubectl and helm"
    kubectl create namespace port49
    kubectl create namespace port49-etcd
    kubectl label --overwrite ns port49 pod-security.kubernetes.io/enforce=baseline
    ```

## 2. Set up etcd

etcd is port49's database. It holds revocations, second factors and open sessions. The chart doesn't install it. This step runs the
three-member example in `examples/etcd/`. Never use the cluster's own etcd.

etcd needs [a fast disk](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd-disk): on a slow one, logins fail in bursts.
[Close etcd's and the metrics ports](https://blanketfish.github.io/port49/latest/reference/threat-model/#your-part) with a NetworkPolicy. Fill in `examples/network-policy.yaml`.

1. Put the certificates in a Secret. They are on this computer in `~/port49-pki`, a folder that only you can read:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49-etcd create secret generic etcd-tls \
      --from-file=ca.crt="$HOME/port49-pki/etcd-ca.pem" \
      --from-file=etcd-0.crt="$HOME/port49-pki/etcd-0.pem" --from-file=etcd-0.key="$HOME/port49-pki/etcd-0-key.pem" \
      --from-file=etcd-1.crt="$HOME/port49-pki/etcd-1.pem" --from-file=etcd-1.key="$HOME/port49-pki/etcd-1-key.pem" \
      --from-file=etcd-2.crt="$HOME/port49-pki/etcd-2.pem" --from-file=etcd-2.key="$HOME/port49-pki/etcd-2-key.pem"
    ```
2. In `deploy/helm/port49/examples/etcd/statefulset.yaml`, raise `storage: 1Gi` to `20Gi`. The example lets etcd grow to 8 GiB, and a
   full volume stops every login.
3. Start etcd:

    ```sh title="Where you run kubectl and helm"
    kubectl apply -f deploy/helm/port49/examples/etcd/service.yaml -f deploy/helm/port49/examples/etcd/statefulset.yaml
    kubectl -n port49-etcd get pods
    ```

**You should see:** `etcd-0`, `etcd-1` and `etcd-2`, all `Running`.

## 3. Make the secrets

Every secret is a file in a Kubernetes Secret.

1. Make a folder for the two keys, outside the repository:

    ```sh title="Where you run kubectl and helm"
    mkdir -m 0700 -p ~/port49-secrets
    ```
2. Make the encryption key with [`port49d key encryption`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-encryption). It encrypts what port49
   keeps in etcd:

    ```sh title="Where you run kubectl and helm"
    port49d key encryption --dir ~/port49-secrets --port49d-user "$(id -un)" --broker-user "$(id -un)"
    ```

    !!! warning "Copy `~/port49-secrets/encryption.key` to offline storage now"
        Without this key nobody can read port49's records, or any backup of them. Never keep it beside the backups: whoever has both
        can read everything.
3. Make the TACACS+ key, the shared secret between your devices and port49d, with
   [`port49d key device`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-device). A group of devices can share one:

    ```sh title="Where you run kubectl and helm"
    port49d key device core_v1 --dir ~/port49-secrets --owner "$(id -un)" --group "$(id -gn)"
    ```

    You type this key into each device later. `cat ~/port49-secrets/core_v1` shows it: do that where nobody else sees your screen.

### Put them in the cluster: with External Secrets (recommended)

[External Secrets Operator](https://external-secrets.io) copies your secrets from a secrets manager into the cluster. The examples use Vault. For another manager, change
the store in your copy of `external-secret.yaml` (step 5).

1. Install External Secrets Operator, and give it a Vault role that may read only port49's secrets:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create serviceaccount port49-vault-auth      # bind it to the Vault role
    ```
2. Save the files in Vault. The encryption key goes in as base64, because Vault stores text:

    ```sh title="Where you run kubectl and helm"
    base64 -w0 ~/port49-secrets/encryption.key | vault kv put -mount=secret port49/encryption/c1 value=-
    vault kv put -mount=secret port49/devices/core-v1 value=@"$HOME/port49-secrets/core_v1"
    vault kv put -mount=secret port49/etcd/ca value=@"$HOME/port49-pki/etcd-ca.pem"
    vault kv put -mount=secret port49/etcd/port49d tls_crt=@"$HOME/port49-pki/port49d.pem" tls_key=@"$HOME/port49-pki/port49d-key.pem"
    vault kv put -mount=secret port49/etcd/broker tls_crt=@"$HOME/port49-pki/port49-broker.pem" tls_key=@"$HOME/port49-pki/port49-broker-key.pem"
    vault kv put -mount=secret port49/broker/tls tls_crt=@"$HOME/port49-pki/broker.pem" tls_key=@"$HOME/port49-pki/broker-key.pem"
    ```

    If people sign in with a certificate, save its CA too: `vault kv put -mount=secret port49/broker/client-ca value=@"$HOME/port49-pki/client-ca.pem"`.
3. **Only if people sign in with OIDC or a directory password:** make the issuing CA with
   [`port49d key issuing-ca new`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-issuing-ca-new). Run it once: `-cas=0` refuses to replace a CA.

    ```sh title="Where you run kubectl and helm"
    port49d key issuing-ca new --json | vault kv put -mount=secret -cas=0 port49/issuing-ca -
    ```
4. Copy the two examples, and keep the copies beside your `values.yaml`. A new version of port49 replaces the files in `examples/`:

    ```sh title="Where you run kubectl and helm"
    cp deploy/helm/port49/examples/external-secret.yaml deploy/helm/port49/examples/external-secret-install.yaml .
    ```
5. Edit your copies: your Vault's address, and one entry for each TACACS+ key you have. Delete the ExternalSecret `port49-sign-in-ca` if nobody signs in with a
   certificate, and `port49-issuing-ca` if everyone does. Then apply them:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 apply -f external-secret.yaml -f external-secret-install.yaml
    kubectl -n port49 get externalsecret
    kubectl -n port49 describe secret port49-encryption
    ```

    **You should see:** `SecretSynced` for each one, and `encryption.key: 32 bytes`.

With Argo CD or Flux, put the same objects under `extraObjects:` in `values.yaml` in place of steps 4 and 5 (`examples/values-external-secrets.yaml` has them).

### Put them in the cluster: by hand

Put the keys and certificates into the six Secrets that the chart reads:

```sh title="Where you run kubectl and helm"
kubectl -n port49 create secret generic port49-device-keys --from-file=core_v1="$HOME/port49-secrets/core_v1"
kubectl -n port49 create secret generic port49-encryption --from-file=encryption.key="$HOME/port49-secrets/encryption.key"
kubectl -n port49 create secret generic port49-etcd-ca --from-file=ca.crt="$HOME/port49-pki/etcd-ca.pem"
kubectl -n port49 create secret generic port49-etcd-port49d \
  --from-file=tls.crt="$HOME/port49-pki/port49d.pem" --from-file=tls.key="$HOME/port49-pki/port49d-key.pem"
kubectl -n port49 create secret generic port49-etcd-broker \
  --from-file=tls.crt="$HOME/port49-pki/port49-broker.pem" --from-file=tls.key="$HOME/port49-pki/port49-broker-key.pem"
kubectl -n port49 create secret generic port49-broker-tls \
  --from-file=tls.crt="$HOME/port49-pki/broker.pem" --from-file=tls.key="$HOME/port49-pki/broker-key.pem"
```

If people sign in with a certificate, put their CA in a Secret of its own:

```sh title="Where you run kubectl and helm"
kubectl -n port49 create secret generic port49-sign-in-ca --from-file=people-ca.pem="$HOME/port49-pki/client-ca.pem"
```

If they sign in with OIDC or a directory password, make the issuing CA with
[`port49d key issuing-ca new`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-issuing-ca-new):

```sh title="Where you run kubectl and helm"
port49d key issuing-ca new | kubectl -n port49 create -f -
```

`kubectl` refuses if the Secret exists already.

### Check them

```sh title="Where you run kubectl and helm"
kubectl -n port49 get secret
```

**You should see:** all six, and `port49-sign-in-ca` or `port49-issuing-ca` if you made it. Delete `~/port49-secrets` once your devices have their key and the offline copy is safe.

!!! warning "First copy the CAs' keys to offline storage"
    Copy `etcd-ca-key.pem`, `broker-ca-key.pem` and `root-key.pem`, if they are here: you need them to renew certificates. Delete the keys in `~/port49-pki` once [backups](https://blanketfish.github.io/port49/latest/install/backups/) run.

## 4. Write the config

1. Copy the starting policy and inventory:

    ```sh title="Where you run kubectl and helm"
    cp deploy/helm/port49/examples/policy.yaml deploy/helm/port49/examples/inventory.yaml .
    ```
2. In `policy.yaml`, replace `192.0.2.0/24` in
   [`key_groups`](https://blanketfish.github.io/port49/latest/reference/config/policy/#key_groups-match-cidr) with the network your devices connect from. port49d refuses a device
   outside it.
3. Leave `inventory.yaml` with its empty list, `devices: []`. A device goes in later, on its own setup page, so that port49d doesn't
   answer it while you change it. Devices from [NetBox or Nautobot](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/) come later too.
4. Write `values.yaml`. It is the one file you keep: every later change goes in here. If you run your own etcd, name its members instead. In
   [`local_usernames`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#decision_log-local_usernames) put the name of your devices' local emergency account, so that
   you can find its logins in port49's log:

    ```yaml title="values.yaml"
    etcd:
      endpoints:
        - https://etcd-0.etcd.port49-etcd.svc:2379
        - https://etcd-1.etcd.port49-etcd.svc:2379
        - https://etcd-2.etcd.port49-etcd.svc:2379
    brokerService: {type: LoadBalancer}      # people reach the broker from outside the cluster
    config:
      port49d:
        decision_log: {local_usernames: [breakglass]}
    ```

### How people sign in

Add one of these to `values.yaml` now, under the same `config:`. The broker doesn't start with a half-made choice. To give access by group, connect your
[directory](https://blanketfish.github.io/port49/latest/install/sign-in/groups/) too, now or later. Not sure? See
[Which one is yours?](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/)

**Client certificates.** Add this if your CA runs an OCSP responder, a service that says whether a certificate was revoked. Many don't, AD CS
and step-ca among them. Then use `crls:`, or every sign-in is refused ([how](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/)).

```yaml title="values.yaml"
broker: {signInCASecret: port49-sign-in-ca}      # from step 3
config:
  broker:
    broker:
      certificate_status: {ocsp: {use_aia: true}}
```

!!! warning "Never set `certificate_status` to `disabled` outside a trial"
    With it, a certificate that your CA revoked still signs in.

!!! tip "Highly recommended with OIDC or a directory password: require a YubiKey touch"
    Write `issuance: {require_hardware_key_touch: true}` in place of `issuance: {}` below. A stolen password or laptop alone then can't create a
    certificate. Everyone needs a YubiKey first ([how it works](https://blanketfish.github.io/port49/latest/install/sign-in/security-key/)).

**OIDC.** Add this. A private CA of your provider goes in `port49-sign-in-ca` as `idp-ca.pem`, named by `ca_file: /etc/port49/sign-in-ca/idp-ca.pem`:

```yaml title="values.yaml"
config:
  broker:
    broker:
      identity:
        humans:
          - type: oidc
            issuer: https://idp.example.com/realms/corp
            client_id: port49
            principal_claim: email
            scopes: [email]
            principal_domains: ["example.com"]
        issuance: {}
```

- [`issuer`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-issuer): your provider's address
- [`client_id`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-client_id): the name you will register port49 under
- [`principal_claim`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_claim): `email` for Keycloak. For Entra ID
  and Okta, `preferred_username` with `scopes: [profile]`. Entra ID also needs a setting of its own ([both, untested](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/#set-it-up)).
- [`principal_domains`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_domains): the domains whose people may sign in

**Directory password.** Add this, and the `directory:` block from
[Groups from your directory](https://blanketfish.github.io/port49/latest/install/sign-in/groups/) under `config.broker.broker`. In `policy.yaml`, delete `username:` from every
subject, because the directory supplies the names.

```yaml title="values.yaml"
config:
  broker:
    broker:
      identity:
        humans:
          - type: directory_password
            second_factor: totp
            principal_domains: ["example.com"]
        issuance: {}
```

**More than one.** Put one entry for each way under `humans:`. For certificates that is
`- {type: certificate, client_ca_file: /etc/port49/sign-in-ca/people-ca.pem}`, with `signInCASecret` and `certificate_status` as above.

## 5. Give port49 its etcd roles

etcd's roles limit what each program may do. A stolen port49d certificate, for example, can't undo a revocation. port49d doesn't start
until the roles are in and etcd's login check is on.

1. Tell [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) which certificates port49 uses, and let it print the
   commands:

    ```sh title="Where you run kubectl and helm"
    cat > stores.yaml <<EOF
    stores:
      directory:
        backend: etcd
        etcd:
          endpoints: [https://etcd-0.etcd.port49-etcd.svc:2379]
          ca_file: $HOME/port49-pki/etcd-ca.pem
          port49d: {cert_file: $HOME/port49-pki/port49d.pem, key_file: $HOME/port49-pki/port49d-key.pem}
          broker: {cert_file: $HOME/port49-pki/port49-broker.pem, key_file: $HOME/port49-pki/port49-broker-key.pem}
    EOF
    port49d store-roles --config stores.yaml > roles.sh
    ```

    An error and no commands? See [`store-roles` refuses](https://blanketfish.github.io/port49/latest/troubleshoot/wont-start-helm/#store-roles-refuses-and-prints-no-commands).
2. Run them as etcd's root, in a Job. It also turns on etcd's login check. The Job downloads `etcdctl` from Alpine's package mirror, so
   it needs internet access:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49-etcd create configmap port49-etcd-roles --from-file=roles.sh --dry-run=client -o yaml | kubectl apply -f -
    kubectl -n port49-etcd delete secret port49-etcd-root --ignore-not-found
    kubectl -n port49-etcd create secret generic port49-etcd-root --from-file=ca.crt="$HOME/port49-pki/etcd-ca.pem" \
      --from-file=tls.crt="$HOME/port49-pki/root.pem" --from-file=tls.key="$HOME/port49-pki/root-key.pem"
    kubectl -n port49-etcd delete job etcd-init --ignore-not-found
    kubectl -n port49-etcd apply -f deploy/helm/port49/examples/etcd/etcd-init-job.yaml
    kubectl -n port49-etcd wait --for=condition=complete job/etcd-init --timeout=300s
    kubectl -n port49-etcd logs job/etcd-init
    ```

**You should see:** `job.batch/etcd-init condition met`, and then `etcd-init: the roles are applied`.

`timed out waiting for the condition`? Run the last line by itself: the log says why.

## 6. Start port49

1. Put the policy and the inventory into `values.yaml`, under `policy:` and `inventory:`. Run this once:

    ```sh title="Where you run kubectl and helm"
    { echo 'policy: |'; sed 's/^/  /' policy.yaml; echo 'inventory: |'; sed 's/^/  /' inventory.yaml; } >> values.yaml
    ```
2. Install the chart. A config that port49 refuses shows as a pod that keeps restarting.

    !!! warning "Keep `externalTrafficPolicy: Local`, the chart's default"
        port49d knows a device by its source address. With `Cluster` it sees the cluster's address instead, and every login fails. We haven't
        tested a cloud load balancer.

    ```sh title="Where you run kubectl and helm"
    helm install port49 deploy/helm/port49 -n port49 -f values.yaml
    ```

    For every later change, edit `values.yaml` and run `helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml`, or let Argo CD or Flux do it.
3. Wait a minute, and check that it's ready:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get pods,services
    ```

    **You should see:** four pods, all `1/1`, and an external address for `port49-port49d` and `port49-broker`.
4. Give your devices the external address of `port49-port49d`, never a node's. Give the broker's address the name that is in its
   certificate. We haven't tested the broker's `LoadBalancer`. An ingress works only if it
   passes TLS through.

If a pod doesn't start, see [port49 won't start](https://blanketfish.github.io/port49/latest/troubleshoot/wont-start-helm/).

## 7. Make the issuing CA

Only for OIDC and a directory password, which have `issuance: {}` in step 4. The brokers sign people's certificates with this CA. Check both brokers:

```sh title="Where you run kubectl and helm"
kubectl -n port49 logs port49-broker-0 | grep 'issuing as'
kubectl -n port49 logs port49-broker-1 | grep 'issuing as'
```

**You should see:** a line `issuing as ... (sha256:...)` for each broker, with the same fingerprint. If a broker refuses its CA, see
[the broker refuses its issuing CA](https://blanketfish.github.io/port49/latest/troubleshoot/wont-start-helm/#the-broker-refuses-its-issuing-ca).

## 8. Create the enrollment store

Only for a directory password. It holds each person's authenticator.

!!! warning "Run this once, by hand, never as a Helm hook"
    If the store were ever lost, a hook that makes a new one would hide it, and everyone would lose their authenticator.

1. In `deploy/helm/port49/examples/init-enrollments-job.yaml`, set the image's version. Take out the `attestation-roots`, `directory` and `sign-in-ca` volumes and their mounts if
   you made no such ConfigMap or Secret: with a missing one, the Job never starts.
2. Run [`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-enrollments) in that Job:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 delete job port49-init-enrollments --ignore-not-found
    kubectl -n port49 apply -f deploy/helm/port49/examples/init-enrollments-job.yaml
    kubectl -n port49 wait --for=condition=complete job/port49-init-enrollments --timeout=300s
    kubectl -n port49 logs job/port49-init-enrollments
    ```

**You should see:** `created the enrollment store; password sign-in is on`. The broker finds the store within 30 seconds.

`timed out waiting for the condition`? Run the last line by itself. `the enrollment store is already there` means that this step is done.

## What next

**Next:** [Choose how people sign in](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/) has the provider's side of the choice you made in step 4.

When you need it: [more servers](https://blanketfish.github.io/port49/latest/install/scaling/), [TACACS+ over TLS](https://blanketfish.github.io/port49/latest/install/tls/),
[several regions](https://blanketfish.github.io/port49/latest/install/several-regions/), [secrets in a secrets manager](https://blanketfish.github.io/port49/latest/install/secret-managers/), and the
[chart's settings](https://blanketfish.github.io/port49/latest/reference/helm-chart/).
<!-- --8<-- [end:install] -->

## Chart options

- **Pod Security.** The volume setup's root init container uses `CHOWN`, `FOWNER` and `FSETID` only, all in `baseline`'s list. A namespace
  that enforces `restricted` refuses it, so no pod is created. The chart does not set the label itself: the namespace belongs to the cluster admin.
- **Autoscaling.** `autoscaling.enabled` renders an HPA on the `port49_connections` Pods metric. It needs a
  metrics adapter you provide. A scale-down leaves the removed pod's spool on its PVC, so drain it before
  deleting the PVC. Scaling down or deleting the release retains the PVCs.
- **Alerts and scraping.** `prometheusRule.enabled: true` renders the alert rules and a `PodMonitor` per
  workload that sets `job` to `port49d`, `port49-broker` and, if it runs, `port49-inventory`. Both need the Prometheus Operator's CRDs, and
  `prometheusRule.labels` must be the ones your Prometheus selects on. The metrics ports (9049, 9050 and 9051)
  listen on every pod address: admit only your Prometheus and the kubelet with a NetworkPolicy. The chart
  renders none, and `examples/network-policy.yaml` is one to fill in.
- **Devices from NetBox or Nautobot.** `inventoryService.sync` adds port49-inventory, and port49d and the brokers take their devices from it
  in place of `inventory`. `examples/values-inventory.yaml` has a filled one. [From NetBox or Nautobot](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/)
  has the steps. Only the service's pod mounts the Secret with the signing key. Whoever may run `kubectl exec` in that pod can
  [approve changes](https://blanketfish.github.io/port49/latest/operate/devices/held-changes/).
- **More brokers.** Set `broker: {replicas: 3}` in `values.yaml`. Every broker reads the same issuing CA Secret, so there is nothing to copy.
- **TACACS+ over TLS.** `tlsListener.enabled` adds port 300 and needs `tlsListener.existingSecret`.
- **Several regions.** `examples/values-multi-region.yaml` gives the session store its own etcd per region.
- **Issuer discovery.** `issuerDiscovery.enabled` (off) binds `system:unauthenticated` to the issuer-discovery
  role for the whole cluster. Enable it in one release per cluster. See
  `examples/kubernetes/issuer-discovery.yaml`.

## Key versions

Adding a version of the TACACS+ keys, and the order that avoids a crash-loop: [Rotate a TACACS+ key](https://blanketfish.github.io/port49/latest/operate/keys/device-key/).

Rotating the `encryption:` key: [Rotate the encryption key](https://blanketfish.github.io/port49/latest/operate/keys/encryption-key/).

Mounts, the secret-file rule and the secret agents that were measured: [Secrets](https://blanketfish.github.io/port49/latest/install/secret-managers/).

Backup CronJobs and Velero: [Backup and restore](https://blanketfish.github.io/port49/latest/install/backups/#what-to-back-up).

## Velero checks

Velero skips a hostPath volume with only a warning, and the backup still reads Completed. List the volumes
backed by hostPath (a claim and its path per line; no output means none), and move any that appear:

<!-- l89:hostpath:begin -->
<!-- --8<-- [start:velero_hostpath] -->
```sh title="Where you run kubectl and helm"
kubectl get pv -o jsonpath='{range .items[*]}{.spec.claimRef.namespace}/{.spec.claimRef.name} {.spec.hostPath.path}{"\n"}{end}' \
  | grep -E '^(port49|port49-etcd)/' | awk 'NF == 2'
```
<!-- --8<-- [end:velero_hostpath] -->
<!-- l89:hostpath:end -->

After every backup, check each claim in both namespaces by name, not by count. This prints every claim
without a completed pod volume backup (it assumes StatefulSet claim names, `<volume>-<pod>`, as the chart
and the etcd example use), and nothing is the pass:

<!-- l89:claims:begin -->
<!-- --8<-- [start:velero_claims] -->
```sh title="Where you run kubectl and helm"
backup=<the backup's name>
comm -23 \
  <(kubectl get pvc -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' | grep -E '^(port49|port49-etcd)/' | sort) \
  <(kubectl -n velero get podvolumebackups -l velero.io/backup-name=$backup \
      -o jsonpath='{range .items[?(@.status.phase=="Completed")]}{.spec.pod.namespace}/{.spec.volume}-{.spec.pod.name}{"\n"}{end}' | sort)
```
<!-- --8<-- [end:velero_claims] -->
<!-- l89:claims:end -->

[L89](https://blanketfish.github.io/port49/latest/agents/lab-register/#l89) runs these two commands verbatim, from this file, in CI after its backup (lab-kind run 41870212174): each printed nothing on a good backup, and with a claim no pod mounts the second printed exactly that claim.

Break-glass revoke with no broker reachable: [Someone left the company or lost a laptop](https://blanketfish.github.io/port49/latest/operate/people/revoke/).

<!-- --8<-- [start:upgrade] -->
Upgrade port49 where it runs with Helm. Logins go on while the pods restart one after the other.

!!! warning "With only one port49d pod, nobody can log in while it restarts"
    Have the [break-glass](https://blanketfish.github.io/port49/latest/troubleshoot/break-glass/) password at hand.

Read the [release notes](https://github.com/blanketfish/port49/releases) of every version you skip. They say whether you must change a role, a setting or a key
([how versions work](https://blanketfish.github.io/port49/latest/reference/versions/)).

Run the commands **where you run kubectl and helm**.

## 1. Check out the release

The chart comes from your `port49` folder. Use a release, never a branch, which can hold unreleased code:

```sh title="Where you run kubectl and helm"
git fetch --tags
git checkout v<version>
```

Download `port49-server_<version>_linux_<arch>.tar.gz` into the same folder too, if step 3 applies. Then check that port49's release workflow built both the
archive and the image, and the image from the source you have. This needs the `gh` CLI, logged in to GitHub:

```sh title="Where you run kubectl and helm"
gh attestation verify oci://ghcr.io/blanketfish/port49:<version> --repo blanketfish/port49 \
  --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref refs/tags/v<version> \
  --source-digest "$(git rev-parse HEAD)"
gh attestation verify port49-server_<version>_linux_<arch>.tar.gz --repo blanketfish/port49 \
  --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref refs/tags/v<version>
```

**You should see:** `Verification succeeded` for each.

## 2. Take a snapshot

[Save etcd](https://blanketfish.github.io/port49/latest/install/backups/). Then save the values in use, and compare them with your `values.yaml`:

```sh title="Where you run kubectl and helm"
helm -n port49 get values port49 > values-before.yaml
```

## 3. Apply the etcd roles when the release notes say so

Do this before the upgrade: a new port49d can refuse to start for a grant the old roles lack. The chart doesn't apply them for you.

1. Unpack the new `port49d` from step 1 into your `PATH`, and make `roles.sh` with
   [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles), as in point 1 of
   [step 5 of the install](https://blanketfish.github.io/port49/latest/install/helm/#5-give-port49-its-etcd-roles).
2. Start the pod [`etcd-root-shell`](https://blanketfish.github.io/port49/latest/troubleshoot/etcd/#make-room-containers-helm), and run the file in it as etcd's root. `already exists` errors are normal:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49-etcd exec -i etcd-root-shell -- sh < roles.sh
    kubectl -n port49-etcd delete pod etcd-root-shell
    ```

    Or use the install's Job. It runs only once, so replace the ConfigMap `port49-etcd-roles` with the new `roles.sh`, delete the Job `etcd-init`, and apply
    `examples/etcd/etcd-init-job.yaml` again.

We haven't tested this step on a cluster.

## 4. Upgrade the release

```sh title="Where you run kubectl and helm"
helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
kubectl -n port49 rollout status statefulset/port49-port49d
kubectl -n port49 rollout status statefulset/port49-broker
kubectl -n port49 exec port49-port49d-0 -- port49d --version
```

You should see both rollouts end, and the new version. `values.yaml` must be the whole file you installed with: a setting that isn't in it goes back to the
chart's default.

There is no `check-config` before a Helm upgrade. If a pod refuses its config, the rollout stops there, and the other pods go on serving.
`kubectl -n port49 logs --previous <pod>` shows why.

If you run port49-inventory, the same upgrade restarts it. Logins go on meanwhile:

```sh title="Where you run kubectl and helm"
kubectl -n port49 rollout status statefulset/port49-inventory
kubectl -n port49 exec port49-inventory-0 -- port49-inventory --version
```

Then [check that everything is healthy](https://blanketfish.github.io/port49/latest/operate/check-health/).

## 5. Go back if the new version won't start

Install the old release's chart with the `values.yaml` you have now, so today's policy and keys stay in force. If the release notes say that the encryption key
changed, follow them instead. We haven't tested going back.

```sh title="Where you run kubectl and helm"
git checkout v<old-version>
helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
kubectl -n port49 get pods
```

If Helm or a pod's log refuses a setting, take that one out of `values.yaml`, as it was in `values-before.yaml`, and run `helm upgrade` again. A pod that keeps failing after that
still has the new version: delete it, and Kubernetes makes it again with the old one.

!!! warning "Don't use `helm rollback`"
    It brings back the old values, with every person and every key you have taken out since.

## 6. Keep a login from dropping during a rollout

A port49d pod that stops goes on serving for 15 seconds, so that your load balancer or router can stop sending logins to it. If yours takes longer, raise
`port49d.preStopSeconds`, and keep `port49d.terminationGracePeriodSeconds` at least 55 above it. The wait needs Kubernetes 1.30. On an older one, set
`port49d.preStopSeconds: 0`.

## 7. Two groups of servers

If you run two separate releases, for example a lab and production, upgrade one, check it, then the other.
<!-- --8<-- [end:upgrade] -->

<!-- --8<-- [start:troubleshoot] -->
Find out why a `port49d` or `port49-broker` pod doesn't start or doesn't become `Ready`, and fix it. While port49d is down, devices use
[break-glass](https://blanketfish.github.io/port49/latest/troubleshoot/break-glass/). Run every command here where you run `kubectl`.

Run the commands **where you run kubectl and helm**.

## Find the cause

1. See which pod is in trouble:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get pods
    ```
2. If it says `CrashLoopBackOff`, read the log of its last start. The last error names the file or setting that is wrong:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 logs --previous <pod>
    ```
3. If it says `ContainerCreating`, `Pending` or `Init:...`, read its events:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 describe pod <pod>
    ```
4. Find the line below and fix the cause. You don't need to restart anything: Kubernetes tries again.

## A secret file is missing or unreadable

```text title="What the log says"
config: keys.k version 2 secret_ref file:...: lstat ...: no such file
```

The Secret `port49-device-keys` has no entry with that name. Make it again with one entry for every version the policy names ([Rotate a TACACS+ key](https://blanketfish.github.io/port49/latest/operate/keys/device-key/)).

If the key is lost, take the policy line that names it out. port49d then starts, but it refuses every device that still has that key, until you put another key on it.

A pod in `ContainerCreating` misses a Secret, ConfigMap or Secret file: `kubectl describe pod` names it. [Make it as in the install](https://blanketfish.github.io/port49/latest/install/helm/#3-make-the-secrets).

Never make a new encryption key to get past this. port49 can't read what it stored under the old one.

## A key file is missing after a restart

As above. With Vault, `kubectl -n port49 describe externalsecret <name>` says why the entry didn't arrive.

## A directory above a key file can be written by others

This can't happen with Helm: Kubernetes mounts the Secret read-only.

## A key file is readable by a group the service isn't in

This can't happen with Helm: the chart sets the group.

## A secret file has an access-list entry for someone else

This can't happen with Helm: Kubernetes mounts the Secret itself.

## etcd is too old

```text title="What the log says"
etcd at <url> is version <v>, below the floor port49 needs (3.4.24, 3.5.8 or 3.6): ...
```

Upgrade the etcd member that the line names.

## etcd can't be reached at boot

port49d waits for etcd for [`start_timeout`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#stores-session-etcd-start_timeout) (30 seconds unless you set it), then stops, and Kubernetes starts it again. Nothing is wrong with port49. [Bring etcd back](https://blanketfish.github.io/port49/latest/troubleshoot/etcd/).

## The broker refuses its issuing CA

**Don't restart the brokers that still run:** they read their CA at the start; only the new pod is refused.
The issuing CA is the Secret `port49-issuing-ca`, and every broker must read the same one.

!!! warning "Don't run `init-issuing-ca` or `forget-issuing-ca` until you know which CA is right"
    `init-issuing-ca` refuses here. `forget-issuing-ca.sh` ends every certificate of the recorded CA. Read on first.

| What happened | A new or restarted pod | Way out |
|---|---|---|
| The Secret is missing | `ContainerCreating`; `kubectl -n port49 describe pod` says it is not found | Put it back from your secrets manager or a backup (not a leaked CA). |
| A Secret lacks a file, such as `people-ca.pem` | `ContainerCreating`, no log; `kubectl -n port49 describe pod <pod>` names it | Add the file. |
| Another CA is in it | `CrashLoopBackOff`; the log names both fingerprints | See below. |
| A file is damaged, a certificate and key are no pair, or the Secret is older than `switch` | `CrashLoopBackOff`; the log names the file, or says `is behind a promotion` | Put back the right Secret. |

```text title="What the log says"
issuance: the issuing CA in /etc/port49/issuing-ca (sha256:...) is not the one the store records (sha256:..., by ...)
```

The first fingerprint is the Secret's, the second the store's. Ask first: was the store's CA replaced because it leaked, or are you not sure? Then put back
nothing of it, neither key nor certificate: stop every broker, check that all read the CA you want, run `forget-issuing-ca.sh` with the second fingerprint, and people sign in again.
If it did not leak, the Secret is wrong (put back the right one), or the store is older ([a restore](https://blanketfish.github.io/port49/latest/operate/servers/restore/#issuing-ca-changed)): run the script as above.
If `finish` ran before any broker restarted and the CA did not leak, you can instead put the old certificate back as `issuing-ca-previous.pem`: it stays trusted until `finish` and a restart of every broker.
No copy of the CA left: [make a new one and forget the old](https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/#if-the-ca-is-lost).

```text title="What the log says"
issuance: the store's issuing CA record kept changing under this start; start again
```

Two brokers started together. Kubernetes tries again.

## The broker can't write its state directory

```text title="What the log says"
broker.state_dir /var/lib/port49-broker/state cannot be written by this process (uid 65532): no space left on device; ...
```

1. The volume is full. Free space, or raise `broker.state.size` if your storage class can grow a volume.
2. If the line says `read-only file system`, the volume is mounted read-only. Use one the broker can write.

## store-roles refuses and prints no commands

[`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) names one of three causes:

1. **`port49d` and the broker share a certificate name.** etcd takes the common name as the login, so they need different ones, such as `port49d` and `port49-broker`.
2. **Their configs name different prefixes.** Set the same etcd `prefix` in `port49d.yaml` and `port49-broker.yaml`.
3. **A name holds a character that is unsafe in a shell.** Use letters, digits, `-`, `_` and `.`.

## etcd's roles are not in force

```text title="What the log says"
stores.directory.etcd.port49d: its identity (CN=port49d): ... etcd's roles for port49 are not in force (auth disabled, ...)
```

While etcd's login check is off, any certificate can read and write everything, so port49d doesn't start. [Give port49 its roles](https://blanketfish.github.io/port49/latest/install/helm/#5-give-port49-its-etcd-roles).

## No pod is ever created

`kubectl -n port49 describe statefulset port49-port49d` says `violates PodSecurity`. The first container of each pod runs as root to prepare the volume, so the namespace must allow `baseline`:

```sh title="Where you run kubectl and helm"
kubectl label --overwrite ns port49 pod-security.kubernetes.io/enforce=baseline
```

## A pod is Pending

A volume claim is missing, or no node has room. `kubectl -n port49 describe pod <pod>` says which.

## A pod shows Init:Error or Init:CrashLoopBackOff

Read the logs of the two containers that prepare the volume:

```sh title="Where you run kubectl and helm"
kubectl -n port49 logs <pod> -c data-dir
kubectl -n port49 logs <pod> -c data-dir-owner
```

- **It prints a `chown` or `chmod` command:** run that as root on the volume, for example after a restore done as root.
- **It says the folder is a symlink:** someone replaced it. Find out who, then remove the link.
- **Anything else:** usually the volume refuses `chown`, or a namespace policy forbids it.

## A pod is running but not Ready

[Ask port49d why](https://blanketfish.github.io/port49/latest/troubleshoot/nobody-can-log-in/#check-port49d). The answer says what it waits for.
<!-- --8<-- [end:troubleshoot] -->

## More

- [Install overview](https://blanketfish.github.io/port49/latest/install/)
- [Set up admin access](https://blanketfish.github.io/port49/latest/install/admin-access/)
- [Deployment design](https://github.com/blanketfish/port49/blob/main/docs/deployment-design.md): the
  volume root, the init containers and the smoke tests

`make kind-smoke` runs the chart in a kind cluster. The smokes run in CI (`.github/workflows/kind.yml`).
Locally they refuse to start on a host with a TPM or a security key (`/dev/tpm0`, `/dev/tpmrm0`, a Yubico
device on the USB bus), because the container is not an isolation boundary.
