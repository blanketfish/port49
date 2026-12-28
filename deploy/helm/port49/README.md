# port49 Helm chart

The chart runs `port49d` and `port49-broker` as two StatefulSets, a PVC per replica, against an etcd you
supply.

<!-- --8<-- [start:install] -->
At the end of this page port49d (the TACACS+ server) and the broker (the program that signs people in) run in your cluster, two pods of
each, with their own three-member etcd.

You need everything on [Before you start](https://blanketfish.github.io/port49/latest/install/), above all [the certificates](https://blanketfish.github.io/port49/latest/install/#the-certificates).

Run every command where you run `kubectl` and `helm`, in the root of the repository. The examples use the namespace `port49`, the release
name `port49`, and `port49-etcd` for etcd.

## 1. Get the software

You need the chart, from the repository, and the `port49d` program on this computer, to make keys. The cluster pulls the image itself.

1. Get the release:

    ```sh title="Where you run kubectl and helm"
    git clone https://github.com/blanketfish/port49.git && cd port49
    git checkout v<version>
    ```
2. Download `port49-server_<version>_linux_<arch>.tar.gz` from the [GitHub release](https://github.com/blanketfish/port49/releases),
   unpack `port49d` from it, and put it in your `PATH`.
3. Check that port49's release workflow built the image. This needs the `gh` CLI, logged in to GitHub:

    ```sh title="Where you run kubectl and helm"
    gh attestation verify oci://ghcr.io/blanketfish/port49:<version> --repo blanketfish/port49
    ```

    **You should see:** `Verification succeeded`.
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
    mkdir -m 0700 ~/port49-secrets
    ```
2. Make the encryption key with [`port49d key sealing`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-sealing). It encrypts what port49
   keeps in etcd:

    ```sh title="Where you run kubectl and helm"
    port49d key sealing --dir ~/port49-secrets --daemon-user "$(id -un)" --broker-user "$(id -un)"
    ```

    !!! warning "Copy `~/port49-secrets/encryption.key` to offline storage now"
        Without this key nobody can read port49's records, or any backup of them. Never keep it beside the backups: whoever has both
        can read everything.
3. Make the TACACS+ key, the shared secret between your devices and port49d, with
   [`port49d key device`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-device). A group of devices can share one:

    ```sh title="Where you run kubectl and helm"
    port49d key device core_v1 --dir ~/port49-secrets --device-owner "$(id -un)" --device-group "$(id -gn)"
    ```

    You type this key into each device later. `cat ~/port49-secrets/core_v1` shows it: do that where nobody else sees your screen.
4. Put the keys and certificates into the six Secrets that the chart reads, under the names it expects:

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

    If people sign in with a certificate, put their CA in a Secret of its own, which also holds `idp-ca.pem` (a private identity provider's CA) and
    `workload-ca.pem` (scripts') when you use them:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-sign-in-ca --from-file=people-ca.pem="$HOME/port49-pki/client-ca.pem"
    ```
5. **Only if people sign in with OIDC or a directory password:** make the issuing CA, which the brokers sign people's certificates with, using
   [`port49d key issuing-ca new`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-issuing-ca-new). Every broker reads this one Secret:

    ```sh title="Where you run kubectl and helm"
    port49d key issuing-ca new | kubectl -n port49 create -f -
    ```

    Run it once. If the Secret exists already, `kubectl` refuses, and that is right.

To check, list them:

```sh title="Where you run kubectl and helm"
kubectl -n port49 get secret
```

**You should see:** all six, plus `port49-sign-in-ca` for certificate sign-in and `port49-issuing-ca` for the others. Delete `~/port49-secrets` once your devices have their key and the offline copy is safe.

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
4. Write `values.yaml`. If you run your own etcd, name its members instead. In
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

Add one of these to `values.yaml` now, under the same `config:`. The broker doesn't start with a half-made choice. Not sure? See
[Which one is yours?](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/)

**Client certificates.** Add this if your CA runs an OCSP responder, a service that says whether a certificate was revoked. Many don't, AD CS
and step-ca among them. Then use `crls:`, or every sign-in is refused ([how](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/)).

```yaml title="values.yaml"
config:
  broker:
    broker:
      certificate_status: {ocsp: {use_aia: true}}
```

!!! warning "Never set `certificate_status` to `disabled` outside a trial"
    With it, a certificate that your CA revoked still signs in.

!!! tip "Highly recommended with OIDC or a directory password: require a YubiKey touch"
    Write `issuance: {require_hardware_key_touch: true}` in place of `issuance: {}` below. A stolen password or laptop alone then can't create a
    certificate. Everyone needs a YubiKey first ([how it works](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/#security-key)).

**Certificates.** Add `broker: {signInCASecret: port49-sign-in-ca}` to `values.yaml`, with that Secret (step 3).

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

**Directory password.** Add this. Add the `directory:` block from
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
`- {type: x509, trust_anchor_file: /etc/port49/sign-in-ca/people-ca.pem}`, with `signInCASecret` and `certificate_status` as above.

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
          daemon: {cert_file: $HOME/port49-pki/port49d.pem, key_file: $HOME/port49-pki/port49d-key.pem}
          broker: {cert_file: $HOME/port49-pki/port49-broker.pem, key_file: $HOME/port49-pki/port49-broker-key.pem}
    EOF
    port49d store-roles --config stores.yaml > roles.sh
    ```

    An error and no commands? See [`store-roles` refuses](https://blanketfish.github.io/port49/latest/fix/wont-start-helm/#store-roles-refuses-and-prints-no-commands).
2. Run them as etcd's root, in a Job. It also turns on etcd's login check. The Job downloads `etcdctl` from Alpine's package mirror, so
   it needs internet access:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49-etcd create configmap port49-etcd-roles --from-file=roles.sh
    kubectl -n port49-etcd create secret generic port49-etcd-root --from-file=ca.crt="$HOME/port49-pki/etcd-ca.pem" \
      --from-file=tls.crt="$HOME/port49-pki/root.pem" --from-file=tls.key="$HOME/port49-pki/root-key.pem"
    kubectl -n port49-etcd apply -f deploy/helm/port49/examples/etcd/etcd-init-job.yaml
    kubectl -n port49-etcd wait --for=condition=complete job/etcd-init --timeout=300s
    ```

**You should see:** `job.batch/etcd-init condition met`.

## 6. Start port49

1. Install the chart. It has no check of its own before the start: a config that port49 refuses shows as a pod that keeps restarting.

    !!! warning "Keep `externalTrafficPolicy: Local`, the chart's default"
        port49d knows a device by its source address. With `Cluster` it sees the cluster's address instead, and every login fails. We haven't
        tested a cloud load balancer.

    ```sh title="Where you run kubectl and helm"
    helm install port49 deploy/helm/port49 -n port49 \
      -f values.yaml --set-file policy=policy.yaml --set-file inventory=inventory.yaml
    ```
2. Wait a minute, and ask if it is ready:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get pods,services
    ```

    **You should see:** four pods, all `1/1`, and an external address for `port49-port49d` and `port49-broker`. With OIDC or a directory
    password, step 7 checks the issuing CA.
3. Give your devices the external address of `port49-port49d`, never a node's. Give the broker's address the name that is in its
   certificate. We haven't tested the broker's `LoadBalancer`. An ingress works only if it
   passes TLS through.

If a pod doesn't start, see [port49 won't start](https://blanketfish.github.io/port49/latest/fix/wont-start-helm/).

## 7. Make the issuing CA

Only for OIDC and a directory password, which have `issuance: {}` in step 4. Step 3 made the CA and every broker reads it, so nothing runs here. Check both brokers:

```sh title="Where you run kubectl and helm"
kubectl -n port49 logs port49-broker-0 | grep 'issuing as'
kubectl -n port49 logs port49-broker-1 | grep 'issuing as'
```

**You should see:** a line `issuing as ... (sha256:...)` for each broker, with the same fingerprint. If a broker refuses its CA, see
[the broker refuses its issuing CA](https://blanketfish.github.io/port49/latest/fix/wont-start-helm/#the-broker-refuses-its-issuing-ca).

## 8. Create the enrollment store

Only for a directory password. It holds each person's authenticator.

!!! warning "Run this once, by hand, never as a Helm hook"
    If the store were ever lost, a hook that makes a new one would hide it, and everyone would lose their authenticator.

1. In `deploy/helm/port49/examples/init-enrollments-job.yaml`, set the image's version. Take out the `attestation-roots` and `directory` volumes and their mounts if
   you made no such ConfigMap or Secret: with a missing one, the Job never starts.
2. Run [`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-enrollments) in that Job:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 apply -f deploy/helm/port49/examples/init-enrollments-job.yaml
    kubectl -n port49 wait --for=condition=complete job/port49-init-enrollments --timeout=300s
    kubectl -n port49 logs job/port49-init-enrollments
    ```

**You should see:** `created the enrollment store; password sign-in is on`. The broker finds the store within 30 seconds.

## What next

**Next:** [Choose how people sign in](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/) has the provider's side of the choice you made in step 4.

When you need it: [a second server](https://blanketfish.github.io/port49/latest/install/second-server/), [TACACS+ over TLS](https://blanketfish.github.io/port49/latest/install/tls/),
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
  renders none.
- **Devices from NetBox or Nautobot.** `inventoryService.sync` adds port49-inventory, and port49d and the brokers take their devices from it
  in place of `inventory`. `examples/values-inventory.yaml` has a filled one. [From NetBox or Nautobot](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/)
  has the steps. Only the service's pod mounts the Secret with the signing key. Whoever may run `kubectl exec` in that pod can allow
  [held changes](https://blanketfish.github.io/port49/latest/operate/devices/held-changes/).
- **More brokers.** `--set broker.replicas=3`. Every broker reads the same issuing CA Secret, so there is nothing to copy.
- **TACACS+ over TLS.** `tlsListener.enabled` adds port 300 and needs `tlsListener.existingSecret`.
- **Several regions.** `examples/values-multi-region.yaml` gives the session store its own etcd per region.
- **Issuer discovery.** `issuerDiscovery.enabled` (off) binds `system:unauthenticated` to the issuer-discovery
  role for the whole cluster. Enable it in one release per cluster. See
  `examples/kubernetes/issuer-discovery.yaml`.

## Key versions

Adding a version of the TACACS+ keys, and the order that avoids a crash-loop: [Rotate a device key](https://blanketfish.github.io/port49/latest/operate/keys/device-key/).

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
This page upgrades a Helm install of port49. At the end every pod runs the new version. Devices that list a second port49d use it while the first restarts.

!!! warning "With only one port49d pod, nobody can log in while it restarts"
    Have the [break-glass](https://blanketfish.github.io/port49/latest/fix/break-glass/) password at hand.

Read the [release notes](https://github.com/blanketfish/port49/releases) of every version you skip. They say whether you must change a role, a setting or a key
([how versions work](https://blanketfish.github.io/port49/latest/reference/versions/)).

## 1. Check out the release

The chart comes from your checkout. Use a release, never a branch, which can hold unreleased code:

```sh title="Where you run kubectl and helm"
git fetch --tags
git checkout v<version>
```

## 2. Take a snapshot

[Save etcd](https://blanketfish.github.io/port49/latest/install/backups/). Then save your values, and note the revision to go back to:

```sh title="Where you run kubectl and helm"
helm -n port49 get values port49 > values-before.yaml
helm -n port49 history port49
```

## 3. Apply the etcd roles when the release notes say so

Do this before the upgrade: a new port49d can refuse to start for a grant the old roles lack. The chart doesn't apply them for you.

1. Install the new `port49d` where you run `kubectl`, and make `roles.sh` with
   [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles), as in point 1 of
   [step 5 of the install](https://blanketfish.github.io/port49/latest/install/helm/#5-give-port49-its-etcd-roles).
2. Start the pod [`etcd-root-shell`](https://blanketfish.github.io/port49/latest/fix/etcd/#make-room-containers-helm), and run the file in it as etcd's root. The Job of the install can do this too, but a Job runs once: replace the ConfigMap `port49-etcd-roles` with the new `roles.sh`, delete the Job
   `etcd-init`, and apply
   `examples/etcd/etcd-init-job.yaml` again. It applies the roles as etcd's root. The pod below does it by hand, and `already exists` errors are normal.

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49-etcd exec -i etcd-root-shell -- sh < roles.sh
    kubectl -n port49-etcd delete pod etcd-root-shell
    ```

We haven't tested this step on a cluster.

## 4. Upgrade the release

```sh title="Where you run kubectl and helm"
helm upgrade port49 deploy/helm/port49 -n port49 --reset-then-reuse-values
kubectl -n port49 rollout status statefulset/port49-port49d
kubectl -n port49 rollout status statefulset/port49-broker
kubectl -n port49 exec port49-port49d-0 -- port49d --version
```

You should see both rollouts end, and the new version. Keep `--reset-then-reuse-values` (Helm 3.14 or later): with `--reuse-values`, new settings of
the chart would be missing.

There is no `check-config` before a Helm upgrade. If a pod refuses its config, the rollout stops there, and the other pods go on serving.
`kubectl -n port49 logs --previous <pod>` shows why.

If you run port49-inventory, the same upgrade restarts it. Logins go on meanwhile:

```sh title="Where you run kubectl and helm"
kubectl -n port49 rollout status statefulset/port49-inventory
kubectl -n port49 exec port49-inventory-0 -- port49-inventory --version
```

Then [check that everything is healthy](https://blanketfish.github.io/port49/latest/operate/check-health/).

## 5. Go back if the new version won't start

Roll back to the revision you noted, and check out the old release. Don't roll back past a
[rotation of the encryption key](https://blanketfish.github.io/port49/latest/operate/keys/encryption-key/): the old revision names a key that is gone. We haven't tested going back.

```sh title="Where you run kubectl and helm"
helm -n port49 rollback port49 <revision>
git checkout v<old-version>
```

## 6. Keep a login from dropping during a rollout

A port49d pod that stops goes on serving for 15 seconds, so that your load balancer or router can stop sending logins to it. If yours takes longer, raise
`port49d.preStopSeconds`, and keep `port49d.terminationGracePeriodSeconds` at least 30 above it. The wait needs Kubernetes 1.30. On an older one, set
`port49d.preStopSeconds: 0`.

## 7. Two groups of servers

If you run two separate releases, for example a lab and production, upgrade one, check it, then the other.
<!-- --8<-- [end:upgrade] -->

<!-- --8<-- [start:troubleshoot] -->
Use this page when a `port49d` or `port49-broker` pod won't start or doesn't become `Ready`. While port49d is down, devices use
[break-glass](https://blanketfish.github.io/port49/latest/fix/break-glass/). Run every command here where you run `kubectl`.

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

The Secret `port49-device-keys` has no entry with that name. Make it again with one entry for every version the policy names ([Rotate a device key](https://blanketfish.github.io/port49/latest/operate/keys/device-key/)), or take the policy line that names it out.

A pod that stays in `ContainerCreating` misses a whole Secret or ConfigMap. `kubectl describe pod` names it. [Make it as in the install](https://blanketfish.github.io/port49/latest/install/helm/#3-make-the-secrets).

Never make a new encryption key to get past this. port49 can't read what it stored under the old one.

## A key file is missing after a restart

This is the same case as above. If you sync the keys from Vault, `kubectl -n port49 describe externalsecret <name>` says why the entry didn't arrive.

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

port49d waits for etcd for [`start_timeout`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#stores-session-etcd-start_timeout) (30 seconds unless you set it), then stops, and Kubernetes starts it again. Nothing is wrong with port49. [Bring etcd back](https://blanketfish.github.io/port49/latest/fix/etcd/).

## The broker refuses its issuing CA

**Don't restart the brokers that still run.** A running broker read its CA when it started, and nothing done to the Secret changes it. Only the pod that
starts now is refused. The issuing CA is the Secret `port49-issuing-ca`, and every broker must read the same one.

!!! warning "Don't run `init-issuing-ca` or `forget-issuing-ca` to fix this"
    The chart reads the CA from the Secret, so `init-issuing-ca` refuses. `forget-issuing-ca.sh` is for a CA that is lost for good: after it, every
    certificate the old CA issued stops working. Put the right Secret back first.

| What happened | A new or restarted pod | Way out |
|---|---|---|
| The Secret is missing or deleted | `ContainerCreating`; `kubectl -n port49 describe pod` says the Secret is not found | Put the Secret back from your secrets manager or a backup. The pod starts by itself. |
| Another CA is in it | `CrashLoopBackOff`; the log names both fingerprints | The same. |
| A file is missing, damaged, or the certificate and key are not a pair | `CrashLoopBackOff`; the log names the file | The same. |
| An older state of the Secret, from before `switch` | `CrashLoopBackOff`; the log says `is behind a promotion` | The same. |
| No copy of the CA exists anywhere | as above | Make a new CA, then forget the old one. Everyone signs in again (below). |

```text title="What the log says"
issuance: the issuing CA in /etc/port49/issuing-ca (sha256:...) is not the one the store records (sha256:..., by ...)
```

The first fingerprint is the Secret's, the second the store's. Either the Secret is wrong: put back the right one. Or, after a restore from an old snapshot,
the store is older than the last rotation: stop every broker, check that all read the same CA, then run `forget-issuing-ca.sh` with the second fingerprint.
Never put back a CA that leaked.

If no copy of the CA exists, [make a new one and forget the old](https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/#if-the-ca-is-lost).

See also [Rotate the issuing CA](https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/).

```text title="What the log says"
issuance: the store's issuing CA record kept changing under this start; start again
```

Two brokers started at once. Kubernetes starts it again.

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
stores.directory.etcd.daemon: its identity (CN=port49d): ... etcd's roles for port49 are not in force (auth disabled, ...)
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

[Ask port49d why](https://blanketfish.github.io/port49/latest/fix/nobody-can-log-in/#check-port49d). The answer says what it waits for.
<!-- --8<-- [end:troubleshoot] -->

## More

- [Install overview](https://blanketfish.github.io/port49/latest/install/)
- [Set up admin access](https://blanketfish.github.io/port49/latest/install/admin-access/)
- [Deployment design](https://github.com/blanketfish/port49/blob/main/docs/deployment-design.md): the
  volume root, the init containers and the smoke tests

`make kind-smoke` runs the chart in a kind cluster. The smokes run in CI (`.github/workflows/kind.yml`).
Locally they refuse to start on a host with a TPM or a security key (`/dev/tpm0`, `/dev/tpmrm0`, a Yubico
device on the USB bus), because the container is not an isolation boundary.
