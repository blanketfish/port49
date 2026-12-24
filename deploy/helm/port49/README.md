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
2. Make the sealing key with [`port49d key sealing`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-sealing). It encrypts what port49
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
4. Put the keys and certificates into the six Secrets that the chart reads:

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

    If people sign in with a certificate, add `--from-file=ca.crt="$HOME/port49-pki/client-ca.pem"` to the last one.

To check, list them:

```sh title="Where you run kubectl and helm"
kubectl -n port49 get secret
```

**You should see:** all six. Delete `~/port49-secrets` once your devices have their key and the offline copy is safe.

## 4. Write the config

1. Copy the starting policy and inventory:

    ```sh title="Where you run kubectl and helm"
    cp deploy/systemd/config/policy.yaml deploy/systemd/config/inventory.yaml .
    ```
2. In `policy.yaml`, change the key file `/etc/port49/keys/example-v1` to `/run/port49/keys/core_v1`, and replace `192.0.2.0/24` in
   [`key_groups`](https://blanketfish.github.io/port49/latest/reference/config/policy/#key_groups-match-cidr) with the network your devices connect from. port49d refuses a device
   outside it.
3. Leave `inventory.yaml` with its empty list, `devices: []`. A device goes in later, on its own setup page, so that port49d doesn't
   answer it while you change it. Devices from [NetBox or Nautobot](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/) come later too.
4. Write `values.yaml`. If you run your own etcd, name its members instead. In
   [`local_usernames`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#decision_log-local_usernames) put the name of your devices' local emergency account, so that
   you can find its logins in port49's log:

    ```yaml title="values.yaml"
    keys: {existingSecret: port49-device-keys}
    encryption: {existingSecret: port49-encryption}
    etcd:
      endpoints:
        - https://etcd-0.etcd.port49-etcd.svc:2379
        - https://etcd-1.etcd.port49-etcd.svc:2379
        - https://etcd-2.etcd.port49-etcd.svc:2379
      caSecret: port49-etcd-ca
      port49d: {existingSecret: port49-etcd-port49d}
      broker: {existingSecret: port49-etcd-broker}
    broker:
      tls: {existingSecret: port49-broker-tls}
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

**OIDC.** Add this, and leave `ca.crt` out of the Secret `port49-broker-tls`:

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
            principal_domains: ["example.com"]
        issuance: {}
```

- [`issuer`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-issuer): your provider's address
- [`client_id`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-client_id): the name you will register port49 under
- [`principal_claim`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_claim): `email` for Keycloak. For Entra ID,
  `preferred_username`, which is untested ([why](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/#set-it-up)).
- [`principal_domains`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_domains): the domains whose people may sign in

**Directory password.** Add this, and leave `ca.crt` out of the Secret. Add the `directory:` block from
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
`- {type: x509, trust_anchor_file: /etc/port49/broker/ca.crt}`, with `ca.crt` in the Secret and `certificate_status` as above.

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
    password the broker's log says its issuing CA is missing. Step 7 makes it.
3. Give your devices the external address of `port49-port49d`, never a node's. Give the broker's address the name that is in its
   certificate. We haven't tested the broker's `LoadBalancer`. An ingress works only if it
   passes TLS through.

If a pod doesn't start, see [port49 won't start](https://blanketfish.github.io/port49/latest/fix/wont-start-helm/).

## 7. Make the issuing CA

Only for OIDC and a directory password, which have `issuance: {}` in step 4. The broker signs a short-lived certificate for each person who
signs in, with a CA of its own.

!!! warning "Run `init-issuer` once"
    A second CA doesn't work with certificates from the first. If the CA is ever lost, restore it from a backup or another broker.

1. Run this script. It makes the CA with [`port49-broker init-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-issuer) on the
   first broker, copies it to the other, and restarts both. It never replaces a CA:

    ```sh title="Where you run kubectl and helm"
    deploy/helm/port49/scripts/copy-issuer.sh port49 port49 --from 0
    ```

**You should see:** a line `issuing as ... (sha256:...)` for each broker, with the same fingerprint.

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
- **TACACS+ over TLS.** `tlsListener.enabled` adds port 300 and needs `tlsListener.existingSecret`.
- **Several regions.** `examples/values-multi-region.yaml` gives the session store its own etcd per region.
- **Issuer discovery.** `issuerDiscovery.enabled` (off) binds `system:unauthenticated` to the issuer-discovery
  role for the whole cluster. Enable it in one release per cluster. See
  `examples/kubernetes/issuer-discovery.yaml`.

## Key versions

Adding a version of the TACACS+ keys, and the order that avoids a crash-loop: [Rotate a device key](https://blanketfish.github.io/port49/latest/operate/keys/device-key/).

Rotating the `encryption:` key: [What you have and when it expires](https://blanketfish.github.io/port49/latest/operate/keys/).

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

Break-glass revoke with no broker reachable: [Someone left or lost a laptop](https://blanketfish.github.io/port49/latest/operate/people/revoke/).

<!-- --8<-- [start:upgrade] -->
This page upgrades a Helm install of port49. At the end every pod runs the new version. A device that lists a second `port49d` uses it while the first restarts.

Read the [release notes](https://github.com/blanketfish/port49/releases) and
[Versions and upgrades](https://blanketfish.github.io/port49/latest/reference/versions/) first. They say whether
the release changes the roles, the values or the sealing key.

## 1. Check out the release

The chart comes from your checkout of the port49 repository. Check out a release, never a branch: `main` holds code that no
release has. Use the version from the release notes.

```sh title="Where you run kubectl and helm"
git fetch --tags
git checkout v<version>
```

## 2. Take a snapshot

Before the roles or the pods change, take a snapshot of etcd, as in
[Turn on backups](https://blanketfish.github.io/port49/latest/install/backups/). Note the
revision to go back to:

```sh title="Where you run kubectl and helm"
helm -n port49 history port49
```

## 3. Re-run the roles Job when the release notes say so

Do this before the upgrade: a new port49d can refuse to start for a grant the old roles lack. Make `roles.sh` again with
`port49d store-roles` of the new release, replace the `port49-etcd-roles` ConfigMap, and run the
etcd roles Job as in [step 5 of the install](https://blanketfish.github.io/port49/latest/install/helm/#5-give-port49-its-etcd-roles). port49d does not apply roles for you. It names `port49d store-roles` in its refusal for some missing
grants, but it does not check every grant.

## 4. Upgrade the release

A new release is a new chart version. Use `--reset-then-reuse-values` for it: it takes the new chart's defaults and puts
your own values on top. `--reuse-values` would keep the old chart's defaults, so a default that the new release adds would
be missing. It needs Helm 3.14 or later. Where you run `kubectl` and `helm`:

```sh title="Where you run kubectl and helm"
helm upgrade port49 deploy/helm/port49 -n port49 --reset-then-reuse-values
```

Pass the same `-f` and `--set` flags as the install if you leave this option out. If your values set
`config.broker.broker.client_ca_file`, the upgrade stops at once with a message: the chart now names the client CA
under `identity`, and the broker refuses both. Remove that key, or set `config.broker.broker.identity.humans`
to your own list. To check, run this where you run `kubectl`:

```sh title="Where you run kubectl and helm"
kubectl -n port49 rollout status statefulset/port49-port49d
kubectl -n port49 rollout status statefulset/port49-broker
kubectl -n port49 exec port49-port49d-0 -- port49d --version
```

Both rollouts complete, every pod is `Ready`, and the version is the new one. A pod that refuses its config
crash-loops and the rollout stops there; the pods not yet updated keep serving.
`kubectl -n port49 logs --previous <pod>` shows the refusal, the line `check-config` would print. The chart
has no step that runs `check-config` before the upgrade, so this stopped rollout is the check.

With `inventoryService.sync` filled, the same upgrade restarts `port49-inventory` too. Check it:

```sh title="Where you run kubectl and helm"
kubectl -n port49 rollout status statefulset/port49-inventory
kubectl -n port49 exec port49-inventory-0 -- port49-inventory --version
```

Logins go on while it restarts: port49d and the brokers keep the devices they have.

## 5. Go back if the new version won't start

Roll the release back to the revision you noted, then check out the old tag so that your checkout matches it:

```sh title="Where you run kubectl and helm"
helm -n port49 rollback port49 <revision>
git checkout v<old-version>
```

Don't roll back after a sealing key rotation: the earlier revision names a key file the rotation removed
([Rotate the sealing key](https://blanketfish.github.io/port49/latest/operate/keys/encryption-key/)). A values file with a
new key that the old port49d doesn't know is refused too, so use the old values. We haven't tested going back.

## 6. Keep a login from dropping during a rollout

A terminating port49d pod keeps serving for `port49d.preStopSeconds` (default 15) before it closes its
listeners, so the route to it is withdrawn first. Without the wait, a login that a router or load balancer
still sent to the pod is refused. The image has no shell, so the wait is the kubelet's own `sleep` action, which needs
Kubernetes 1.30 or later. On an older cluster set `port49d.preStopSeconds: 0`.

??? info "How we tested this"
    With MetalLB over BGP the route left the router 6.6 s after the listener closed
    ([L85](https://blanketfish.github.io/port49/latest/agents/lab-register/#l85) c, on kind). A rolling restart
    without the wait lost one login of 42 past its retry ([L85](https://blanketfish.github.io/port49/latest/agents/lab-register/#l85) d). With the 15 s wait it lost none (55 of 55).

`port49d.terminationGracePeriodSeconds` (default 60) must be at least the sleep plus 30, port49d's longest
drain. The chart refuses a smaller value.

## 7. Two groups of servers

Two server groups, for example a lab and production, are two releases in two namespaces with their own
Secrets and their own etcd. They share nothing. Upgrade one release, check it, then the other.
<!-- --8<-- [end:upgrade] -->

<!-- --8<-- [start:troubleshoot] -->
Use this page when a `port49d` or `port49-broker` pod won't start or won't become `Ready`. Start with the first section: it finds the
cause in one run. Every command here runs where you run `kubectl`.

## Find the cause

1. See which pod is unhappy and how:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get pods
    ```
2. For a pod in `CrashLoopBackOff`, read the log of its last start. The error names the file, field or reference that is wrong, never a value:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 logs --previous <pod>
    ```
3. For a pod stuck in `ContainerCreating`, `Pending` or `Init:...`, read its events:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 describe pod <pod>
    ```
4. Fix the cause. You don't need to restart the pod: Kubernetes starts it again by itself.

A `port49d` whose etcd is down at boot comes back on its own when etcd does.

Find your line below. Each case gives the message, what it means and what to do.

## A secret file is missing or unreadable

```text title="What the log says"
config: keys.k version 2 secret_ref file:...: lstat ...: no such file
```

The Secret `port49-device-keys` is there and has no entry of that name. Recreate the Secret with a `--from-file` entry for every
version the policy names ([Rotate a device key](https://blanketfish.github.io/port49/latest/operate/keys/device-key/)), or take the policy line that names it out.

A pod that stays in `ContainerCreating` for minutes is missing a Secret or ConfigMap it names. That is a kubelet event in `kubectl describe pod`, never a port49 line. Make the Secret from [step 3 of the install](https://blanketfish.github.io/port49/latest/install/helm/#3-make-the-secrets).

## A key file is missing after a restart

On Helm this is the same case as above. The device keys come from one Secret, so a missing file means a missing entry. If you sync them
from Vault, `kubectl get externalsecret` shows `SecretSyncedError`: the external secrets operator can't reach its store or a remote key. The Secret keeps its last data, so a new key
version never appears and port49d names the missing `secret_ref`. Run `kubectl describe externalsecret <name>` to see why.

## A directory above a key file can be written by others

Kubernetes mounts a Secret read-only with the mode the chart sets, so this does not happen on Helm.

## A key file is readable by a group the service isn't in

The chart mounts the device keys mode 0440 under `fsGroup`, so this does not happen on Helm.

## A secret file has an access-list entry for someone else

Kubernetes mounts a Secret itself, so this does not happen on Helm.

## etcd is too old

```text title="What the log says"
etcd at <url> is version <v>, below the floor port49 needs (3.4.24, 3.5.8 or 3.6): ...
```

Upgrade the etcd member that the line names. Every member is listed and checked.

## etcd can't be reached at boot

```text title="What the log says"
a store refusal after start_timeout (30 s unless you set it)
```

`port49d` is not `Ready`, or restarts right after an install or a node restart. etcd was unreachable at the start. The pod starts again by itself. Bring etcd up.

## The broker refuses its issuing CA

All lines are in `kubectl -n port49 logs --previous <broker pod>`.

```text title="What the log says"
issuance: this broker's issuing CA (...) is not the one the store records (...)
```

The brokers disagree on the CA. Copy from a broker that holds the CA the store records, onto one that holds none: `copy-issuer.sh <ns> <release> --from <ordinal> --to <ordinal>`. The script never overwrites a CA: onto a broker that holds a different one it refuses and names both. Never run `init-issuer` again, and not `forget-issuer`.

```text title="What the log says"
issuance: the store's issuing CA record kept changing under this start; start again
```

Two brokers wrote the record at once. Nothing to do: the pod starts again by itself.

```text title="What the log says"
issuance: this broker's issuing CA (<fingerprint>) is behind a promotion: the store records <fingerprint>, promoted from it by <broker> at <time>. Copy issuing-ca.pem, issuing-ca.key and issuing-ca-previous.pem from that broker into broker.state_dir, then start
```

This broker missed a CA rotation. `copy-issuer.sh` can't fix it: it never overwrites a broker's CA, and this broker holds the old one. Copy the three files by hand:

1. Find the broker the line names, and the two PVCs. The chart's StatefulSet is `<release>-broker`. It makes one claim per ordinal, `data-<release>-broker-<ordinal>`, and the files live in `state/` inside it.
2. Start a throwaway debug pod for each PVC. The claims are `ReadWriteOnce`, which only one node can mount: set each debug pod's `nodeName` to the node of the broker pod that holds that claim, or the debug pod stays pending. The port49 image has no shell, so use an image that has one, such as a throwaway alpine pod.
3. Read the three files off the source broker's claim, mounted `readOnly: true`. `kubectl exec ... -- tar c -C /s/state issuing-ca.pem issuing-ca.key issuing-ca-previous.pem` streams them. Write them into `state/` on the crash-looping broker's claim, with owner 65532:65532 and mode 0600.
4. Delete the debug pods and let the broker start. Compare the `issuing as ... (sha256:<fingerprint>)` line on every broker. The fingerprints must be identical.

Do not run `init-issuer` on this broker: it would make a different CA. Do not run `forget-issuer`: every certificate the old CA issued would stop working. The [key rotation page](https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/) has the other refusals.

## The broker can't write its state directory

```text title="What the log says"
broker.state_dir /var/lib/port49-broker/state cannot be written by this process (uid 65532): no space left on device; ...
broker.state_dir /var/lib/port49-broker/state cannot be written by this process (uid 65532): ... read-only file system; ...
```

For `no space left on device`, the volume is full. Grow `broker.state.size` if the storage class allows expansion, or free space. For `read-only file system`, the volume or its mount is read-only: use a read-write one. A volume with the wrong owner never gets this far: the init container fails the pod with `Init:Error` (below).

## store-roles refuses and prints no commands

[`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) exits 1 with an error and no commands in three cases. Fix the one the error names:

1. The two components share a certificate name. etcd names each login after the certificate's common name, so the broker and `port49d` need different ones. Issue the broker a client certificate with the common name `port49-broker`, and `port49d` one with `port49d`.
2. Their configs name different prefixes. Set the same etcd `prefix` in `port49d.yaml` and `port49-broker.yaml`.
3. A name holds a character that is unsafe in a shell. Rename it, using letters, digits, `-`, `_` and `.`.

## No pod is ever created

The StatefulSet's events say `violates PodSecurity`. See them with:

```sh title="Where you run kubectl and helm"
kubectl -n <ns> describe statefulset <name>
```

The namespace enforces `restricted`. The data-dir init runs as root (it makes the volume's root 3770 and the data directory 0700), so the namespace must be `baseline`:

```sh title="Where you run kubectl and helm"
kubectl label --overwrite ns <ns> pod-security.kubernetes.io/enforce=baseline
```

## A pod is Pending

A named PVC is missing or unbound, or nothing can be scheduled. `kubectl describe pod <pod>` says which.

## A pod shows Init:Error or Init:CrashLoopBackOff

`kubectl describe` shows only the exit code. Read the init container's log:

```sh title="Where you run kubectl and helm"
kubectl -n port49 logs <pod> -c data-dir
kubectl -n port49 logs <pod> -c data-dir-owner
```

- `data-dir-owner` names a path: a file in the data directory belongs to another uid. Run the `chown -R 65532:65532 ...` it prints.
- It names a directory that may be mode 0000: run `chmod u+rwx` on it as root on the volume, then restart.
- `data-dir` says the data directory is a symlink: someone replaced it. Inspect and remove the link.
- Otherwise the root init failed and its log names the command: usually a PVC that refuses chown, or a namespace policy that drops its capabilities.

## A pod is running but not Ready

Ask it why. The body says (`starting`, `waiting for the store`, `draining`). It does not name the store: `port49d store-status` does.

```sh title="Where you run kubectl and helm"
kubectl -n port49 port-forward port49-port49d-0 9049:9049 &
curl 127.0.0.1:9049/readyz
```
<!-- --8<-- [end:troubleshoot] -->

## More

- [Install overview](https://blanketfish.github.io/port49/latest/install/)
- [Set up admin access](https://blanketfish.github.io/port49/latest/install/admin-access/)
- [Deployment design](https://github.com/blanketfish/port49/blob/main/docs/deployment-design.md): the
  volume root, the init containers and the smoke tests

`make kind-smoke` runs the chart in a kind cluster. The smokes run in CI (`.github/workflows/kind.yml`).
Locally they refuse to start on a host with a TPM or a security key (`/dev/tpm0`, `/dev/tpmrm0`, a Yubico
device on the USB bus), because the container is not an isolation boundary.
