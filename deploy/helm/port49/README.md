# port49 Helm chart

The chart runs `port49d` and `port49-broker` as two StatefulSets, a PVC per replica, against an etcd you
supply.

<!-- --8<-- [start:install] -->
This page installs port49 on Kubernetes with the Helm chart. At the end you have `port49d` and the broker running on your
own etcd, and one person logging in to one device. You need a cluster, `kubectl` and `helm`, and an etcd you can reach.

The [Install overview](https://blanketfish.github.io/port49/latest/operate/deploy/) lists what to have
ready.

Run every command on the machine where you run `kubectl` and `helm`, from the repository root, unless a step says otherwise. You need a cluster, `kubectl` and `helm`, and a namespace for
the release (the examples use `port49`).

## 1. Create the Secrets

Keep the files with keys outside the repository, so that no key gets into a commit. On that machine, as yourself, run
[`port49d key device`](https://blanketfish.github.io/port49/latest/reference/commands/#port49d-key-device) and then [`port49d key sealing`](https://blanketfish.github.io/port49/latest/reference/commands/#port49d-key-sealing).
The first makes the key for TACACS+, which encrypts the traffic between a device and port49d. Neither needs root, and the
sealing command also writes a `broker-encryption.key` that this chart does not use:

```sh title="Where you run kubectl and helm"
mkdir -m 0700 ~/port49-secrets
port49d key device core_v1 --dir ~/port49-secrets --device-owner "$(id -un)" --device-group "$(id -gn)"
port49d key sealing --dir ~/port49-secrets --daemon-user "$(id -un)" --broker-user "$(id -un)"
```

Put the certificates and their keys into `~/port49-secrets` too, under the names below. Create each Secret with
`--from-file`, never `--from-literal`, so no secret reaches a shell history or a process list:

```sh title="Where you run kubectl and helm"
kubectl -n port49 create secret generic port49-device-keys \
  --from-file=core_v1="$HOME/port49-secrets/core_v1"
kubectl -n port49 create secret generic port49-encryption \
  --from-file=encryption.key="$HOME/port49-secrets/encryption.key"
kubectl -n port49 create secret generic port49-etcd-ca \
  --from-file=ca.crt="$HOME/port49-secrets/etcd-ca.crt"
kubectl -n port49 create secret generic port49-etcd-port49d \
  --from-file=tls.crt="$HOME/port49-secrets/port49d.crt" \
  --from-file=tls.key="$HOME/port49-secrets/port49d.key"
kubectl -n port49 create secret generic port49-etcd-broker \
  --from-file=tls.crt="$HOME/port49-secrets/broker-etcd.crt" \
  --from-file=tls.key="$HOME/port49-secrets/broker-etcd.key"
kubectl -n port49 create secret generic port49-broker-tls \
  --from-file=tls.crt="$HOME/port49-secrets/broker.crt" \
  --from-file=tls.key="$HOME/port49-secrets/broker.key" \
  --from-file=ca.crt="$HOME/port49-secrets/client-ca.crt"
```

The `port49-device-keys` Secret holds one entry per version of the TACACS+ keys. Give each version its own name, such
as `core_v1` and `core_v2`; the policy's `secret_ref` points at it. Never overwrite a version that is still in
use. The encryption key is 32 bytes, the same in both pods. To check, run `kubectl -n port49 get secret`. All
six are listed.

Then save `~/port49-secrets` with your other secrets, and delete it here. Keep the sealing key as long as any backup:
without it, nobody can open the backup's records.

To sync the TACACS+ keys from Vault instead, use `examples/external-secret.yaml`: one Secret key per version
(`core_v1`, `core_v2`), each from its own remote key, so adding a version adds a remote key and an entry.

!!! warning "A ClusterSecretStore can be read from every namespace"
    The example's store is a namespaced `SecretStore`, usable only from the release's namespace. A
    cluster-wide `ClusterSecretStore` without `conditions` lets anyone who can create an ExternalSecret
    anywhere read the TACACS+ keys through your Vault role. `examples/external-secret-clusterstore.yaml`
    shows the option, with the namespace named.

## 2. Bring up etcd

port49 does not create or run etcd. `examples/etcd/` is a three-member example (the kind smoke runs it with
its init Job). port49 needs three members, etcd 3.4.24, 3.5.8 or 3.6 or later, and its own cluster.

!!! info "etcd's disk"
    etcd needs sustained WAL fsync p99 under 10 ms. See
    [Requirements](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd-disk).

To check, run `kubectl -n port49-etcd get pods`. All three members are `Ready`.

## 3. Apply port49's etcd roles

On the machine where you run `kubectl`, make the roles script from your two configs with [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/#port49d-store-roles). Use local copies of both, taken from the `port49d.yaml` and
`port49-broker.yaml` keys of the chart's two config ConfigMaps in `helm template` output, with the broker's etcd
`cert_file` and `key_file` pointing at `port49-etcd-broker`'s own `tls.crt` and `tls.key`, because
`store-roles` refuses two components with one CN:

```sh title="Where you run kubectl and helm"
port49d store-roles --config port49d.yaml --broker-config port49-broker.yaml > roles.sh
kubectl -n port49-etcd create configmap port49-etcd-roles --from-file=roles.sh
kubectl -n port49-etcd apply -f deploy/helm/port49/examples/etcd/etcd-init-job.yaml
```

The Job applies the output as etcd's root and enables auth. Its header comment says which Secrets it
needs. To check, run `kubectl -n port49-etcd wait --for=condition=complete job/etcd-init --timeout=300s`.
The Job completes.

## 4. Install the chart

```sh title="Where you run kubectl and helm"
helm install port49 deploy/helm/port49 -n port49 \
  --set keys.existingSecret=port49-device-keys \
  --set encryption.existingSecret=port49-encryption \
  --set etcd.caSecret=port49-etcd-ca \
  --set etcd.port49d.existingSecret=port49-etcd-port49d \
  --set etcd.broker.existingSecret=port49-etcd-broker \
  --set broker.tls.existingSecret=port49-broker-tls \
  --set 'etcd.endpoints={https://etcd-0:2379,https://etcd-1:2379,https://etcd-2:2379}' \
  --set-file policy=policy.yaml --set-file inventory=inventory.yaml
```

The chart pulls `ghcr.io/blanketfish/port49` at the chart's version. To check that the release workflow
built that image (this needs the `gh` CLI, logged in), run this where you run `kubectl` and `helm`:

```sh title="Where you run kubectl and helm"
gh attestation verify oci://ghcr.io/blanketfish/port49:<version> --repo blanketfish/port49
```

It prints `Verification succeeded`.

Four values are required:

1. `etcd.endpoints`: every member, at least three. The schema refuses fewer, a repeated or non-https
   member, and an empty Secret name. A client given one URL has no failover.
2. `keys.existingSecret`: mounted whole at `/run/port49/keys`, in port49d's pod only, mode 0440 under
   `fsGroup`.
3. `encryption.existingSecret` and `encryption.id`: mounted in both pods.
4. `policy` and `inventory`, with `--set-file`. Without a policy port49d refuses to start. If your devices are in NetBox or
   Nautobot, leave `inventory` out and add the two flags from
   [First sync](https://blanketfish.github.io/port49/latest/operate/first-sync/) instead.

The release namespace must enforce Pod Security `baseline`. The volume setup's root init container uses `CHOWN`,
`FOWNER` and `FSETID` only, all in `baseline`'s list. A namespace enforcing `restricted` refuses it, so no pod is
created. To label the namespace, run this where you run `kubectl`:

```sh title="Where you run kubectl and helm"
kubectl label --overwrite ns port49 pod-security.kubernetes.io/enforce=baseline
```

The chart does not set this label itself. The namespace belongs to the cluster admin, and a chart should not
loosen its own security level.

Then pick the sign-in backend.

=== "OIDC"

    Add `-f deploy/helm/port49/examples/values-issuance.yaml` to the install, with the issuer, client and
    domain replaced. The values replace the chart's `humans` list, so keep the `x509` entry in it if people
    also sign in with client certificates, or the broker stops accepting them.
    [OIDC sign-in](https://blanketfish.github.io/port49/latest/admin/sign-in/oidc/) has the block.

=== "Client certificate (x509)"

    The chart trusts `ca.crt` from `broker.tls.existingSecret` for client certificates and asks each
    certificate's own OCSP responder. If your CA has none, set `crls:` under
    `config.broker.broker.certificate_status` before the first sign-in.
    [Client certificates](https://blanketfish.github.io/port49/latest/admin/sign-in/x509/) has the block.

=== "Directory password"

    [Directory password](https://blanketfish.github.io/port49/latest/admin/sign-in/directory-password/)
    and [The directory](https://blanketfish.github.io/port49/latest/admin/directory/) have the blocks and the
    Helm values.

Name your devices' break-glass account, so that its logins are readable in the
[decision log](https://blanketfish.github.io/port49/latest/reference/decision-log/#usernames-port49d-doesnt-know).
Put this in a values file (here `values.yaml`) and add it to the install with `-f`:

```yaml title="values.yaml"
config:
  port49d:
    decision_log: {local_usernames: [breakglass]}
```

To check, run this where you run `kubectl`:

```sh title="Where you run kubectl and helm"
kubectl -n port49 get pods
kubectl -n port49 port-forward <release>-port49d-0 9049:9049 &
curl -fsS 127.0.0.1:9049/readyz
```

Every pod is `Ready` and `/readyz` prints `serving`. A schema refusal names the value at fault before
anything is created. Then run, where you run `kubectl`:

```sh title="Where you run kubectl and helm"
kubectl -n port49 logs <release>-port49d-0 | grep 'at or above the floor'
```

The line names every etcd member and the floor (3.4.24, 3.5.8 or 3.6).

## 5. The issuing CA

Only when issuance is on (the OIDC and directory password tabs turn it on). It needs
`-f examples/values-issuance.yaml` first, so that `broker.identity.issuance` is set: `init-issuer` refuses a
broker without it. Every broker must hold the same issuing CA, or it refuses to start against the store's
record of it. After the first install run, once, where you run `kubectl`:

```sh title="Where you run kubectl and helm"
deploy/helm/port49/scripts/copy-issuer.sh port49 port49 --from 0
```

`--from` names the broker whose CA is the one to keep. If no broker holds a CA, the script makes one in a
one-shot pod. It copies the CA to each other broker, refuses to overwrite a different one (naming both
sha256s), restarts the brokers and prints each pod's `issuing as` log line.

To check, compare those lines. The `(sha256:...)` fingerprint is the same on every broker.

A broker whose volume was lost gets its CA from one that has it, never from [`init-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-broker-init-issuer). Run this where you run `kubectl`:

```sh title="Where you run kubectl and helm"
deploy/helm/port49/scripts/copy-issuer.sh port49 port49 --from 1 --to 0
```

!!! warning "Do not run forget-issuer"
    It removes the store's record of the CA, and every certificate issued under the old CA stops working.
    It is for the case where every broker lost the CA and no copy exists. The command is
    `port49-broker forget-issuer --current sha256:<fingerprint>`, with the fingerprint a broker's start line
    prints, and a record that holds a different CA is kept. After it, run `init-issuer` on one broker and copy
    the CA to the others. Stop every broker on the store before starting one on another CA.

## 6. Create the enrollment store

Only for directory password sign-in. Adapt the names in `examples/init-enrollments-job.yaml` to your values,
then run, where you run `kubectl` (this is [`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-broker-init-enrollments) in a Job):

```sh title="Where you run kubectl and helm"
kubectl -n port49 apply -f deploy/helm/port49/examples/init-enrollments-job.yaml
kubectl -n port49 wait --for=condition=complete job/port49-init-enrollments --timeout=300s
```

The Job completes. A broker that is already running finds the new store within 30 seconds, and until then
its sign-ins answer `enrollment_store_lost`.

!!! warning "Run this once, by hand. Never as a Helm hook or an init container."
    1. It refuses when a store already exists, so every run after the first would fail.
    2. A lost store would be hidden. A hook that creates the store would make an empty one, and every
       enrolled person would lose their authenticator. Without it, the broker says `enrollment_store_lost`
       and you restore with `port49 directory import`.

## 7. Set up admin access

Until you do, every admin command (`port49 revoke`, `port49 directory ...`) is refused with a 503. Only the
offline revoke still works, with the brokers scaled to 0: [Break-glass](https://blanketfish.github.io/port49/latest/admin/revocation/#break-glass) has
the script. Each admin needs a security key, so do this before you need it.

1. The broker's side is already done. The image carries Yubico's certificates, and the chart names them as
   the broker's `attestation_roots_file`. They are how the broker checks that an admin's key is a genuine
   YubiKey. To trust other makers' keys too, put a file of Yubico's certificates plus theirs in a ConfigMap as
   `attestation-roots.pem`, name it with `broker.attestationRootsConfigMap`, and run `helm upgrade`.
2. Grant the `revoke_others` and `lift_revocations` rights to your admins in the policy.
3. On an admin's workstation, log in with the security key ([`port49 login`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-login)) and run the harmless check below. It asks for a
   touch. Look for the answer `no such revocation is in force`:

    ```sh title="On your workstation"
    port49 login
    port49 revoke --lift --principal user:nobody@example.com
    ```

[Admin access](https://blanketfish.github.io/port49/latest/admin/admin-access/) has the policy lines.

## 8. Expose port 49

port49d admits a device by the address it sees, so the device's source address must reach it unrewritten.
`service.type` defaults to LoadBalancer with `externalTrafficPolicy: Local`. Keep `Local`. With `Cluster`, port49d sees a
pod-network address or a node's address, and every login fails.

Under `Local`, give devices the LoadBalancer address, not a node's address. A pod that moves leaves its old node
answering nothing. MetalLB in BGP mode advertises the address only from nodes with a ready pod.

For an anycast address, set `service.anycast.enabled: true` and `service.anycast.address`. The chart then
requires `service.type: LoadBalancer`, `externalTrafficPolicy: Local` and `port49d.preStopSeconds` of at
least 15, and refuses anything else.

We haven't tested a cloud load balancer.

??? info "How we tested this"
    On kind, with kube-proxy in iptables mode, a device outside every node and a NodePort Service
    ([L39](https://blanketfish.github.io/port49/latest/reference/lab-register/#l39)):

    | Setting, and where the device dials | Result |
    |---|---|
    | `Cluster`, a node running the pod | fails: the source port49d sees is a pod-network address |
    | `Cluster`, a node not running the pod | fails: the source is that node's own address |
    | `Local`, a node running the pod | works: port49d sees the device's own address |
    | `Local`, a node not running the pod | times out, and port49d logs nothing |

    That MetalLB advertises the address only from nodes with a ready pod was measured in
    [L85](https://blanketfish.github.io/port49/latest/reference/lab-register/#l85). The mounted key files' mode under
    `fsGroup` was measured on kind in [L82](https://blanketfish.github.io/port49/latest/reference/lab-register/#l82).

To check, run a TACACS+ login from a device. `port49d` logs the device's own address, and the decision log
holds a `redeem` record with `verdict: permit`.

## 9. Enable the backups

The chart ships one backup CronJob, for the enrollment store, and an example for the etcd snapshot. Both
are off until you turn them on, and both need a PVC of yours for the files.

1. The etcd snapshot: adapt `examples/backup-cronjob.yaml` (its names, the PVC and the Secret with etcd's
   root certificate) and apply it with `kubectl -n port49 apply -f`.
2. Only for directory password sign-in, the enrollments export, where you run `helm`:

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
      --set backup.enrollments.enabled=true --set backup.enrollments.claimName=<your PVC>
    ```

To check, run each once by hand and wait for it, where you run `kubectl`:

```sh title="Where you run kubectl and helm"
kubectl -n port49 create job snapshot-check --from=cronjob/port49-etcd-snapshot
kubectl -n port49 wait --for=condition=complete job/snapshot-check --timeout=300s
kubectl -n port49 create job export-check --from=cronjob/port49-enrollments-export
kubectl -n port49 wait --for=condition=complete job/export-check --timeout=300s
```

Both Jobs complete. [Backup and restore](https://blanketfish.github.io/port49/latest/operate/backup-and-restore/) says what else to keep, and
[Back up with Velero](https://blanketfish.github.io/port49/latest/operate/helm/velero/) covers the volumes.

## 10. First device and first login

Add the device to `inventory.yaml` and upgrade the release with it, as in
[Upgrade with Helm](https://blanketfish.github.io/port49/latest/operate/helm/upgrade/#5-change-the-policy-or-the-inventory). If your devices are in
NetBox or Nautobot, do [First sync](https://blanketfish.github.io/port49/latest/operate/first-sync/)
instead. Then log in as a person ([Log in](https://blanketfish.github.io/port49/latest/use/login/)). To
check, run this on your workstation:

```sh title="On your workstation"
port49 ssh <device> -- show version
```

The command prints the device's output, and the decision log holds a `redeem` record with
`verdict: permit`.

## Optional steps

The details of each are under
[Chart options](https://github.com/blanketfish/port49/blob/main/deploy/helm/port49/README.md#chart-options)
in the chart README.

- Devices from NetBox or Nautobot: [First sync](https://blanketfish.github.io/port49/latest/operate/first-sync/), with `inventoryService`.
- TACACS+ over TLS on port 300: `tlsListener.enabled`, with [TLS](https://blanketfish.github.io/port49/latest/operate/tls/).
- Alerts and scraping: `prometheusRule.enabled: true`, with [Monitoring](https://blanketfish.github.io/port49/latest/operate/monitoring/).
- Several regions: [Stores](https://blanketfish.github.io/port49/latest/operate/stores/#several-regions).
- Secrets from Vault or another store: [Secrets](https://blanketfish.github.io/port49/latest/operate/secrets/).
- The volumes with Velero: [Back up with Velero](https://blanketfish.github.io/port49/latest/operate/helm/velero/).
- Autoscaling: `autoscaling.enabled` renders an HPA.
- Issuer discovery: `issuerDiscovery.enabled` binds `system:unauthenticated` cluster-wide. Enable it in one
  release per cluster.
<!-- --8<-- [end:install] -->

## Chart options

- **Autoscaling.** `autoscaling.enabled` renders an HPA on the `port49_connections` Pods metric. It needs a
  metrics adapter you provide. A scale-down leaves the removed pod's spool on its PVC, so drain it before
  deleting the PVC. Scaling down or deleting the release retains the PVCs.
- **Alerts and scraping.** `prometheusRule.enabled: true` renders the alert rules and a `PodMonitor` per
  workload that sets `job` to `port49d`, `port49-broker` and, if it runs, `port49-inventory`. Both need the Prometheus Operator's CRDs, and
  `prometheusRule.labels` must be the ones your Prometheus selects on. The metrics ports (9049, 9050 and 9051)
  listen on every pod address: admit only your Prometheus and the kubelet with a NetworkPolicy. The chart
  renders none.
- **Devices from NetBox or Nautobot.** `inventoryService.sync` adds port49-inventory, and port49d and the brokers take their devices from it
  in place of `inventory`. `examples/values-inventory.yaml` has a filled one. [First sync](https://blanketfish.github.io/port49/latest/operate/first-sync/)
  has the steps. Only the service's pod mounts the Secret with the signing key. Whoever may run `kubectl exec` in that pod can allow
  [held changes](https://blanketfish.github.io/port49/latest/admin/inventory/#held-changes).
- **TACACS+ over TLS.** `tlsListener.enabled` adds port 300 and needs `tlsListener.existingSecret`.
- **Several regions.** `examples/values-multi-region.yaml` gives the session store its own etcd per region.
- **Issuer discovery.** `issuerDiscovery.enabled` (off) binds `system:unauthenticated` to the issuer-discovery
  role for the whole cluster. Enable it in one release per cluster. See
  `examples/kubernetes/issuer-discovery.yaml`.

## Key versions

Adding a version of the TACACS+ keys, and the order that avoids a crash-loop: [Key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/#device-keys).

Rotating the `encryption:` key: [Key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/).

Mounts, the secret-file rule and the secret agents that were measured: [Secrets](https://blanketfish.github.io/port49/latest/operate/secrets/).

Backup CronJobs and Velero: [Backup and restore](https://blanketfish.github.io/port49/latest/operate/backup-and-restore/).

## Velero checks

Velero skips a hostPath volume with only a warning, and the backup still reads Completed. List the volumes
backed by hostPath (a claim and its path per line; no output means none), and move any that appear:

<!-- l89:hostpath:begin -->
```sh title="Where you run kubectl and helm"
kubectl get pv -o jsonpath='{range .items[*]}{.spec.claimRef.namespace}/{.spec.claimRef.name} {.spec.hostPath.path}{"\n"}{end}' \
  | grep -E '^(port49|port49-etcd)/' | awk 'NF == 2'
```
<!-- l89:hostpath:end -->

After every backup, check each claim in both namespaces by name, not by count. This prints every claim
without a completed pod volume backup (it assumes StatefulSet claim names, `<volume>-<pod>`, as the chart
and the etcd example use), and nothing is the pass:

<!-- l89:claims:begin -->
```sh title="Where you run kubectl and helm"
backup=<the backup's name>
comm -23 \
  <(kubectl get pvc -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' | grep -E '^(port49|port49-etcd)/' | sort) \
  <(kubectl -n velero get podvolumebackups -l velero.io/backup-name=$backup \
      -o jsonpath='{range .items[?(@.status.phase=="Completed")]}{.spec.pod.namespace}/{.spec.volume}-{.spec.pod.name}{"\n"}{end}' | sort)
```
<!-- l89:claims:end -->

[L89](https://blanketfish.github.io/port49/latest/reference/lab-register/#l89) runs these two commands verbatim, from this file, in CI after its backup (lab-kind run 41870212174): each printed nothing on a good backup, and with a claim no pod mounts the second printed exactly that claim.

Break-glass revoke with no broker reachable: [Revoking access](https://blanketfish.github.io/port49/latest/admin/revocation/).

<!-- --8<-- [start:upgrade] -->
Read the [release notes](https://github.com/blanketfish/port49/releases) and
[Versions and upgrades](https://blanketfish.github.io/port49/latest/operate/versions/) first. They say whether
the release changes the roles, the values or the sealing key.

## 1. Upgrade the release

Where you run `kubectl` and `helm`:

```sh title="Where you run kubectl and helm"
helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values
```

Pass the same `-f` and `--set` flags as the install if you do not use `--reuse-values`. If your values set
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

## 2. Re-run the roles Job when the release notes say so

Make `roles.sh` again with `port49d store-roles`, replace the `port49-etcd-roles` ConfigMap, and run the
etcd roles Job as in the install. port49d does not apply roles for you. It refuses to start for some missing
grants and names `port49d store-roles` in the line, but it does not check every grant.

## 3. Keep a login from dropping during a rollout

A terminating port49d pod keeps serving for `port49d.preStopSeconds` (default 15) before it closes its
listeners, so the route to it is withdrawn first. Without the wait, a login that a router or load balancer
still sent to the pod is refused. The image has no shell, so the wait is the kubelet's own `sleep` action, which needs
Kubernetes 1.30 or later. On an older cluster set `port49d.preStopSeconds: 0`.

??? info "How we tested this"
    With MetalLB over BGP the route left the router 6.6 s after the listener closed
    ([L85](https://blanketfish.github.io/port49/latest/reference/lab-register/#l85) c, on kind). A rolling restart
    without the wait lost one login of 42 past its retry ([L85](https://blanketfish.github.io/port49/latest/reference/lab-register/#l85) d). With the 15 s wait it lost none (55 of 55).

`port49d.terminationGracePeriodSeconds` (default 60) must be at least the sleep plus 30, port49d's longest
drain. The chart refuses a smaller value.

## 4. Two groups of servers

Two server groups, for example a lab and production, are two releases in two namespaces with their own
Secrets and their own etcd. They share nothing. Upgrade one release, check it, then the other.

## 5. Change the policy or the inventory

Where you run `kubectl` and `helm`:

```sh title="Where you run kubectl and helm"
helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values \
  --set-file policy=policy.yaml --set-file inventory=inventory.yaml
```

This restarts no pod. **It takes up to about 2 minutes:** Kubernetes first updates the files in the pods, then port49d and the
brokers read them and need two equal reads, 5 seconds apart.

**`helm upgrade` succeeds even if port49 refuses the new file.** To see whether a policy is in force, look for its hash in every
pod's log:

```sh title="Where you run kubectl and helm"
sha256sum policy.yaml
for pod in port49-port49d-0 port49-port49d-1 port49-broker-0 port49-broker-1; do
  kubectl -n port49 logs "$pod" | grep -E 'policy (and inventory )?reload|is the policy in force again' | tail -n 1
done
```

`reloaded` or `in force again` with that hash means that it is. `refused` gives the reason. A pod that started after the edit has no such line,
because it read the file at its start. After a refusal, the policy before it stays in force, logins go on, and the alert
[port49_policy_file_refused](https://blanketfish.github.io/port49/latest/reference/alerts/#port49_policy_file_refused) fires after
5 minutes. For an inventory, look for `inventory reload` instead. The metric `port49_inventory_file_refused` is 1 while port49
refuses one. Fix the file and upgrade again. Don't restart port49d to push it through: at a start it doesn't compare the file
with the one before, so it can lock out every device that the file leaves out.

| You change | What happens |
|---|---|
| `policy`, `inventory` | No restart. port49d and the brokers read the file again. |
| `inventory`, with `inventoryService.sync` filled | Nothing. The devices come from NetBox or Nautobot. |
| `inventoryService` and `config.inventory` | port49-inventory restarts. Logins go on. |
| `inventoryService.signingPublicKey` or `inventoryService.url` | port49d and the brokers restart, one after the other. Follow [A lost or leaked inventory key](https://blanketfish.github.io/port49/latest/operate/inventory-keys/). |
| A device key in its Secret | No restart. Follow [Key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/#device-keys). |
| `config.port49d`, and values that end up in `port49d.yaml` | port49d's pods restart, one after the other. |
| `config.broker`, and values that end up in `port49-broker.yaml` | The brokers restart, one after the other. |

A change of the policy and of the config in one upgrade is a restart, so do the policy first, and the config once the new policy is in force.
<!-- --8<-- [end:upgrade] -->

<!-- --8<-- [start:troubleshoot] -->
To see why a pod is in `CrashLoopBackOff`, run `kubectl logs --previous <pod>`. The error names the file,
field or reference that is wrong, never a value.

## What you see

| You see | Look at | Cause and action |
|---|---|---|
| Pod `CrashLoopBackOff` | `kubectl logs --previous <pod>` | The config or a Secret is wrong; the log names the field or reference, never its value. |
| A port49d pod crash-loops with `config: keys.k version 2 secret_ref file:...: lstat ...: no such file` | `kubectl logs --previous <pod>` | The device keys Secret is there and has no entry of that name. Recreate the Secret with a `--from-file` entry for every version the policy names ([Key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/#device-keys)), or take the policy line that names it out. |
| Pod `ContainerCreating` for minutes | `kubectl describe pod <pod>` (the Events) | A named Secret or ConfigMap is missing: a kubelet event, never a port49 line. |
| Pod `Pending` | `kubectl describe pod <pod>` | A named PVC is missing or unbound, or nothing can be scheduled. |
| port49d refuses to start naming etcd and a version | `kubectl logs --previous <pod>` | A member is below the floor (3.4.24, 3.5.8 or 3.6); upgrade etcd. Every member is listed and checked. |
| A broker pod restarts once with `issuance: the store's issuing CA record kept changing under this start; start again` | `kubectl logs --previous <pod>` | Two brokers wrote the issuer record at once. Nothing to do: the pod starts again by itself. |
| port49d is not Ready or restarts right after an install or a node restart, with a store refusal after `start_timeout` (30 s unless you set it) | `kubectl logs --previous <pod>` | etcd was unreachable at the start. The pod starts again by itself; bring etcd up. |
| Not Ready, running | `curl :9049/readyz` through a port-forward | Not serving yet: the body says why (`starting`, `waiting for the store`, `draining`). It does not name the store; `port49d store-status` does. |
| A broker pod crash-loops with `broker.state_dir /var/lib/port49-broker/state cannot be written by this process (uid 65532): no space left on device; ...` or `... read-only file system; ...` | `kubectl logs --previous <pod>` | `no space left on device`: the volume is full. Grow `broker.state.size` if the storage class allows expansion, or free space. `read-only file system`: the volume or its mount is read-only; use a read-write one. A volume with the wrong owner never gets this far: the init container fails the pod with `Init:Error` (see that row). |
| `<release>-inventory-0` is not Ready | `kubectl logs <release>-inventory-0` | It has no devices yet, because no sync has worked. The log says why. On a running install, logins go on. On a new one, port49d and the brokers wait for it. |
| port49-inventory says it can't open its saved inventory | `kubectl logs <release>-inventory-0` | Follow [If port49-inventory doesn't start](https://blanketfish.github.io/port49/latest/operate/inventory-keys/#service-does-not-start). Logins go on. |
| Admin call 503 | the broker log | The roots file is missing or unreadable. With `broker.attestationRootsConfigMap` set, check the ConfigMap holds `attestation-roots.pem`; unset, the image's file is used, so check the image is the release's. After you edit only the ConfigMap's contents, restart the brokers (`kubectl rollout restart statefulset/<release>-broker`); naming a different ConfigMap changes the config, so `helm upgrade` restarts them. |
| No pod is ever created; the StatefulSet's events say `violates PodSecurity` | `kubectl -n <ns> describe statefulset <name>` | The namespace enforces `restricted`. The data-dir init runs as root (it makes the volume's root 3770 and the data directory 0700), so the namespace must be `baseline`: `kubectl label --overwrite ns <ns> pod-security.kubernetes.io/enforce=baseline`. |
| Pod `Init:Error` or `Init:CrashLoopBackOff` | `kubectl logs <pod> -c data-dir` and `-c data-dir-owner` (`describe` shows only the exit code) | `data-dir-owner` naming a path: a file in the data directory belongs to another uid; run the `chown -R 65532:65532 ...` it prints. Naming a directory that may be mode 0000: `chmod u+rwx` it as root on the volume, then restart. `data-dir` saying the data directory is a symlink: someone replaced it; inspect and remove the link. Otherwise the root init failed and its log names the command: usually a PVC that refuses chown, or a namespace policy that drops its capabilities. |
| Brokers disagree on the CA, or one refuses to start on it | the broker's `issuing as` log line; `copy-issuer.sh` output | Copy from a broker that holds the CA the store records, onto one that holds none: `copy-issuer.sh <ns> <release> --from <ordinal> --to <ordinal>`. It never overwrites a CA: onto a broker that holds a different one, including one behind a promotion after a rotation, it refuses and names both, and you copy by hand (below). Never `init-issuer` again, and not `forget-issuer`. |
| A backup Job failed | `kubectl logs job/<name> -c stale-check` | A `.new` file is left from a run that did not finish; the log names it. Neither backup image has a shell: remove it from a throwaway alpine pod that mounts the backups PVC (`kubectl run`, `rm /backup/<name>.new`), and the next run proceeds. |
| `kubectl get externalsecret` shows `SecretSyncedError` | `kubectl describe externalsecret <name>` | The external secrets operator cannot reach its store or a remote key. The Secret keeps its last data, so a new key version never appears and port49d names the missing `secret_ref`. |

## When an admin command is refused

| You see | Cause | Fix |
|---|---|---|
| `port49 <cmd>: admin operations need a press of your security key, and <reason>; nothing was sent`; exit 1 | The session key is not on a security key (TPM, Secure Enclave, file) | log in with a session key on the security key |
| `port49 <cmd>: the broker refused the touch: the touch slot's attestation does not verify: ...` | The attestation does not chain | the key may be a maker the image's Yubico file does not cover. Put a file with Yubico's certificates plus the missing one in a ConfigMap as `attestation-roots.pem`, name it with `broker.attestationRootsConfigMap` and run `helm upgrade` |
| `port49 <cmd>: no attestation roots are loaded: ...; no admin call can run on this broker until its operator fixes attestation_roots_file ...` | The roots file is missing or unreadable | the "Admin call 503" row above |
| `hwkey: no touch within 15s; touch the key when it blinks and try again` | No touch in time | run it again |
| `port49 login --oidc` cannot sign in | Your certificate expired and the identity provider is down | another on-call admin revokes; break-glass only if none can |
| `503 store_unavailable` | The store is down | `scripts/revoke-offline.sh` once the store is back but the brokers are not: [Break-glass](https://blanketfish.github.io/port49/latest/admin/revocation/#break-glass) |

A provider outage alone changes nothing: your port49 certificate is still valid, so revoke as usual.

## A broker refused "behind a promotion"

After a CA rotation, a broker that missed the copy refuses to start and the pod crash-loops with:

```text title="You should see"
issuance: this broker's issuing CA (<fingerprint>) is behind a promotion: the store records <fingerprint>, promoted from it by <broker> at <time>. Copy issuing-ca.pem, issuing-ca.key and issuing-ca-previous.pem from that broker into broker.state_dir, then start
```

The chart's `scripts/copy-issuer.sh` cannot fix it: it never overwrites a broker's CA, and this broker
holds the old one. Copy the three files by hand:

1. Find the broker the line names, and the two PVCs. The chart's StatefulSet is `<release>-broker`. It
   makes one claim per ordinal, `data-<release>-broker-<ordinal>`, and the files live in `state/`
   inside it.
2. Start a throwaway debug pod for each PVC.
    - The claims are `ReadWriteOnce`, which only one node can mount. Set each debug pod's `nodeName` to
      the node of the broker pod that holds that claim, or the debug pod stays pending.
    - The port49 image has no shell, so use an image that has one, such as a throwaway alpine pod.
3. Read the three files off the source broker's claim, mounted `readOnly: true`.
   `kubectl exec ... -- tar c -C /s/state issuing-ca.pem issuing-ca.key issuing-ca-previous.pem`
   streams them. Write them into `state/` on the crash-looping broker's claim, with owner 65532:65532
   and mode 0600.
4. Delete the debug pods and let the broker start. Compare the `issuing as ... (sha256:<fingerprint>)`
   line on every broker; the fingerprints must be identical.

Do not run either of these:

- Do not run `init-issuer` on this broker. It would make a different CA.
- Do not run `forget-issuer`. Every certificate the old CA issued would stop working.

The [key rotation page](https://blanketfish.github.io/port49/latest/admin/key-rotation/#the-issuing-ca)
has the other refusals. The words every refusal prints are in the
[3am index](https://blanketfish.github.io/port49/latest/operate/troubleshooting/).
<!-- --8<-- [end:troubleshoot] -->

## More

- [Install overview](https://blanketfish.github.io/port49/latest/operate/deploy/)
- [Admin access](https://blanketfish.github.io/port49/latest/admin/admin-access/)
- [Deployment design](https://blanketfish.github.io/port49/latest/contributing/deployment-design/): the
  volume root, the init containers and the smoke tests

`make kind-smoke` runs the chart in a kind cluster. The smokes run in CI (`.github/workflows/kind.yml`).
Locally they refuse to start on a host with a TPM or a security key (`/dev/tpm0`, `/dev/tpmrm0`, a Yubico
device on the USB bus), because the container is not an isolation boundary.
