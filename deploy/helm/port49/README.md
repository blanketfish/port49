# port49 Helm chart

The chart runs `port49d` and `port49-broker` as two StatefulSets, a PVC per replica, against an etcd you
supply.

<!-- --8<-- [start:install] -->
This page installs port49 on Kubernetes with the Helm chart. At the end `port49d` (the TACACS+ server) and `port49-broker` (the
program that signs people in) run as two StatefulSets on your own etcd, and every pod is `Ready`. Have your
[certificates ready](https://blanketfish.github.io/port49/latest/install/#the-certificates) first.

Before you start, read [Before you start](https://blanketfish.github.io/port49/latest/install/). It lists the cluster, the
certificates and the choices you need. You need a cluster, `kubectl`, `helm` 3.14 or later and `yq` version 4 (step 5 uses it).

The steps are the same, in the same order, as in the [systemd](https://blanketfish.github.io/port49/latest/install/systemd/)
and [containers](https://blanketfish.github.io/port49/latest/install/containers/) guides. Run every command on the machine where you run
`kubectl` and `helm`, from the root of the repository, unless a step says otherwise. The examples use the namespace `port49` and the release name `port49`, and `port49-etcd` for etcd. With another release name, replace `port49-` at the start of each name the chart makes, such as `port49-port49d-0`.

## 1. Get the software

The chart pulls the image `ghcr.io/blanketfish/port49` at the chart's version. You need the chart from the repository and a
namespace for it.

1. Get a copy of the repository, check out the release you install, and open its root:

    ```sh title="Where you run kubectl and helm"
    git clone https://github.com/blanketfish/port49.git && cd port49
    git checkout v<version>
    ```
2. Check that the release workflow built the image. This needs the `gh` CLI, logged in:

    ```sh title="Where you run kubectl and helm"
    gh attestation verify oci://ghcr.io/blanketfish/port49:<version> --repo blanketfish/port49
    ```

    **You should see:** `Verification succeeded`.
3. Create the namespace and make it enforce Pod Security `baseline`. The volume setup's root init container uses `CHOWN`, `FOWNER`
   and `FSETID` only, all in `baseline`'s list. A namespace enforcing `restricted` refuses it, so no pod is created. The chart
   does not set this label itself: the namespace belongs to the cluster admin, and a chart should not loosen its own security level.

    ```sh title="Where you run kubectl and helm"
    kubectl create namespace port49
    kubectl label --overwrite ns port49 pod-security.kubernetes.io/enforce=baseline
    ```

## 2. Set up etcd

etcd is the database port49 keeps its records in: revocations, people's second factors and open sessions. port49 does not create
or run etcd. It needs its own cluster of three members. [Requirements](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd) names the oldest version port49 accepts. `examples/etcd/` is a three-member
example that the kind smoke runs. You can use it as it is, or point the chart at your own etcd.

!!! info "etcd's disk"
    etcd waits for the disk to confirm each write. That wait (etcd calls it WAL fsync p99) must stay under 10 ms. Use
    datacenter NVMe or a cloud SSD volume. A slow disk makes logins fail in bursts. See
    [Requirements](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd-disk).

1. Create the namespace for etcd:

    ```sh title="Where you run kubectl and helm"
    kubectl create namespace port49-etcd
    ```
2. Make the Secret `etcd-tls` in that namespace. It holds `ca.crt`, and a server and peer certificate and key per member
   as `etcd-N.crt` and `etcd-N.key`, with the name `etcd-N.etcd.port49-etcd.svc` in each certificate. With the example etcd, the members are `etcd-0`, `etcd-1` and `etcd-2`, so N is 0, 1 and 2.
3. Apply the example's Service and StatefulSet. The folder also holds `etcd-init-job.yaml`, which you apply in step 5, so name the
   two files:

    ```sh title="Where you run kubectl and helm"
    kubectl apply -f deploy/helm/port49/examples/etcd/service.yaml -f deploy/helm/port49/examples/etcd/statefulset.yaml
    ```

To check, list the members:

```sh title="Where you run kubectl and helm"
kubectl -n port49-etcd get pods
```

**You should see:** all three members `Ready`.

## 3. Make the secrets

A Kubernetes Secret holds each file. Make each from a file with `--from-file`, never `--from-literal`, so no secret reaches a shell
history or a process list. Keep the files outside the repository, so that no key gets into a commit.

First make the two keys that port49 needs, as yourself. Neither needs root. The commands need the `port49d` program on this machine. Download `port49-server_<version>_linux_<arch>.tar.gz` from the [GitHub release](https://github.com/blanketfish/port49/releases) and unpack `port49d` from it. Step 5 needs it too. [`port49d key device`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-device) makes the key you type into each device, and
[`port49d key sealing`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-sealing) makes the 32-byte key that encrypts what port49 stores in etcd. The sealing command also writes a
`broker-encryption.key` that this chart does not use:

```sh title="Where you run kubectl and helm"
mkdir -m 0700 ~/port49-secrets
port49d key device core_v1 --dir ~/port49-secrets --device-owner "$(id -un)" --device-group "$(id -gn)"
port49d key sealing --dir ~/port49-secrets --daemon-user "$(id -un)" --broker-user "$(id -un)"
```

Keep a copy of `~/port49-secrets/encryption.key` offline now, for example on a USB stick in a safe, before you go on. If every copy is lost, the second factors people enrolled and every other record port49 stores in etcd, backups included, can't be opened again. Never keep the copy beside the etcd snapshots: whoever reads both can open the records.

Put the certificates and their keys into `~/port49-secrets` too, under the names below. Then make the six Secrets. Each has one
job:

1. `port49-device-keys` holds one entry per version of the device key. Give each version its own name, such as `core_v1` and
   `core_v2`; the policy's `secret_ref` points at it. Never overwrite a version that is still in use.

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-device-keys \
      --from-file=core_v1="$HOME/port49-secrets/core_v1"
    ```
2. `port49-encryption` holds the sealing key. It is the same in both pods. Keep it as long as any backup exists: without it, nobody
   can open the backup's records.

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-encryption \
      --from-file=encryption.key="$HOME/port49-secrets/encryption.key"
    ```
3. `port49-etcd-ca` holds etcd's CA, so that `port49d` and the broker trust etcd.

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-etcd-ca \
      --from-file=ca.crt="$HOME/port49-secrets/etcd-ca.crt"
    ```
4. `port49-etcd-port49d` holds `port49d`'s login to etcd: a client certificate from etcd's CA with the common name `port49d`.

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-etcd-port49d \
      --from-file=tls.crt="$HOME/port49-secrets/port49d.crt" \
      --from-file=tls.key="$HOME/port49-secrets/port49d.key"
    ```
5. `port49-etcd-broker` holds the broker's login to etcd: a client certificate from etcd's CA with the common name `port49-broker`.

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-etcd-broker \
      --from-file=tls.crt="$HOME/port49-secrets/broker-etcd.crt" \
      --from-file=tls.key="$HOME/port49-secrets/broker-etcd.key"
    ```
6. `port49-broker-tls` holds the broker's TLS certificate, which people's computers check. Step 4 says how to choose how people sign in.
   Without certificate sign-in (OIDC or a directory password only), make it from the two files:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-broker-tls \
      --from-file=tls.crt="$HOME/port49-secrets/broker.crt" \
      --from-file=tls.key="$HOME/port49-secrets/broker.key"
    ```

    With certificate sign-in, it also holds `ca.crt`, the CA that issued your people's certificates:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 create secret generic port49-broker-tls \
      --from-file=tls.crt="$HOME/port49-secrets/broker.crt" \
      --from-file=tls.key="$HOME/port49-secrets/broker.key" \
      --from-file=ca.crt="$HOME/port49-secrets/client-ca.crt"
    ```

The chart runs two broker pods behind one Service. Give that Service one name, and use the name in three places: the certificate in
`port49-broker-tls`, [`broker:`](https://blanketfish.github.io/port49/latest/reference/config/client/#broker) in every client config, and the
provider's logout URL. Any broker serves any person, because their sessions and logouts are in etcd.

**People can't reach the broker from outside the cluster until you open it.** Its Service is a `ClusterIP`. To give it an address, add
this to the values file of step 4, and point the name at that address:

```yaml title="values.yaml"
brokerService:
  type: LoadBalancer
```

An ingress works only if it passes TLS through, because the broker checks client certificates itself. The chart renders with this value. We
haven't tested either way on a cluster.

!!! warning "The key shows on your screen"
    Do this where nobody can see the screen, and clear the terminal afterwards.

To type the device key into a device, read it with the command below. Each device in the group gets the same one.

```sh title="Where you run kubectl and helm"
cat ~/port49-secrets/core_v1
```

Keep `~/port49-secrets` until the check in step 5 passes: that step reads the certificates in it. Then save it with your other secrets, and delete it here.

To sync the device keys from Vault instead, use `examples/external-secret.yaml`: one Secret key per version
(`core_v1`, `core_v2`), each from its own remote key, so adding a version adds a remote key and an entry.

!!! warning "A ClusterSecretStore can be read from every namespace"
    The example's store is a namespaced `SecretStore`, usable only from the release's namespace. A
    cluster-wide `ClusterSecretStore` without `conditions` lets anyone who can create an ExternalSecret
    anywhere read the device keys through your Vault role. `examples/external-secret-clusterstore.yaml`
    shows the option, with the namespace named.

To check, list the Secrets:

```sh title="Where you run kubectl and helm"
kubectl -n port49 get secret
```

**You should see:** all six listed.

## 4. Write the config

The config tells `port49d` and the broker where etcd is, which devices exist and what people may do. In the chart, you give it as
Helm values and two files.

1. Write `policy.yaml`. Without a policy `port49d` refuses to start. The example policy is a starting point. You write your own in a later Install step.
2. Write `inventory.yaml` with one line, `devices: []`, an empty list. Don't list a device yet. A device goes in at the step of its own
   [device page](https://blanketfish.github.io/port49/latest/install/device/), so that `port49d` doesn't answer it while you paste its configuration
   ([why](https://blanketfish.github.io/port49/latest/install/devices/#set-up-later)). Both programs start with the empty list. `check-config` and the start print a warning that it lists no devices, and port49d's log says `0 devices admitted`. That is right until the first device page. If your devices are in NetBox or Nautobot, leave the list empty too: [From NetBox or Nautobot](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/) says when to switch.
3. Name your devices' break-glass account (the local account that works when port49 can't answer), so that its logins are readable in the
   [decision log](https://blanketfish.github.io/port49/latest/reference/decision-log/#usernames-port49d-doesnt-know). Put this in a values file and add it to the install with `-f`. Set [`decision_log.local_usernames`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#decision_log-local_usernames):

    ```yaml title="values.yaml"
    config:
      port49d:
        decision_log: {local_usernames: [breakglass]}
    ```
4. Choose how people sign in, as the next part says.

### How people sign in

Pick the way your people sign in, and put it in the values file `values.yaml` now: a broker with the wrong choice won't start, and step 7
needs it. The provider's own side is on the page for each choice.

**Client certificates only.** Add nothing. The chart trusts `ca.crt` from the Secret `port49-broker-tls` (step 3). See [Client certificates](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/).

**OIDC only.** In `values.yaml`:

1. Add the values below. They replace the chart's `humans:` list, so its `x509` entry goes.
2. They also turn on certificate issuance with `issuance: {}`.
3. Leave `ca.crt` out of the Secret `port49-broker-tls` in step 3.

The [OIDC page](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/) has the provider's side. `check-config` doesn't ask the provider, so it passes with a wrong `issuer`: the first sign-in tests it.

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

The keys:

- [`issuer`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-issuer): your provider's issuer address
- [`client_id`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-client_id): a name you will register at the provider
- [`principal_claim`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_claim): the token claim that names the person. Its value must be `name@domain`, with the domain in `principal_domains`, and with `email` the provider must send `email_verified: true`. Keycloak's `preferred_username` is a bare name by default, and port49 refuses it. For Microsoft Entra ID, use `preferred_username` ([why](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/#set-it-up)).
- [`principal_domains`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_domains): the domains whose people may sign in

**Directory password only.** In `values.yaml`:

1. Add the values below, with [`issuance: {}`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-issuance-certificate_lifetime).
2. Leave `ca.crt` out of the Secret.
3. Add the `broker.directory` block from [Groups from your directory](https://blanketfish.github.io/port49/latest/install/sign-in/groups/) under `config.broker.broker`. For a Kerberos bind, also set [`broker.directory.keytabSecret`](https://github.com/blanketfish/port49/blob/main/deploy/helm/port49/values.yaml).
4. The directory supplies usernames, so delete `username:` from every subject in `policy.yaml`.

See [Directory password](https://blanketfish.github.io/port49/latest/install/sign-in/directory-password/).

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

**More than one.** List one entry for each way under `humans:`. Keep `- {type: x509, trust_anchor_file: /etc/port49/broker/ca.crt}` for certificates, and keep `ca.crt` in the Secret.

!!! warning "Before the first certificate sign-in"
    If your CA has no OCSP responder, set `crls:` under `config.broker.broker.certificate_status` first.
    See [Client certificates](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/).

## 5. Give port49 its etcd roles

etcd decides who may read and write what with roles. port49 needs two: one for the broker, and a narrower one for `port49d` that
cannot lift a revocation. This step makes the commands that create them, and a Job runs them as etcd's root and turns on etcd
authentication.

1. Make local copies of both configs, from what the chart would render. The rendered files name paths inside the pod, which `port49d store-roles` can't open here, so the commands point them at your copies in `~/port49-secrets`. Give `helm template` the same `-f`, `--set` and `--set-file` flags as the install in step 6. `yq` (version 4) picks each file out of its ConfigMap. The two certificates must differ, because [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) refuses two components with one common name:

    ```sh title="Where you run kubectl and helm"
    helm template port49 deploy/helm/port49 -n port49 --show-only templates/configmaps.yaml <the flags of step 6> > rendered.yaml
    yq 'select(.metadata.name == "port49-port49d") | .data."port49d.yaml"' rendered.yaml \
      | sed -e "s#/etc/port49/etcd-ca/ca.crt#$HOME/port49-secrets/etcd-ca.crt#" \
            -e "s#/etc/port49/etcd/tls.crt#$HOME/port49-secrets/port49d.crt#" \
            -e "s#/etc/port49/etcd/tls.key#$HOME/port49-secrets/port49d.key#" > port49d.yaml
    yq 'select(.metadata.name == "port49-broker") | .data."port49-broker.yaml"' rendered.yaml \
      | sed -e "s#/etc/port49/etcd-ca/ca.crt#$HOME/port49-secrets/etcd-ca.crt#" \
            -e "s#/etc/port49/etcd/tls.crt#$HOME/port49-secrets/broker-etcd.crt#" \
            -e "s#/etc/port49/etcd/tls.key#$HOME/port49-secrets/broker-etcd.key#" > port49-broker.yaml
    ```
2. Make the roles script and put it in a ConfigMap. If `store-roles` prints an error and no commands, see [`store-roles` refuses](https://blanketfish.github.io/port49/latest/fix/wont-start-helm/#store-roles-refuses-and-prints-no-commands):

    ```sh title="Where you run kubectl and helm"
    port49d store-roles --config port49d.yaml --broker-config port49-broker.yaml > roles.sh
    kubectl -n port49-etcd create configmap port49-etcd-roles --from-file=roles.sh
    ```
3. Make the Secret `port49-etcd-root` in `port49-etcd` with etcd's root client certificate (`ca.crt`, `tls.crt`, `tls.key`). The Job's header
   comment lists every Secret it needs.
4. Run the Job:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49-etcd apply -f deploy/helm/port49/examples/etcd/etcd-init-job.yaml
    ```

To check, wait for the Job:

```sh title="Where you run kubectl and helm"
kubectl -n port49-etcd wait --for=condition=complete job/etcd-init --timeout=300s
```

**You should see:** the Job completes.

## 6. Start port49

Installing the chart starts both StatefulSets. These values are required:

1. `etcd.endpoints`: every member, at least three. The schema refuses fewer, a repeated or non-https member, and an empty Secret
   name. A client given one URL has no failover.
2. `keys.existingSecret`: mounted whole at `/run/port49/keys`, in `port49d`'s pod only, mode 0440 under `fsGroup`.
3. `encryption.existingSecret` and `encryption.id`: mounted in both pods.
4. `policy` and `inventory`, with `--set-file`.
5. `-f values.yaml`: your values file from step 4, with the break-glass account and how people sign in.

!!! warning "Expose port 49 so devices keep their address"
    `port49d` admits a device by the address it sees. `service.type` defaults to LoadBalancer with `externalTrafficPolicy: Local`.
    Keep `Local`: with `Cluster`, `port49d` sees a pod-network or node address and every login fails. Give devices the
    LoadBalancer address, not a node's address. For an anycast address, set `service.anycast.enabled: true` and
    `service.anycast.address`. The chart then requires `service.type: LoadBalancer`, `externalTrafficPolicy: Local` and
    `port49d.preStopSeconds` of at least 15, and refuses anything else. We haven't tested a cloud load balancer.

Install:

```sh title="Where you run kubectl and helm"
helm install port49 deploy/helm/port49 -n port49 \
  --set keys.existingSecret=port49-device-keys \
  --set encryption.existingSecret=port49-encryption \
  --set etcd.caSecret=port49-etcd-ca \
  --set etcd.port49d.existingSecret=port49-etcd-port49d \
  --set etcd.broker.existingSecret=port49-etcd-broker \
  --set broker.tls.existingSecret=port49-broker-tls \
  --set 'etcd.endpoints={https://etcd-0:2379,https://etcd-1:2379,https://etcd-2:2379}' \
  -f values.yaml --set-file policy=policy.yaml --set-file inventory=inventory.yaml
```

With the example etcd, the endpoints are `https://etcd-0.etcd.port49-etcd.svc:2379`, `etcd-1` and `etcd-2` the same way. A schema refusal names the value at fault before anything is created. To check, list the pods and ask `port49d` if it is ready:

```sh title="Where you run kubectl and helm"
kubectl -n port49 get pods
kubectl -n port49 port-forward port49-port49d-0 9049:9049 &
curl -fsS 127.0.0.1:9049/readyz
kubectl -n port49 logs port49-port49d-0 | grep 'at or above the floor'
```

**You should see:** every pod `Ready`, `/readyz` printing `serving`, and a log line that names every etcd member and says each is at or above the floor. If you chose OIDC or directory password, the broker's log also says its issuing CA is missing. That is right until step 7.

If a pod does not start, see [Fix: port49 won't start on Helm](https://blanketfish.github.io/port49/latest/fix/wont-start-helm/).

??? info "How we tested this"
    On kind, with kube-proxy in iptables mode, a device outside every node and a NodePort Service
    ([L39](https://blanketfish.github.io/port49/latest/agents/lab-register/#l39)):

    | Setting, and where the device dials | Result |
    |---|---|
    | `Cluster`, a node running the pod | fails: the source port49d sees is a pod-network address |
    | `Cluster`, a node not running the pod | fails: the source is that node's own address |
    | `Local`, a node running the pod | works: port49d sees the device's own address |
    | `Local`, a node not running the pod | times out, and port49d logs nothing |

    MetalLB in BGP mode advertises the address only from nodes with a ready pod
    ([L85](https://blanketfish.github.io/port49/latest/agents/lab-register/#l85)). The mounted key files' mode under
    `fsGroup` was measured on kind in [L82](https://blanketfish.github.io/port49/latest/agents/lab-register/#l82).

## 7. Make the issuing CA

The issuing CA is a certificate authority inside the broker. It signs the short-lived certificates people get when they sign
in. Do this if you added `issuance: {}` in step 4, as OIDC and directory password need: `init-issuer` refuses a broker without it. With
client certificates only, skip it.

Every broker must hold the same CA, or it refuses to start against the store's record of it. Each broker keeps its CA on its own
volume, so a script makes it once and copies it.

!!! warning "Do not run forget-issuer"
    It removes the store's record of the CA, and every certificate issued under the old CA stops working.
    It is for the case where every broker lost the CA and no copy exists. The command is
    `port49-broker forget-issuer --current sha256:<fingerprint>`, with the fingerprint a broker's start line
    prints, and a record that holds a different CA is kept. After it, run `init-issuer` on one broker and copy
    the CA to the others. Stop every broker on the store before starting one on another CA.

1. Run the script. `--from` names the broker whose CA is the one to keep. If no broker holds a CA, the script makes one in a
   one-shot pod ([`port49-broker init-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-issuer)). It copies the CA to each other broker and refuses to overwrite a different one, naming both
   sha256s. Then it restarts the brokers and prints each pod's `issuing as` log line:

    ```sh title="Where you run kubectl and helm"
    deploy/helm/port49/scripts/copy-issuer.sh port49 port49 --from 0
    ```

**You should see:** the `(sha256:...)` fingerprint, the same on every broker.

A broker whose volume was lost gets its CA from one that has it, never from `init-issuer`:

```sh title="Where you run kubectl and helm"
deploy/helm/port49/scripts/copy-issuer.sh port49 port49 --from 1 --to 0
```

## 8. Create the enrollment store

The enrollment store holds each person's second factor (their authenticator) for directory password sign-in. Do this only for
directory password sign-in. Skip it otherwise.

!!! warning "Run this once, by hand. Never as a Helm hook or an init container."
    1. It refuses when a store already exists, so every run after the first would fail.
    2. A lost store would be hidden. A hook that creates the store would make an empty one, and every
       enrolled person would lose their authenticator. Without it, the broker says `enrollment_store_lost`
       and you restore with `port49 directory import`.

1. Adapt the names in `examples/init-enrollments-job.yaml` to your values. The Job runs [`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-enrollments).
2. Run it once, by hand:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 apply -f deploy/helm/port49/examples/init-enrollments-job.yaml
    kubectl -n port49 wait --for=condition=complete job/port49-init-enrollments --timeout=300s
    ```

**You should see:** the Job completes. A running broker finds the store within 30 seconds. Until then its sign-ins answer `enrollment_store_lost`.

## What next

port49d and the broker run. Do these in order:

1. Finish how people sign in, with the provider's or directory's side: [OIDC](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/), [client certificates](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/) or [directory password](https://blanketfish.github.io/port49/latest/install/sign-in/directory-password/).
2. [Set up your own client](https://blanketfish.github.io/port49/latest/install/your-client/), and sign in once.
3. [Tell port49 about your devices](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/) from NetBox or Nautobot (`inventoryService`), or from a file.
4. [Write your first policy](https://blanketfish.github.io/port49/latest/install/first-policy/).
5. [Set up a device](https://blanketfish.github.io/port49/latest/install/device/).
6. [Set up admin access](https://blanketfish.github.io/port49/latest/install/admin-access/).
7. [Turn on backups](https://blanketfish.github.io/port49/latest/install/backups/), then [monitoring](https://blanketfish.github.io/port49/latest/install/monitoring/).

Optional: [TACACS+ over TLS](https://blanketfish.github.io/port49/latest/install/tls/) (`tlsListener.enabled`), [several regions](https://blanketfish.github.io/port49/latest/install/several-regions/), and [Secrets](https://blanketfish.github.io/port49/latest/install/secret-managers/) from Vault or another store. Chart settings are under
[Chart options](https://github.com/blanketfish/port49/blob/main/deploy/helm/port49/README.md#chart-options) in the chart README.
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
