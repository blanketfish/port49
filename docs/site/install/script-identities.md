---
title: Script and workload identities
description: Give a backup job, a script or a pod its own login to devices, with a Kubernetes service account, a certificate or an OIDC client.
---

# Script and workload identities

Let a script, a backup job or another service log in to your devices with its own name, not a person's. You can then limit, see and stop it
without touching anyone's access.

## 1. Choose how it proves who it is

port49 doesn't give out these identities. It checks one that something you already run gives out:

| Your job runs | It proves itself with | Its name in the policy |
|---|---|---|
| in a Kubernetes cluster | the [service account](#kubernetes-service-accounts) of its pod. Nothing to install | `system:serviceaccount:<namespace>:<name>` |
| on a Linux server | a [certificate](#step-ca) from a CA you run, such as step-ca | `spiffe://example.com/host/backup-01` |
| anywhere, and your sign-in page can issue tokens to programs | an [OIDC client](#oidc-client) | `app:backup-job` |

`spiffe://example.com/host/backup-01` is a name for your script, written like a web address. This is called a SPIFFE ID. `example.com` is your own domain,
and nothing has to exist at that address. You don't create the name by itself: your CA puts it in the certificate. If you run SPIRE, your jobs have such names
already. We haven't tested SPIRE.

## 2. Tell the broker to accept it

On **every broker server**, add one of these entries to the config. Keep the entries you have under `humans:`.

=== "Kubernetes"

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        workloads:
          - type: k8s
            cluster: us_east
            issuer: https://kube.example.com
            jwks: https://kube.example.com/openid/v1/jwks
            ca_file: /etc/port49/broker/kube-ca.pem
            audience: port49
            namespaces: [netops]
    ```

    - [`issuer`](../reference/config/port49d.md#broker-identity-workloads-issuer): what the cluster calls itself in its tokens
      (`--service-account-issuer`). Each cluster needs its own.
    - [`jwks`](../reference/config/port49d.md#broker-identity-workloads-jwks): where the broker reads the cluster's public keys.
    - [`namespaces`](../reference/config/port49d.md#broker-identity-workloads-namespaces): whose service accounts may log in.

    We tested this on kind only, not on GKE, EKS or AKS.

=== "Certificate"

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        workloads:
          - type: certificate
            client_ca_file: /etc/port49/broker/workload-ca.pem
            spiffe_trust_domains: ["example.com"]
      certificate_status:
        crls:
          - name: workload_ca
            url: https://ca.example.com:9000/1.0/crl
            issuer_file: /etc/port49/broker/workload-ca.pem
    ```

    - [`client_ca_file`](../reference/config/port49d.md#broker-identity-workloads-client_ca_file): the CA that signs these certificates.
    - [`spiffe_trust_domains`](../reference/config/port49d.md#broker-identity-workloads-spiffe_trust_domains): the domain in the names.
    - [`crls`](../reference/config/port49d.md#broker-certificate_status-crls-url): the list of certificates that this CA revoked. If people sign in with
      certificates too, [their CA](sign-in/client-certificate.md#2-say-how-port49-learns-that-a-certificate-was-revoked) must be covered as well, or they are all
      refused.

    !!! warning "Use a separate CA, and let each host get only its own name"
        It must have nothing to do with the CA of your people's certificates. Whoever can get a certificate with a job's name from this CA can log in as that job.

=== "OIDC client"

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        workloads:
          - type: oidc
            issuer: https://keycloak.example.com/realms/corp
            audience: "api://port49-svc"
            clients:
              - {client_id: backup-job, sub: <the client's user ID>}
    ```

    - [`audience`](../reference/config/port49d.md#broker-identity-workloads-audience): a name for port49 that the token must hold. [Below](#oidc-client) you set it at
      your provider.
    - [`clients`](../reference/config/port49d.md#broker-identity-workloads-clients-client_id): the programs that may log in, each with its `sub`, the ID your
      provider gives it.

Put the CA file where the broker reads it:

- **systemd:** at the path above, readable by the user `port49-broker`.
- **Containers:** the file must belong to root, so a mounted folder of yours is refused. Fill a named volume, [as here](#containers-ca).
- **Helm:** as the entry `workload-ca.pem` of the Secret `port49-sign-in-ca`, which [`broker.signInCASecret`](../reference/helm-chart.md#value-broker-signInCASecret) names. Its path:
  `/etc/port49/sign-in-ca/workload-ca.pem`. The block goes under `config.broker` in `values.yaml`.

Then [check the config](../reference/commands/port49-broker.md#port49-broker-check-config) and restart the broker:

--8<-- "docs/site/_snippets/restart-broker.md"

## 3. Give it access in the policy

On **your computer**, add the job to the policy. It gets a name of its own at the devices, its
[`username`](../reference/config/policy.md#subjects-username):

```yaml title="policy.yaml"
subjects:
  - name: svc_backup
    principal: ["spiffe://example.com/host/backup-01"]
    username: svc-backup
    token_ttl: 5m
```

Add a grant with a role that only reads ([How to write a policy](../operate/policy/roles-scopes-grants.md)). For a backup job,
copy [both example roles](../operate/policy/examples.md#a-backup-account-that-can-only-read): `config_backup` for Arista and Cisco, `config_backup_junos` for
Junos. Then [put the policy in place](../operate/policy/put-in-place.md).

## 4. Check it

On **the server the job runs on**, see who the broker thinks the job is
([`port49 workload identity`](../reference/commands/port49.md#port49-workload-identity)):

```sh title="Where your job runs"
port49 workload identity --broker https://broker.example.com:8443 --broker-ca broker-ca.pem --cert backup.pem --key backup-key.pem
```

**You should see** its name after `principal`, and its grants. A service account or OIDC client uses `--token-file <file>` instead.

## 5. Use it

The job asks for a password per device with [`port49 workload token`](../reference/commands/port49.md#port49-workload-token).
[Ansible](../use/ansible.md), [Python](../use/python.md) and [Oxidized](https://github.com/blanketfish/port49/blob/main/examples/oxidized/README.md) can do that for you.
If it makes backups, [protect them](../operate/policy/examples.md#a-backup-account-that-can-only-read).

!!! warning "Don't put a secret in `--purpose`"
    `--purpose "nightly backup"` goes to the decision log, to tell jobs apart.

To stop a job, run [`port49 revoke --principal`](../reference/commands/port49.md#port49-revoke) with its name
([how](../operate/people/revoke.md)). Deleting the service account or the certificate alone isn't immediate.

## Replace the CA of these certificates {#replace-the-ca}

The broker trusts one CA for each entry under `workloads`. At the restart, every script with a certificate from the old CA is refused.
[`port49_trusted_ca_expiring`](../reference/alerts.md#port49_trusted_ca_expiring) warns 90 days before the CA ends.

1. Give each script a certificate from the new CA, but leave the old one in use.
2. On **every broker server**, put the new CA in place of the old one, and restart the broker as in step 2.
3. Switch each script to its new certificate right away.

We haven't tested this.

## A certificate from step-ca {#step-ca}

You need a running [step-ca](https://smallstep.com/docs/step-ca) with remote management on (`DOCKER_STEPCA_INIT_REMOTE_MANAGEMENT=true` in its container). We tested version
0.30.2. Running a CA safely is a subject of its own: read [its documentation](https://smallstep.com/docs/step-ca/certificate-authority-server-production/).

1. On **the CA server**, turn on the list of revoked certificates, then restart step-ca:

    ```sh title="On your CA"
    jq '.crl={enabled:true,generateOnRevoke:true,idpURL:"https://ca.example.com:9000/1.0/crl"}' config/ca.json > ca.json.new
    mv ca.json.new config/ca.json
    ```

2. On **the CA server**, make a template that always gives the job this one name. `step-ca-workload.tpl` is in
   [port49's Oxidized example](https://github.com/blanketfish/port49/tree/main/examples/oxidized):

    ```sh title="On your CA"
    sed -e 's#"sans": {{ toJson .SANs }},#"uris": ["spiffe://example.com/host/backup-01"],#' \
        -e 's#https://ca.corp.example.com/1.0/crl#https://ca.example.com:9000/1.0/crl#' \
        step-ca-workload.tpl > templates/backup-01.tpl
    ```

3. On **the CA server**, add a provisioner for the job, with a password of its own:

    ```sh title="On your CA"
    (umask 077; openssl rand -base64 24 > ~/job-password)
    step ca provisioner add backup-01 --type JWK --create --password-file ~/job-password \
      --x509-template templates/backup-01.tpl --admin-subject step --admin-provisioner admin
    ```

    It asks for the CA's admin password. Whoever has `job-password` can log in as this job, and as no other.

4. Copy `job-password` and the CA's `root_ca.crt` to **the server the job runs on**, and get the certificate there:

    ```sh title="Where your job runs"
    step ca certificate backup-01 backup.pem backup-key.pem --ca-url https://ca.example.com:9000 --root root_ca.crt \
      --provisioner backup-01 --provisioner-password-file ~/job-password
    ```

5. The certificate lasts a day. On **the server the job runs on**, keep this running as a service. It renews the certificate in time
   ([how to run it](https://smallstep.com/docs/step-ca/renewal/)):

    ```sh title="Where your job runs"
    step ca renew --daemon --ca-url https://ca.example.com:9000 --root root_ca.crt backup.pem backup-key.pem
    ```

6. Give the broker two files from step-ca: `intermediate_ca.crt` as `workload-ca.pem`, and `root_ca.crt`, which it needs to read the list of revoked certificates. On
   **every broker server**, run `sudo systemctl edit port49-broker` and add:

    ```ini title="/etc/systemd/system/port49-broker.service.d/override.conf"
    [Service]
    Environment=SSL_CERT_FILE=/etc/port49/broker/root_ca.crt
    ```

    The broker then trusts only the CAs in that file for its web requests. If it also reaches a sign-in page or a list under another CA, add that CA to the file.
    With Helm you can't set this yet.

If the certificate is revoked with `step ca revoke`, the broker refuses it within ten minutes.

### The CA files in containers {#containers-ca}

On **the broker server, in the Compose folder**, put the files in `local/workload-ca/`, and add a volume to the broker:

```yaml title="compose.override.yaml"
services:
  port49-broker:
    volumes: ["workload:/run/port49/workload:ro"]
    environment: {SSL_CERT_FILE: /run/port49/workload/root_ca.crt}
volumes: {workload: {}}
```

Create the volume and fill it, then restart the broker:

```sh title="On the broker server, in the Compose folder"
docker compose up -d
docker compose run --rm --no-deps --user 0 -v ./local/workload-ca:/in:ro -v "$(docker volume ls -q -f name=_workload)":/w --entrypoint sh setup \
  -c 'cp /in/*.crt /w/ && chmod 755 /w && chmod 644 /w/*.crt'
docker compose restart port49-broker
```

In `port49-broker.yaml`, the paths are then `/run/port49/workload/intermediate_ca.crt`.

## An OIDC client {#oidc-client}

We tested this with Keycloak 26.4.

1. In **Keycloak**, create a client `backup-job` with **Client authentication** and **Service accounts roles** on, and every other flow off.
2. In its dedicated scope, add an **Audience** mapper with the custom audience `api://port49-svc`, for the access token. Without it the broker refuses the token.
3. Open the client's service account user and copy its ID. That is the `sub` in the broker's config.
4. On **the server the job runs on**, save `user = "backup-job:<secret>"` in `~/client.cfg` with mode 0600, and get a token:

    ```sh title="Where your job runs"
    curl -s -K ~/client.cfg -d grant_type=client_credentials \
      https://keycloak.example.com/realms/corp/protocol/openid-connect/token | jq -r .access_token > ~/job-token
    ```

The token lasts minutes, so get a new one for each run. The job's name is `app:backup-job`.

## Kubernetes service accounts {#kubernetes-service-accounts}

The [Kubernetes guide](https://github.com/blanketfish/port49/blob/main/examples/kubernetes/README.md) has a complete CronJob, what the cluster needs, and what each refusal means.

## Many jobs in one directory group {#many-jobs-in-one-directory-group}

A policy can also give access to a group of jobs, with
[`workload_group`](../reference/config/policy.md#subjects-workload_group). Your directory then holds an entry for every job.

!!! warning "Whoever can write a job's name in the directory can become that job"
    On Active Directory, never keep the name in `wWWHomePage` or `url`: an entry can change those itself. Read
    [the rules](../agents/sign-in.md#workload-directory) before you turn this on.

An AI agent can have an identity of its own too: [Let an AI agent run commands](../use/ai-agents.md).
