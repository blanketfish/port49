---
title: Scripts and services
description: Give a backup job, a cron job or a pod its own login to devices, with a workload certificate or a Kubernetes token.
---

# Scripts and services

A backup job or a compliance check logs in to devices without a person. At the end it has a login of its own, so you can limit,
see and stop it without touching anyone's access.

## 1. Choose how it proves who it is

| Your job runs | It proves itself with | port49 calls it |
|---|---|---|
| on a host you manage, such as a backup server | a certificate from a CA you run | `spiffe://example.com/host/backup-01` |
| in a Kubernetes cluster | the token Kubernetes gives the pod | `system:serviceaccount:<namespace>:<name>` |

port49 doesn't give out these identities. It checks the ones you have.

## 2. Tell the broker to accept it

=== "Certificate"

    The certificate holds the job's name as one URI, a SPIFFE ID: `spiffe://`, a domain you choose, and a path.

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        machines:
          - type: x509
            trust_anchor_file: /etc/port49/broker/workload-ca.pem
            spiffe_trust_domains: ["example.com"]
    ```

    - [`trust_anchor_file`](../reference/config/port49d.md#broker-identity-machines-trust_anchor_file): the CA that signs these certificates.
    - [`spiffe_trust_domains`](../reference/config/port49d.md#broker-identity-machines-spiffe_trust_domains): the domain in the names.
    - [`certificate_status`](../reference/config/port49d.md#broker-certificate_status-crls-url) must cover this CA too
      ([how](sign-in/client-certificate.md#2-say-how-port49-learns-that-a-certificate-was-revoked)). Otherwise every certificate from it is refused.

    !!! warning "Use a separate CA, and let each host get only its own name"
        It must have nothing to do with the CA of your people's certificates. Whoever can get a certificate with a job's name from this CA can log in as that job.

=== "Kubernetes"

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        machines:
          - type: k8s
            cluster: us_east
            issuer: https://kube.example.com
            jwks: https://kube.example.com/openid/v1/jwks
            ca_file: /etc/port49/broker/kube-ca.pem
            audience: port49
            namespaces: [netops]
    ```

    - [`issuer`](../reference/config/port49d.md#broker-identity-machines-issuer): what the cluster calls itself in its tokens
      (`--service-account-issuer`). Each cluster needs its own.
    - [`jwks`](../reference/config/port49d.md#broker-identity-machines-jwks): where the broker reads the cluster's public keys.
    - [`namespaces`](../reference/config/port49d.md#broker-identity-machines-namespaces): whose service accounts may log in.

    We tested this on kind only, not on GKE, EKS or AKS.

Keep the entries you have under `humans:`. Put the CA file where the broker reads it:

- **systemd:** at the path above, readable by the user `port49-broker`.
- **Containers:** mount it into the service `port49-broker`, as `./local/workload-ca.pem:/run/port49/workload-ca.pem:ro`, and use that second path in
  the config. The file must belong to root. We haven't tested this.
- **Helm:** add it as the key `workload-ca.pem` of the Secret `port49-sign-in-ca`, which `broker.signInCASecret` names. The path is `/etc/port49/sign-in-ca/workload-ca.pem`.

Then [check the config](../reference/commands/port49-broker.md#port49-broker-check-config) and restart the broker.

## 3. Give it access in the policy

The job gets a name of its own at the devices, its [`username`](../reference/config/policy.md#subjects-username):

```yaml title="policy.yaml"
subjects:
  - name: config_backup
    identity: ["spiffe://example.com/host/backup-01"]
    username: svc-backup
    token_ttl: 5m
```

Add a grant with a role that only reads ([Roles, scopes and grants](../operate/policy/roles-scopes-grants.md)) and
[put the policy in place](../operate/policy/put-in-place.md).

## 4. Check it

This prints who the broker thinks the job is ([`port49 workload identity`](../reference/commands/port49.md#port49-workload-identity)):

```sh title="Where your agent runs"
port49 workload identity --broker https://broker.example.com:8443 --broker-ca broker-ca.pem --cert backup.pem --key backup-key.pem
```

The job itself asks for a token per device with [`port49 workload token`](../reference/commands/port49.md#port49-workload-token). In a pod,
`--token-file` takes the place of `--cert` and `--key`.

!!! warning "Don't put a secret in `--purpose`"
    `--purpose "nightly backup"` writes those words to the decision log, so you can tell one job from another.

To stop a job, run [`port49 revoke --principal`](../reference/commands/port49.md#port49-revoke) with its name
([how](../operate/people/revoke.md)). Deleting the service account or the certificate alone isn't immediate.

## Many jobs in one directory group

A policy can also give access to a group of jobs, with
[`machine_group`](../reference/config/policy.md#subjects-machine_group). Your directory then holds an entry for every job.

!!! warning "Whoever can write a job's name in the directory can become that job"
    On Active Directory, never keep the name in `wWWHomePage` or `url`: an entry can change those itself. Read
    [the rules](../agents/sign-in.md#workload-directory) before you turn this on.

## Oxidized and step-ca

The [Oxidized guide](https://github.com/blanketfish/port49/blob/main/examples/oxidized/README.md) sets up configuration backups from start to end, with
certificates from [step-ca](https://smallstep.com/docs/step-ca). Use its certificate template (`step-ca-workload.tpl`). Without it, port49 refuses the certificates with
`certificate_status_unavailable`.

## Kubernetes service accounts

The [Kubernetes guide](https://github.com/blanketfish/port49/blob/main/examples/kubernetes/README.md) has a complete CronJob, what the cluster needs, and what each refusal means.

## AI agents

An agent can log in to devices with an identity of its own: [Give an AI agent access](../use/ai-agents.md).
