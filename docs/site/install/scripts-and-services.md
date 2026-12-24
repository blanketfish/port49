---
title: Scripts and services
description: Giving a cron job or a pod its own identity at the device, with a workload certificate or a Kubernetes token, and grouping workloads in a directory.
---

# Scripts and services

This page helps you choose how a program that logs in to devices without a person gets its own identity. Examples are a
configuration backup, a compliance check and a deployment job. At the end you know which guide to follow. A workload's access
is granted, logged and [revoked](../reference/words-we-use.md) apart from any person's.

| Identity | Proof | Principal | Use it when | Guide |
|---|---|---|---|---|
| A **workload certificate** | an x509 certificate with a SPIFFE ID in a URI SAN, from a CA you run | `spiffe://<trust domain>/<path>` | the job runs on a host you manage, such as a cron job or a backup server | [Oxidized and step-ca](#oxidized-and-step-ca) |
| A **Kubernetes service account token** | the pod's projected token, checked against the cluster's published keys | `system:serviceaccount:<namespace>:<name>` | the job runs in a cluster, and you want no CA and no secret at rest | [Kubernetes service accounts](#kubernetes-service-accounts) |

Neither is required. The concepts are on [Identities](../start/background/identities.md) and
[Trust domains](../start/background/identities.md#trust-domains). How a workload becomes a subject, and why it gets its own device login,
is on [Roles, scopes and grants](../operate/policy/roles-scopes-grants.md#machine_group). The workloads' trust anchor and the people's trust anchor
must be in unrelated hierarchies, so that nothing a workload CA signs can be read as a person.

A static host with no workload certificate yet gets one from step-ca or SPIRE, with its SPIFFE ID as a URI SAN. It then
signs in as the first row. port49 does not issue workload identities itself. It checks the ones you already have.

## Say what the tokens are for {#purpose}

[`port49 workload token --purpose "nightly backup"`](../reference/commands/port49.md#port49-workload-token) adds those words to the decision log, in `purpose` on each `mint`
record. They help you tell one job's requests from another's, and they don't affect access. The purpose is written to
the log, so don't put a secret in it. Anything after 200 bytes is cut. Write words with spaces: a long name in mixed
case, such as `NightlyBackupCoreRouters`, looks like a token and is hidden.

## Workload certificates and step-ca

The host holds a certificate valid for a few hours, a renewal timer replaces it, and the broker verifies it against the CA
you name in `broker.identity.machines` ([port49d reference](../reference/config/port49d.md)).

The [Oxidized guide](#oxidized-and-step-ca) uses [step-ca](https://smallstep.com/docs/step-ca). It has the provisioner's
`step-ca-workload.tpl`, the broker's verifier, enrolling, renewing and the bad-day table.

Give each host its own provisioner, with the SPIFFE ID fixed in its template, so a host can only obtain its own name. For an
immediate stop, use [`port49 revoke`](../reference/commands/port49.md#port49-revoke) ([Revocation](../operate/people/revoke.md)) instead of waiting for the CA's CRL.

!!! warning "The certificate must name the CA's CRL"
    A certificate whose CRL distribution points do not name step-ca's CRL is refused
    `certificate_status_unavailable` (503) under the default `on_unavailable: refuse`; the guide's template adds the
    extension ([L48](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L48-step_ca.md)).

## The workload directory

By default a workload's groups come only from the policy: a subject names the SPIFFE ID in `identity:`. At fleet scale you
can use a directory group instead. Adding a host to `cn=ci-runners` then grants it what the group has, with no policy edit.

That is the `machine_group:` subject. It matches workloads only, takes no `username:` (the name comes from the entry) and
never sits beside `group:` or `identity:` in one subject.

```yaml title="policy.yaml"
subjects:
  - name: ci_runners
    machine_group: "cn=ci-runners,ou=groups,dc=example,dc=com"
  - name: svc_backup
    identity: ["spiffe://example.com/host/backup-01"]
    username: svc-backup
```

The keys that matter:

- [`machine_group`](../reference/config/policy.md#subjects-machine_group): a directory group of workloads
- [`token_ttl`](../reference/config/policy.md#subjects-token_ttl): how long a token lasts

[`port49 policy test`](../reference/commands/port49.md#port49-policy-test) reports `group_subject` for the first and `workload_no_username` for a subject with no
`username`, which then mints only under `broker.identity.machines[].directory`
([Roles, scopes and grants](../operate/policy/roles-scopes-grants.md#machine_group)).

### Opting in

The broker finds a workload's entry through a `directory:` block on the machine verifier. It is off until you write it,
and all four keys are required:

```yaml title="port49-broker.yaml"
broker:
  identity:
    machines:
      - type: x509
        trust_anchor_file: /etc/port49/workload-ca.pem
        spiffe_trust_domains: ["example.com"]
        directory:
          kind: spiffe_id
          attribute: uid
          allow_weak: true
          issuers: ["CN=Example Workload CA,O=Example"]
```

The keys that matter:

- [`trust_anchor_file`](../reference/config/port49d.md#broker-identity-machines-trust_anchor_file): the CA that signs workload certificates
- [`spiffe_trust_domains`](../reference/config/port49d.md#broker-identity-machines-spiffe_trust_domains): the trust domains it accepts
- [`directory.kind`](../reference/config/port49d.md#broker-identity-machines-directory-kind): how a workload finds its directory entry
- [`directory.attribute`](../reference/config/port49d.md#broker-identity-machines-directory-attribute): the entry attribute that holds the SPIFFE ID

- `kind: spiffe_id` is the only kind. The entry holds the workload's SPIFFE ID in `attribute`.
- `attribute` has **no default**, and the config refuses the attribute `broker.directory` uses for [`username_attribute`](../reference/config/port49d.md#broker-directory-username_attribute)
  or [`principal_attribute`](../reference/config/port49d.md#broker-directory-principal_attribute). Use `uid` or `description`.
- `allow_weak: true` acknowledges that a SPIFFE ID is matched by a lookup, not a signature, so the mapping is only as
  strong as who can write `attribute`. `issuers` are the RFC 4514 DNs of the CAs whose certificates it accepts.

!!! warning "Never use `wWWHomePage` or `url` on Active Directory"
    The entry itself can write those whatever the OU's ACL says, so a workload could put another workload's SPIFFE ID on
    itself ([L50](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L50-windows_ad.md)). port49d says
    so at start if you choose one.

Every workload this [verifier](../reference/words-we-use.md) accepts then needs exactly one entry, including those whose subject
names them in `identity:`. port49d prints the rule at start. What the workload sees when that fails:

| Situation | The workload sees | What to do |
|---|---|---|
| No entry holds its SPIFFE ID | refused `identity_unmapped` | add the entry, or the value to it |
| Two entries hold it | refused `identity_ambiguous` | remove one |
| The directory is down past `grace` | refused `directory_unavailable`, and `port49 workload` exits **75** | restore the directory; pre-warm keeps recently mapped workloads working until then |
| The directory is down longer than [`session.staleness_ceiling`](../reference/config/port49d.md#session-staleness_ceiling) | live device sessions deny `context_stale` | the same |

Keep pre-warm on: it lets a mapped workload [mint](../reference/words-we-use.md) through a short directory outage.

port49 ties a workload to the directory entry it first saw. If a host is rebuilt with a new directory entry, release the
tie from your workstation, through your agent:

Command reference: [`port49 directory forget`](../reference/commands/port49.md#port49-directory-forget).

```sh title="On your workstation"
port49 directory forget spiffe://example.com/host/backup-01
```

It needs the `forget_principals` right and a press of your security key. The login name comes from the subject's
`username:`, else from the entry's `username_attribute`. Either way the entry needs a unique canonical one.

### Who can write the attribute

Whoever can write `attribute` on an entry decides which workload takes that entry's group memberships. Make it writable
**only by directory administrators** and alert on writes to it: Windows event 5136 or 4662, and on Samba
`dsdb_json_audit` at level 5. port49 prescribes no deny ACL; the measured behavior is in the
[L50 note for Samba](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L50-samba_ad.md).

A person's entry is never a workload. An entry that holds a SPIFFE ID in `attribute` is refused as a person, and the
reverse.

!!! warning "One short window remains"
    A SPIFFE ID written onto a person's entry takes effect at the next directory refresh, while
    [`port49 revoke --principal user:<email>`](../reference/commands/port49.md#port49-revoke) is immediate. Until the refresh, the entry could serve both domains. Only a
    directory administrator can open this window, the same person who could add the user to any group. If it happens,
    revoke the person, then fix the entry ([Revocation](../operate/people/revoke.md)).

The directory itself is configured under `broker.directory`; see [Groups from your directory](sign-in/groups.md).

## Oxidized and step-ca

Oxidized backs up device configurations, so it needs a login of its own on every device. With port49 it uses a workload
certificate from [step-ca](https://smallstep.com/docs/step-ca), and it asks for a new token at each login. The steps, the files and what to do on a bad day are in the
[Oxidized guide](https://github.com/blanketfish/port49/blob/main/examples/oxidized/README.md) in the repository.

## Kubernetes service accounts

The pod's projected token is the identity, with no CA to run and no secret at rest. The kubelet writes and rotates the
token, and the broker verifies it against the cluster's published keys. The steps are in the
[Kubernetes guide](#kubernetes-service-accounts).

!!! warning "Unmeasured"
    Managed Kubernetes services (GKE, EKS, AKS) are unmeasured: whether their token issuers, discovery and key
    endpoints behave as the kind cluster did is unknown until they are measured (lab register entry
    [L70](../agents/lab-register.md#l70), open). The Kubernetes guide is measured on kind only.
