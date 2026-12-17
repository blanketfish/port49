---
title: Trust domains
description: What a trust domain is and what port49 trusts inside and outside one.
---

# Trust domains

A leaked service-account credential must never give someone a person's access. So port49 decides whether a
login is a person or a workload by which verifier accepted it, never by a name, a token claim or a group.

## The rule

A principal's [trust domain](index.md#glossary) is whichever of your configured
[verifiers](index.md#glossary) checked its credential (for example, your CA's certificates or your Okta
tokens). Configuration declares the verifiers in two lists, `broker.identity.humans` and
`broker.identity.machines`.

```yaml
broker:
  identity:
    issuance: {}   # an OIDC person's ID token is taken to issue a certificate
    humans:
      - type: x509
        trust_anchor_file: <people-ca.pem>
      - type: oidc
        issuer: https://login.example.com
        client_id: <client_id>
        principal_claim: email
        principal_domains: [example.com]
    machines:
      - type: x509
        trust_anchor_file: <workload-ca.pem>
        spiffe_trust_domains: [example.org]
      - type: k8s
        issuer: https://kube.example.com
        cluster: us_east
        jwks: https://kube.example.com/openid/v1/jwks
        audience: port49
        namespaces: [netops]
```

The values are placeholders. The full key list is in the reference.

`issuance: {}` turns on certificate issuance with its defaults. The broker refuses an OIDC human verifier
without it, unless that verifier sits beside an x509 human verifier and serves only as a per-login MFA
proof.

<span id="what-follows-from-the-rule"></span>

## Refused at login

1. A credential that no verifier accepts is refused at mint with `trust_domain_unresolved`.
2. So is a certificate whose revocation status cannot be established, when
   `broker.certificate_status.on_unavailable` is `refuse`. See
   [Reason codes](../reference/reason-codes.md).
3. A certificate whose chain ends at both the people's and the workloads' anchor is refused at the TLS
   handshake. That leaves a log line and an `identity_refused` count, not a decision record.

## Rules for your configuration

1. For OIDC people, set `principal_domains` and `principal_claim`. Neither has a default.
   `principal_domains` bounds who a provider may name (`user:<name>@<domain>`). Set `principal_claim` to a
   claim only your provider's administrators can write.
2. One provider can serve both lists. Use `client_id` for the public client whose ID token a person
   presents, and `audience` for the API in the access token a service obtains. Each token fits one list,
   and that list decides the domain.
3. Keep the certificate anchors in unrelated hierarchies. The broker refuses to start if one anchor
   directly signs the other, and refuses any connection whose chain ends at both.
4. For workloads, the rules are:
    - A workload never authenticates with a directory password.
    - The verifier's `filter` keeps a person-like service account out.
    - Directory groups reach a workload only as a `machine_group:` subject, which you opt into per
      verifier, so a workload cannot inherit a person's grants by any route.

## What is trusted, and what is not

| Trusted | Not trusted |
|---|---|
| Your configured CA, or your identity provider's published keys | Any other CA or provider, even one that names the same user: refused |
| The principal the verifier works out: a certificate's mapped entry, an OIDC principal claim, a SPIFFE ID or a service account name | A group or role inside the credential: ignored, because groups come from the directory |
| A directory entry the principal matches exactly once | A name that matches more than one entry: refused |

!!! tip "Test it in CI"
    Principal names show the domain: `user:alice@example.com` is a person, and `app:ci-deploy` and
    `spiffe://example.com/backup` are workloads. So a [policy](../admin/policy.md) test can check, with no
    credential, that a grant for people never matches a workload.

!!! warning "Inventory write access is a privilege"
    Grants reach devices through [inventory](../admin/inventory.md) attributes such as `site` and `role`.
    Editing the inventory can move a device under a grant. Give write access only to the people you would
    let change policy.

## port49's own certificates {#your-own-trust-domain}

port49 runs a small CA of its own. Its key is a file in each issuing broker's `broker.state_dir`. After an OIDC or directory-password sign-in, the broker issues a
short-lived certificate. It is the only thing port49 issues.

- Only a broker that holds this CA reads the certificate. Devices never see it.
- The CA key lives in the broker's `broker.state_dir` and rotates with overlap.
- Do not add this CA to any other trust store.
- Protect `broker.state_dir` like a private key.
