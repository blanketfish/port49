---
title: Identities
description: How port49 knows who is logging in, for people and for workloads.
---

# Identities

This page explains how port49 finds out who is logging in, and which sign-in method suits your
organization. It has no steps. To set a method up, see [Sign-in with OIDC](../../install/sign-in/oidc.md),
[client certificates](../../install/sign-in/client-certificate.md) or [a directory password](../../install/sign-in/directory-password.md).

port49 has no user accounts or passwords of its own. It checks a credential you already
have, then takes the person's groups from your directory.

## Which one to use

For people:

| You have | Use |
|---|---|
| A PKI and hardware keys | An x509 client certificate |
| An identity provider and no PKI | OIDC: [`port49 login --oidc`](../../reference/commands/port49.md#port49-login) |
| Neither | A directory password and an authenticator code: `port49 login --directory` |

For automation:

| It runs on | Use |
|---|---|
| Kubernetes | Its service account token |
| Static hosts | A workload certificate |
| Anywhere your identity provider issues it a token | A machine OIDC client |

All three people paths end the same way. port49 has a [principal](../../reference/words-we-use.md) (the name it gives
the person), the person's groups and a session. Nothing downstream differs.

## Where each fact comes from

| Policy uses | It comes from | Example |
|---|---|---|
| The principal | The credential, checked by a [verifier](../../reference/words-we-use.md) you configured under `broker.identity.humans` or `broker.identity.machines` | `user:alice@example.com`, from the OIDC [`principal_claim`](../../reference/config/port49d.md#broker-identity-humans-principal_claim). For a certificate, it is the directory entry the certificate maps to ([`principal_attribute`](../../reference/config/port49d.md#broker-directory-principal_attribute)). |
| Groups | The directory (LDAP or Active Directory), read when the token is [minted](../../reference/words-we-use.md). Never the credential. | A `groups` claim inside an OIDC token is ignored. |
| The device | The [inventory](../../reference/words-we-use.md), by the connection's source address | A scope that selects `site: dc1` |
| The command | The device's authorization request | `show version` |

Two things follow:

- An OIDC deployment with no directory can name people in policy only one by one, by literal identity.
  There are no groups to read.
- The verifier that accepts a credential decides its [trust domain](#trust-domains). The keys are in
  the [port49d reference](../../reference/config/port49d.md).

## People

### An x509 client certificate

[`port49 login`](../../reference/commands/port49.md#port49-login) presents a client certificate to the broker. The broker checks the chain, the expiry, the
revocation status and the client-authentication usage. The handshake proves the person holds the key. The
agent keeps that connection for [the session](tokens-and-sessions.md#the-session).

Then the certificate has to find the person's directory entry. It must match exactly one entry.

- No match is refused as `identity_unmapped`.
- More than one match is refused as `identity_ambiguous`. port49 never picks one.

[`broker.directory.certificate_mapping`](../../reference/config/port49d.md#broker-directory-certificate_mapping-kind) picks which field of the certificate is matched (its `kind`). A
strong kind can only be matched by your own PKI:

- `issuer_serial` matches the exact certificate listed in the entry's `altSecurityIdentities`.
- `sid` matches the Windows SID in the certificate against the entry's `objectSid`.

A weak kind matches a name: `san_upn`, `san_email`, `subject_dn` or `cn`. Any other CA you trust could
issue a certificate for `alice@example.com`. So port49 refuses to load a weak kind unless you set both
`allow_weak: true` and `issuers:`, which names the CAs whose certificates may match.

### OIDC, with a certificate port49 issues

Use this if your company has no PKI. `port49 login --oidc` signs the person in at the identity provider
(authorization-code flow with PKCE). The broker checks the ID token against the provider's published keys.
It then issues a short-lived client certificate, 12 hours by default, for a key made on the person's own
host. The agent holds no token.

The key lives where [`issued_key_store`](../../reference/config/client.md#issued_key_store) says ([client reference](../../reference/config/client.md)). A key in
a file can be copied, and whoever copies it holds the session until the certificate ends. A key in a TPM
or hardware token cannot. If the provider is down, people who already hold a certificate keep working
until it ends.

### A directory password and an authenticator code

Use this if your company has neither a PKI nor an identity provider. The person runs
`port49 login --directory`. The directory password and a TOTP code go to the broker over TLS.

The broker checks the code first, then the password, with one bind as the person's own directory entry
(LDAPS or StartTLS). It then issues the same certificate as the OIDC path. The password is never stored,
logged or given to a device.

Wrong attempts are limited:

1. Each person gets 5 failed attempts and each source address 50, per 15 minutes. Past either, sign-in is
   refused until the window ends.
2. Each attempt counts when it arrives, before it is checked, so parallel attempts cannot slip past.
3. A successful sign-in resets that person's count.
4. [`port49 directory unlock <person>`](../../reference/commands/port49.md#port49-directory-unlock) clears a person's count.

!!! warning "Keep your directory's lockout threshold above 9"
    The windows are fixed, so up to 9 failures can land across a window boundary. Active Directory's
    lockout is commonly 10.

Only people sign in this way. A workload's directory entry, one that holds a SPIFFE ID in the workload
attribute, is refused.

To extend a session at its end, the person needs a fresh authentication. On the certificate paths that is
the key's signature over a nonce, so nothing secret crosses the wire again.

## Machines

A workload cannot sign in interactively and has no directory password. Three mechanisms cover it, and
[`port49 workload token`](../../reference/commands/port49.md#port49-workload-token) mints with no agent for any of them. [Scripts and services](../../install/scripts-and-services.md) sets each
one up.

- **Kubernetes service account tokens** are the first choice inside a cluster. The broker checks a
  projected token with the audience `port49` against the cluster's published keys. The principal is
  `system:serviceaccount:<namespace>:<name>`. No secret sits at rest.
- **Workload certificates** are for hosts outside a cluster. The `x509` machine verifier has its own trust
  anchor. The principal is the certificate's one URI SAN, a SPIFFE ID.
- **A machine OIDC client** is for a workload that gets its token from your identity provider. The
  verifier lists the client ids it accepts, each tied to its subject. The principal is `app:<client_id>`.

A workload's access is its own identity subject's in policy. It can be mapped to a directory entry for
group membership, but only to a machine-scoped group.

A deleted service account's token stays valid until its own expiry or [`broker.identity.max_token_age`](../../reference/config/port49d.md#broker-identity-max_token_age),
whichever comes first. To stop it sooner, [revoke](revocation.md) the principal.

## Trust domains

This page explains how port49 keeps a workload from ever acting as a person, and what to set so that holds.
It has no steps. To set up workloads, see [Scripts and services](../../install/scripts-and-services.md).

A leaked service-account credential must never give someone a person's access. So port49 decides whether a
login is a person or a workload by which verifier accepted it. It never goes by a name, a token claim or a
group.

### The rule

A principal's [trust domain](../../reference/words-we-use.md) is whichever of your configured
[verifiers](../../reference/words-we-use.md) checked its credential (for example, your CA's certificates or your Okta
tokens). Configuration declares the verifiers in two lists, `broker.identity.humans` and
`broker.identity.machines`.

```yaml title="port49d.yaml"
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

The values are placeholders. The full key list is in the [port49d reference](../../reference/config/port49d.md).

`issuance: {}` turns on certificate issuance with its defaults. The broker refuses an OIDC human verifier
without it. The one exception is a verifier that sits beside an x509 human verifier and serves only as a
per-login MFA proof.

<span id="what-follows-from-the-rule"></span>

### Refused at login

1. A credential that no verifier accepts is refused at mint with `trust_domain_unresolved`.
2. So is a certificate whose revocation status can't be checked, when
   [`broker.certificate_status.on_unavailable`](../../reference/config/port49d.md#broker-certificate_status-on_unavailable) is `refuse`. See
   [Reason codes](../../reference/reason-codes.md).
3. A certificate whose chain ends at both the people's and the workloads' anchor is refused at the TLS
   handshake. That leaves a log line and an `identity_refused` count, not a decision record.

### Rules for your configuration

1. For OIDC people, set [`principal_domains`](../../reference/config/port49d.md#broker-identity-humans-principal_domains) and [`principal_claim`](../../reference/config/port49d.md#broker-identity-humans-principal_claim). Neither has a default.
   - [`principal_domains`](../../reference/config/port49d.md#broker-identity-humans-principal_domains) limits who a provider may name (`user:<name>@<domain>`).
   - Set [`principal_claim`](../../reference/config/port49d.md#broker-identity-humans-principal_claim) to a claim only your provider's administrators can write.
2. One provider can serve both lists. Use `client_id` for the public client whose ID token a person
   presents. Use `audience` for the API in the access token a service obtains. Each token fits one list,
   and that list decides the domain.
3. Keep the certificate anchors in unrelated hierarchies. The broker refuses to start if one anchor
   directly signs the other. It also refuses any connection whose chain ends at both.
4. For workloads, the rules are:
    - A workload never authenticates with a directory password.
    - The verifier's `filter` keeps a person-like service account out.
    - Directory groups reach a workload only as a `machine_group:` subject, which you opt into per
      verifier, so a workload cannot inherit a person's grants by any route.

### What is trusted, and what is not

| Trusted | Not trusted |
|---|---|
| Your configured CA, or your identity provider's published keys | Any other CA or provider, even one that names the same user: refused |
| The principal the verifier works out: a certificate's mapped entry, an OIDC principal claim, a SPIFFE ID or a service account name | A group or role inside the credential: ignored, because groups come from the directory |
| A directory entry the principal matches exactly once | A name that matches more than one entry: refused |

!!! tip "Test it in CI"
    Principal names show the domain. `user:alice@example.com` is a person. `app:ci-deploy` and
    `spiffe://example.com/backup` are workloads. So a [policy](../../operate/policy/roles-scopes-grants.md) test can check, with no
    credential, that a grant for people never matches a workload.

!!! warning "Inventory write access is a privilege"
    Grants reach devices through [inventory](../../install/devices/index.md) attributes such as `site` and `role`.
    Editing the inventory can move a device under a grant. Give write access only to the people you would
    let change policy.

### port49's own certificates {#your-own-trust-domain}

port49 runs a small CA of its own. After an OIDC or directory-password sign-in, the broker issues a
short-lived certificate from it. That certificate is the only thing port49 issues.

- Only a broker that holds this CA reads the certificate. Devices never see it.
- The CA key is a file in each issuing broker's [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir). It rotates with overlap.
- Do not add this CA to any other trust store.
- Protect `broker.state_dir` like a private key.

## How port49 uses the inventory

This page explains why the inventory matters for access. It has no steps. For steps, see [File or NetBox?](../../install/devices/index.md).

### A device is named by where it connects from

port49d finds out which device is calling from the connection's source address, looked up in the inventory. It never trusts
anything the device sends. A device that isn't in the list gets no answer at all (`device_unknown`). So the inventory
controls access, as the policy does.

On an RFC 8907 device whose key comes from a shared CIDR or attribute key group, the source address is all port49d has. A
shared key plus inventory write access then lets anyone who can add or move an address use any in-range device's grants from
other hardware. That is why a name pin or TLS is the answer for crown-jewel devices
([Who may write the inventory](../../install/devices/index.md#who-may-write-the-inventory)).

### Quarantine {#quarantine}

Some checks need both the policy and the inventory. Examples are a privilege level a platform has no number for, and a
session reply that is longer than the grant allows. A device racked tomorrow with a new platform can fail a check against a
policy that was valid today.

Refusing the whole inventory would block every change for the whole fleet. So port49 **quarantines the device**: the rest
of the fleet moves on, and logins to that device get no answer, so it uses its local login. Quarantine means port49 can't
compute a correct policy for the device. It doesn't mean the device is suspect. What to do when it happens is on
[A device is quarantined](../../fix/devices-left-out.md#quarantine).
