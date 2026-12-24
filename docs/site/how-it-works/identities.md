---
title: Identities
description: How port49 knows who is logging in, for people and for workloads.
---

# Identities

This page explains how port49 finds out who is logging in, and which sign-in method suits your
organization. It has no steps. To set a method up, see [Sign-in with OIDC](../install/sign-in/oidc.md),
[client certificates](../install/sign-in/client-certificates.md) or [a directory password](../install/sign-in/directory-password.md).

port49 has no user accounts or passwords of its own. It checks a credential you already
have, then takes the person's groups from your directory.

## Which one to use

For people:

| You have | Use |
|---|---|
| A PKI and hardware keys | An x509 client certificate |
| An identity provider and no PKI | OIDC: [`port49 login --oidc`](../reference/commands/port49.md#port49-login) |
| Neither | A directory password and an authenticator code: `port49 login --directory` |

For automation:

| It runs on | Use |
|---|---|
| Kubernetes | Its service account token |
| Static hosts | A workload certificate |
| Anywhere your identity provider issues it a token | A machine OIDC client |

All three people paths end the same way. port49 has a [principal](../start/words-we-use.md) (the name it gives
the person), the person's groups and a session. Nothing downstream differs.

## Where each fact comes from

| Policy uses | It comes from | Example |
|---|---|---|
| The principal | The credential, checked by a [verifier](../start/words-we-use.md) you configured under `broker.identity.humans` or `broker.identity.machines` | `user:alice@example.com`, from the OIDC [`principal_claim`](../reference/config/port49d.md#broker-identity-humans-principal_claim). For a certificate, it is the directory entry the certificate maps to ([`principal_attribute`](../reference/config/port49d.md#broker-directory-principal_attribute)). |
| Groups | The directory (LDAP or Active Directory), read when the token is [minted](../start/words-we-use.md). Never the credential. | A `groups` claim inside an OIDC token is ignored. |
| The device | The [inventory](../start/words-we-use.md), by the connection's source address | A scope that selects `site: dc1` |
| The command | The device's authorization request | `show version` |

Two things follow:

- An OIDC deployment with no directory can name people in policy only one by one, by literal identity.
  There are no groups to read.
- The verifier that accepts a credential decides its [trust domain](trust-domains.md). The keys are in
  the [port49d reference](../reference/config/port49d.md).

## People

### An x509 client certificate

[`port49 login`](../reference/commands/port49.md#port49-login) presents a client certificate to the broker. The broker checks the chain, the expiry, the
revocation status and the client-authentication usage. The handshake proves the person holds the key. The
agent keeps that connection for [the session](tokens-receipts-contexts.md#the-session).

Then the certificate has to find the person's directory entry. It must match exactly one entry.

- No match is refused as `identity_unmapped`.
- More than one match is refused as `identity_ambiguous`. port49 never picks one.

[`broker.directory.certificate_mapping`](../reference/config/port49d.md#broker-directory-certificate_mapping-kind) picks which field of the certificate is matched (its `kind`). A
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

The key lives where [`issued_key_store`](../reference/config/client.md#issued_key_store) says ([client reference](../reference/config/client.md)). A key in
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
4. [`port49 directory unlock <person>`](../reference/commands/port49.md#port49-directory-unlock) clears a person's count.

!!! warning "Keep your directory's lockout threshold above 9"
    The windows are fixed, so up to 9 failures can land across a window boundary. Active Directory's
    lockout is commonly 10.

Only people sign in this way. A workload's directory entry, one that holds a SPIFFE ID in the workload
attribute, is refused.

To extend a session at its end, the person needs a fresh authentication. On the certificate paths that is
the key's signature over a nonce, so nothing secret crosses the wire again.

## Machines

A workload cannot sign in interactively and has no directory password. Three mechanisms cover it, and
[`port49 workload token`](../reference/commands/port49.md#port49-workload-token) mints with no agent for any of them. [Workloads](../install/workloads/index.md) sets each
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

A deleted service account's token stays valid until its own expiry or [`broker.identity.max_token_age`](../reference/config/port49d.md#broker-identity-max_token_age),
whichever comes first. To stop it sooner, [revoke](revocation.md) the principal.
