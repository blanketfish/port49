---
title: Identities
description: How port49 knows who is logging in, for people and for workloads.
---

# Identities

port49 has no user accounts or passwords of its own. Each thing that policy uses comes from one place:

| Policy uses | Where it comes from | Example |
|---|---|---|
| The [principal](index.md#glossary) | The credential, checked by a [verifier](index.md#glossary) you configured under `broker.identity.humans` or `broker.identity.machines` | `user:alice@example.com`, from the OIDC `principal_claim`, or, for a certificate, the directory entry it maps to (`principal_attribute`) |
| Groups | The directory (LDAP or Active Directory) when the token is [minted](index.md#glossary), never the credential | A `groups` claim inside an OIDC token is ignored |
| The device | The [inventory](index.md#glossary), by the connection's source address | A scope that selects `site: dc1` |
| The command | The device's authorization request | `show version` |

Two things follow:

- An OIDC deployment with no directory can name people in policy only one by one, by literal identity,
  because there are no groups to read.
- The verifier that accepts a credential decides its [trust domain](trust-domains.md). The keys are in the
  [port49d reference](../reference/config/port49d.md).

After the credential is checked, every sign-in path looks the same: a principal, its groups and a session.

## People

There are three ways to sign in. They differ in how a person proves identity, and in nothing downstream.

### An x509 client certificate

`port49 login` presents a client certificate in a mutual-TLS handshake to the broker, which validates the
chain, expiry, revocation status and the client-authentication usage. The handshake is the proof that the
person holds the key, and the agent keeps that connection for
[the session](tokens-receipts-contexts.md#the-session).

The certificate then has to find the person's directory entry:

1. It must match exactly one entry. No match is refused as `identity_unmapped`. More than one match is
   refused as `identity_ambiguous`, and port49 never picks one.
2. `broker.directory.certificate_mapping` picks which field of the certificate is matched (its `kind`).
3. A strong kind can only be matched by your own PKI: `issuer_serial` matches the exact certificate listed
   in the entry's `altSecurityIdentities`, and `sid` matches the Windows SID in the certificate against the
   entry's `objectSid`.
4. A weak kind matches a name: `san_upn`, `san_email`, `subject_dn` or `cn`. Any other CA you trust could
   issue a certificate for `alice@example.com`.
5. So port49 refuses to load a weak kind unless you set both `allow_weak: true` and `issuers:`, which pins
   the CAs whose certificates may match.

### OIDC, with a certificate port49 issues

This is the path for a company with no PKI. `port49 login --oidc` signs in at the identity provider with the
authorization-code flow (PKCE), and the broker validates the ID token against the provider's published keys.
It then issues a short-lived client certificate (12 hours by default) for a key generated on the person's
own host, and the agent holds no token.

The key lives where `issued_key_store` says ([client reference](../reference/config/client.md)). A key in
a file is copyable, and whoever copies it holds the session until the certificate ends. A key in a TPM or
hardware token is not. If the provider is down, people already holding a certificate keep working until it
ends.

### A directory password and an authenticator code

`port49 login --directory` is for a company with neither a PKI nor an identity provider. The person's
directory password and a TOTP code go to the broker over its TLS. The broker checks the code first, then
the password, by a single bind as the person's own directory entry (LDAPS or StartTLS), then issues the
same certificate as the OIDC path. The password is never stored, logged or given to a device.

Wrong attempts are limited:

1. Each person gets 5 failed attempts and each source address 50, per 15 minutes. Past either, the sign-in
   is refused until the window ends.
2. Each attempt counts when it arrives, before it is checked, so parallel attempts cannot slip past.
3. A successful sign-in resets that person's count.
4. Keep your directory's lockout threshold above 9. The windows are fixed, so up to 9 failures can land across a window boundary (Active Directory's lockout is commonly 10).
   `port49 directory unlock <person>` clears a person's count.

Only people sign in this way. A workload's directory entry (one that holds a SPIFFE ID in the workload attribute) is
refused. Workloads use the paths below.

Extending a session at its end needs a fresh authentication event, which on the certificate paths is
the key's signature over a nonce, so nothing secret crosses the wire again.

## Machines

A workload cannot sign in interactively and has no directory password. Three mechanisms cover it,
and `port49 workload token` mints with no agent for any of them. [Workloads](../admin/workloads.md) sets each one up.

- Kubernetes service account tokens are the first choice inside a cluster. The broker validates a projected
  token with the audience `port49` against the cluster's published keys, and the principal is
  `system:serviceaccount:<namespace>:<name>`. There is no secret at rest.
- Workload certificates are for hosts outside a cluster. The `x509` machine verifier has its own trust
  anchor, and the principal is the certificate's one URI SAN, a SPIFFE ID.
- A machine OIDC client is for a workload that gets its token from your identity provider. The verifier
  lists the client ids it accepts, each tied to its subject, and the principal is `app:<client_id>`.

A workload's access is its own identity subject's in policy. It can be mapped to a directory entry for group
membership, but only to a machine-scoped group.

A deleted service account's token stays valid until its own expiry or `broker.identity.max_token_age`,
whichever comes first. To stop it sooner, [revoke](revocation.md) the principal.

## Which one to use

For people:

| You have | Use |
|---|---|
| A PKI and hardware keys | An x509 client certificate |
| An identity provider and no PKI | OIDC: `port49 login --oidc` |
| Neither | A directory password and an authenticator code: `port49 login --directory` |

For automation:

| It runs on | Use |
|---|---|
| Kubernetes | Its service account token |
| Static hosts | A workload certificate |
| Anywhere your identity provider issues it a token | A machine OIDC client |
