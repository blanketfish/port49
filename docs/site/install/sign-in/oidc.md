---
title: Sign in with OIDC
description: Register port49 with an OIDC provider, turn on certificate issuance and back-channel logout, and recover when a logout did not land.
---

# OIDC

This page connects port49 to an OIDC provider such as Keycloak, Entra ID or Okta. At the end people sign in at the
provider, the broker checks the sign-in and issues a short-lived certificate, and with a provider that sends back-channel logouts, such as Keycloak, a logout there ends
their port49 sessions. [Identities](../../start/background/identities.md) explains how that certificate becomes a login.

## Set it up

!!! warning "Entra ID and Okta: read this first"
    We have tested port49 with Keycloak only. Try any other provider with a test account before people depend on it.

    **Microsoft Entra ID**

    - Set `principal_claim: preferred_username`. With `email`, port49 needs `email_verified: true` in the token, and Entra's
      [list of supported claims](https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration) doesn't have it, so expect
      every sign-in to be refused.
    - Set `issuer: https://login.microsoftonline.com/<your tenant id>/v2.0`, with your own tenant's id and never `common`.
    - Signing someone out or disabling them in Entra does **not** end their port49 access: the same list offers no back-channel logout. Their
      access goes on until their port49 certificate expires, up to 12 hours by default. To end it now, run
      [`port49 revoke`](../../reference/commands/port49.md#port49-revoke) ([how](../../operate/people/revoke.md)).

    **Okta:** we don't know whether its tokens carry `email_verified`, or whether it sends a back-channel logout. Check both. Until you have,
    revoke people with `port49 revoke` too.

1. In the provider, register a public client for port49: no client secret, the authorization code flow with PKCE (the
   provider's "standard flow"). Give it two addresses:

    - The redirect address `http://127.0.0.1:18749/callback`. The `port49` client sends the sign-in back to a port on its own
      computer. Name a fixed one: 18749 is the one we tested, on Keycloak. Set the same number as
      [`oidc_redirect_port`](../../reference/config/client.md#oidc_redirect_port) in
      [your client config](../your-client.md). With a provider that accepts any port on `127.0.0.1` you could leave the port unset, but we haven't tested one.
    - The back-channel logout URL `https://<broker>:<port>/v1/logout`, with backchannel logout session required on. With two brokers, `<broker>` is the one name that both brokers' certificates carry. The provider posts to this address over the network, so it must be reachable from the provider (with containers, publish the broker on the host's address).

    The broker must reach the provider's discovery and JWKS URLs. Behind a proxy, set `HTTPS_PROXY` and `NO_PROXY` on the
    broker. The start line says how each issuer is fetched.

2. Check the broker config. You set it in step 4 of the install guide for your install method
   ([systemd](../systemd.md#how-people-sign-in), [containers](../containers.md#how-people-sign-in) or
   [Helm](../helm.md#how-people-sign-in)): an `oidc` entry under `humans:` and `issuance: {}`, with no `x509` entry when
   nobody uses certificates. Its values must match the provider:

    - [`issuer`](../../reference/config/port49d.md#broker-identity-humans-issuer): the provider's issuer URL
    - [`client_id`](../../reference/config/port49d.md#broker-identity-humans-client_id): the public client you registered
    - [`principal_claim`](../../reference/config/port49d.md#broker-identity-humans-principal_claim): the token claim that names the person
    - [`principal_domains`](../../reference/config/port49d.md#broker-identity-humans-principal_domains): the domains whose people may sign in
    - [`certificate_lifetime`](../../reference/config/port49d.md#broker-identity-issuance-certificate_lifetime): how long the issued certificate lasts
    - [`ca_file`](../../reference/config/port49d.md#broker-identity-humans-ca_file): the CA of the provider's TLS certificate, if it is your company's own CA. Leave it out for a public one.

    **A provider with your company's CA.** Both the broker and each person's client must know that CA. Without it, a login stops with
    `certificate signed by unknown authority`. The CA file is public. For the broker:

    | Installed with | Put the CA at | `ca_file` |
    |---|---|---|
    | systemd | `/etc/port49/idp-ca.pem` on every broker server | `/etc/port49/idp-ca.pem` |
    | containers | `local/broker/idp-ca.pem`, and `setup` copies it | `/etc/port49/broker/idp-ca.pem` |
    | Helm | a key `idp-ca.crt` in the Secret `port49-broker-tls` | `/etc/port49/broker/idp-ca.crt` |

    For the client, set [`oidc_ca`](../../reference/config/client.md#oidc_ca) ([your own client](../your-client.md#3-write-the-client-config)).

    `issuance: {}` takes the defaults. [`certificate_lifetime`](../../reference/config/port49d.md#broker-identity-issuance-certificate_lifetime) is 12h by default and may be 1h to 24h: write
    `issuance: {certificate_lifetime: 12h}` to set it. To keep client certificates beside OIDC, keep the `x509` entry.
    The config refuses an `oidc` human verifier with no `issuance`, unless an x509 verifier with `per_login_mfa.idp_mfa`
    sits beside it.

3. Make the issuing CA once, on one broker: [`port49-broker init-issuer`](../../reference/commands/port49-broker.md#port49-broker-init-issuer). Step 7 of your install guide has the command, and
   [key rotation](../../operate/keys/issuing-ca.md#the-issuing-ca) covers copying it to other brokers. If the CA was lost,
   restore it from another broker or a backup instead: certificates from the old CA don't work with a new one.

4. Restart the broker. Then sign in from a test account, with `port49` installed and configured for this broker
   ([Set up your own client](../your-client.md), the next Install step, does both). On your workstation, run:

    Command reference: [`port49 login`](../../reference/commands/port49.md#port49-login).

    ```sh title="On your workstation"
    port49 login --oidc
    ```

    Look for `port49: logged in to <broker>; the session ends at <time>`.

## What a provider may name

[`principal_claim`](../../reference/config/port49d.md#broker-identity-humans-principal_claim) is required: `email`, `preferred_username` or `upn`. Whichever you choose, its value must read
`name@domain`, in printable ASCII, and the domain must be in [`principal_domains`](../../reference/config/port49d.md#broker-identity-humans-principal_domains). It is lower-cased into
`user:<value>`, which is what a policy's `identity` lists, such as `user:alice@example.com`.

!!! warning "Keycloak's `preferred_username` is a bare name"
    In Keycloak it is the login name, such as `alice`, with no `@`, so every sign-in is refused. Use `email`, as the examples do. With `email`
    the provider must say `email_verified: true`: in Keycloak, set **Email verified** on each user. Or turn on **Email as username** in the realm, and
    `preferred_username` becomes the address (we haven't tested that setting).

`principal_domains` is required and bounds who the provider may name. A machine client's `sub` is read from the provider:
in Keycloak the client's "Service account roles" user id, in Entra ID the service principal's object id.

## When the provider is unreachable

The broker keeps the provider's signing keys in [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir) (`oidc-<hash>.json`) and refreshes them every
`jwks_refresh_interval` (1h). A fetch failure never changes `/readyz`.

1. While the provider is down, tokens signed by the held keys keep verifying, up to `jwks_max_age` (24h by default, up
   to 720h).
2. After that, every token from it is refused `identity_provider_unavailable`.
3. Certificate logins and live device sessions are unaffected throughout.
4. To accept the held keys longer, raise [`broker.identity.jwks_max_age`](../../reference/config/port49d.md#broker-identity-jwks_max_age) and restart the broker. With etcd, check
   that the store is reachable first, because a start waits for it. With the memory store, a restart ends every session.

The broker says each state once. On etcd, for example:

```text title="You should see"
identity: <issuer>: no key refreshed within broker.identity.jwks_max_age (<jwks_max_age>; the last at <time>); every token from it is refused identity_provider_unavailable until a fetch succeeds; certificate logins and live device sessions are unaffected; to accept the held keys meanwhile, raise broker.identity.jwks_max_age (up to 720h) and restart <process> after checking that the store is reachable, because a start waits for it
```

## A person's ID token is not a bearer credential

The broker accepts a person's ID token in two places only:

- `POST /v1/certificate`, to exchange a fresh sign-in for a certificate. The sign-in must be at most 5 minutes old and bound
  to the request. Otherwise the answer is `sign_in_not_fresh`, `sign_in_not_bound` or `sign_in_not_certifiable`.
- `POST /v1/mfa`, as the proof of an `idp_mfa` per-login check.

Anywhere else, including `/v1/refresh`, it is refused 401 `trust_domain_unresolved`. So a stolen ID token can't be replayed
to act as the person.

Even at `POST /v1/certificate` the token's nonce must name the public key of the certificate request, and that key must
sign the request, or a thief gets `sign_in_not_bound`. A sign-in is exchanged once; a second exchange gets
`sign_in_spent`. `max_token_age` is 2h by default and `clock_skew` is 1m.

## Back-channel logout

With a provider that supports it, when a person signs out there or an administrator ends their session, the provider tells the broker and
the broker ends the person's port49 sessions. The body is form-encoded, at most 16 KiB.

A logout token that carries both `sid` and `sub` is handled as two logouts. So every session of that `sub` ends, not only
the one that signed out. Both sessions' ID tokens were refused `credential_revoked`.

A logout leaves no standing mark, so the person can sign in again after `clock_skew`. In the decision log the revoke has
origin `backchannel_logout <issuer>`.

??? info "How we tested this"
    Cells 6a to 6e of the
    [Arista EOS end-to-end run](https://github.com/blanketfish/port49/blob/main/tests/lab/results/oidc-e2e-arista_eos.md).
    The token forms and the no-retry result are in
    [L45](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L45-keycloak.md).

The broker keeps the logout record for `max_token_age` plus twice `clock_skew` (on an issuing broker,
`max(max_token_age, 24h)` plus twice `clock_skew`).

### When a logout did not land

If the broker cannot write the record, it answers 503 and the provider retries. Keycloak does not retry a failed logout.
In that case the broker's log spells out the recovery for the principal. Run both steps on your workstation. They need
`revoke_others` and `lift_revocations` and a touch each:

1. End the principal's sessions: [`port49 revoke --principal <principal>`](../../reference/commands/port49.md#port49-revoke).
2. Lift the revocation: `port49 revoke --lift --principal <principal>`. When to lift depends on the log line:
    - If the decision log shows the `backchannel_logout` record, lift at once.
    - If the logout wrote nothing, lift only after the time the line prints. Lifting early lets the held token mint
      again.

The [3am index](../../fix/index.md) has both forms of the line in full.
