---
title: Sign in with OIDC
description: Let people sign in to port49 on your company's sign-in page, with the settings for Keycloak, Microsoft Entra ID and Okta.
---

# OIDC

Let people sign in to port49 on your company's sign-in page. port49 gives each
of them a certificate that lasts 12 hours. You need the broker with its issuing CA (step 7 of your install guide), and someone who may register an
application at your provider.

!!! warning "We have tested Keycloak only"
    The steps for Entra ID and Okta come from their documentation and port49's code. Nobody has run them. Sign in with a test
    account before people depend on it.

!!! tip "Highly recommended: require a YubiKey touch"
    A stolen password or laptop alone then can't sign in. [Turn it on](security-key.md) once everyone has a YubiKey.

You change the config on **every broker server**.

## 1. Register port49 at your provider {#set-it-up}

After the sign-in, the provider sends the browser to port 18749 on the person's own computer, where `port49` waits for it.

=== "Keycloak"

    1. Under **Clients**, choose **Create client**, type OpenID Connect, with the client ID `port49`.
    2. Leave **Client authentication** off and **Standard flow** on.
    3. Set **Valid redirect URIs** to `http://127.0.0.1:18749/callback`, and save.
    4. Under **Logout settings**, turn **Front channel logout** off. It is on in a new client, and then Keycloak never tells port49 about
       a logout. Set **Backchannel logout URL** to `https://<broker>:8443/v1/logout`, and turn **Backchannel logout session required** on.
    5. Give each user an email address and turn **Email verified** on. port49 refuses an address that isn't verified.

=== "Microsoft Entra ID"

    1. Under **Entra ID > App registrations**, choose **New registration**. Name it `port49` and choose **Single tenant only**.
    2. Copy the application (client) ID and the directory (tenant) ID.
    3. Under **Manifest**, add `http://127.0.0.1:18749/callback` to the `redirectUris` of `publicClient`. The form for redirect addresses refuses it.
    4. Under **Token configuration**, choose **Add optional claim**, token type **ID**, and add `auth_time`. port49 refuses every
       sign-in without it.

=== "Okta"

    1. Under **Applications**, choose **Create App Integration**, then **OIDC - OpenID Connect** and **Native Application**.
    2. Keep the grant type **Authorization Code**, and set the sign-in redirect URI to `http://127.0.0.1:18749/callback`.
    3. Assign the people who will use port49, and copy the client ID.

## 2. Write it in the broker's config {#what-a-provider-may-name}

Put your provider's values in the `oidc` entry you made in step 4 of your install guide
([systemd](../systemd.md#how-people-sign-in), [containers](../containers.md#how-people-sign-in),
[Helm](../helm.md#how-people-sign-in)):

=== "Keycloak"

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        humans:
          - type: oidc
            issuer: https://keycloak.example.com/realms/corp
            client_id: port49
            principal_claim: email
            scopes: [email]
            principal_domains: ["example.com"]
        issuance: {}
    ```

=== "Microsoft Entra ID"

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        humans:
          - type: oidc
            issuer: https://login.microsoftonline.com/<tenant ID>/v2.0
            client_id: <client ID>
            principal_claim: preferred_username
            scopes: [profile]
            principal_domains: ["example.com"]
        issuance: {}
    ```

=== "Okta"

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        humans:
          - type: oidc
            issuer: https://<your org>.okta.com
            client_id: <client ID>
            principal_claim: preferred_username
            scopes: [profile]
            principal_domains: ["example.com"]
        issuance: {}
    ```

- [`principal_claim`](../../reference/config/port49d.md#broker-identity-humans-principal_claim) is where port49 finds the person's name. It
  must look like `alice@example.com`, and your policy then calls that person `user:alice@example.com`. In Keycloak, `preferred_username` is a bare `alice`, which port49 refuses.
- [`scopes`](../../reference/config/port49d.md#broker-identity-humans-scopes) asks the provider to send that name.
- [`principal_domains`](../../reference/config/port49d.md#broker-identity-humans-principal_domains) lists the domains whose people may sign in.
- [`certificate_lifetime`](../../reference/config/port49d.md#broker-identity-issuance-certificate_lifetime), under `issuance`, changes the 12 hours (1 to 24).

!!! warning "The name decides who a person is"
    Whoever can change it at the provider can become someone else, so only your administrators may. Don't give a leaver's
    name to a new person: they could get the leaver's access.

**If your company's own CA issued the provider's certificate,** put that CA's file where the broker can read it, and name it in
[`ca_file`](../../reference/config/port49d.md#broker-identity-humans-ca_file):

| Installed with | Put the file at | `ca_file` |
|---|---|---|
| systemd | `/etc/port49/idp-ca.pem` | the same |
| Containers | `local/broker/idp-ca.pem` | `/etc/port49/broker/idp-ca.pem` |
| Helm | key `idp-ca.pem` of the Secret `port49-sign-in-ca` | `/etc/port49/sign-in-ca/idp-ca.pem` |

With Helm, put the block under `config.broker` in `values.yaml`. Then check the config ([`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config)) and restart the broker:

--8<-- "docs/site/_snippets/restart-broker.md"

**When that CA changes,** put the old and the new one in the file, and restart every broker. The broker reads it only when it starts. The alert
[`port49_oidc_keys_stale`](../../reference/alerts.md#port49_oidc_keys_stale) fires if it can't reach the provider. We haven't tested this.

You try the sign-in on the next page. If it is refused, the broker's log says why, in a line that starts `identity: a bearer token was refused`.

## When someone leaves your company {#back-channel-logout}

!!! warning "Run `port49 revoke` for everyone who leaves your company"
    Disabling a person at the provider only stops their next sign-in. The certificate they have works for up to 12 hours more, and a
    device session that is open can last longer. [`port49 revoke`](../../reference/commands/port49.md#port49-revoke) ends it now
    ([how](../../operate/people/revoke.md)).

With Keycloak, a logout also ends the person's port49 sessions. For that, Keycloak must reach the broker and trust the
CA of its certificate (Keycloak's `--truststore-paths`), and it tries only once. If
the broker couldn't act on it, [its log prints the commands to run](../../reference/log-lines.md#a-logout-did-not-land). Entra ID sends no such logout. We don't know whether Okta does.

While the provider is down, nobody can sign in, and people who have a certificate keep working until it ends.

Next: [Set up your own client](../your-client.md), and sign in.

When you need it: [every case](../../agents/sign-in.md#oidc).
