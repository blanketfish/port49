---
title: Choose how people sign in
description: Pick OIDC, client certificates or a directory password by what your company already has.
---

# Which one is yours?

Take the first row that is true for your people.

| Your people | Choose | Know this first |
|---|---|---|
| sign in to company apps on one web page, such as Microsoft Entra ID, Okta or Keycloak | [OIDC](oidc.md), the standard behind that page | We have tested Keycloak only. |
| have a personal certificate from your company, on a laptop or a smart card | [Client certificate](client-certificate.md) | Your CA must publish which certificates it has revoked. |
| have only an Active Directory or LDAP password | [Directory password](directory-password.md) | They also type a code from an authenticator app. |

You can add a second way later.

!!! tip "Highly recommended: require a YubiKey touch"
    With [`require_hardware_key_touch`](../../reference/config/port49d.md#broker-identity-issuance-require_hardware_key_touch) on, a stolen password or
    laptop alone can't create a certificate: port49 also asks for a touch on a real YubiKey. [Turn it on](which-one-is-yours.md#security-key).

**Do you want to give access by group?** Then you also need Active Directory or LDAP, whichever row you took: port49 can't read
groups from Entra ID or Okta. See [Groups from your directory](groups.md). Without one, you list each person in the policy.

## Require a YubiKey touch (highly recommended) {#security-key}

port49 then gives a certificate only to someone who touches a real YubiKey that holds the certificate's key. It works with OIDC and with a
directory password. It is off until you turn it on.

1. Have everyone [set up their YubiKey](../../use/hardware-keys.md). Without one, they can't sign in once this is on.
2. Turn on [`require_hardware_key_touch`](../../reference/config/port49d.md#broker-identity-issuance-require_hardware_key_touch), and restart the broker:

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        issuance: {require_hardware_key_touch: true}
    ```

The broker also needs Yubico's certificates, in
[`attestation_roots_file`](../../reference/config/port49d.md#broker-identity-per_login_mfa-hardware_key_touch-attestation_roots_file). The shipped
configuration has them.

Good to know:

- **Try it with one person first.** We have tested this login with simulated keys, and the touch itself on a real YubiKey, but not the two
  together yet.
- **Keep a second factor at your identity provider.** port49 checks that the YubiKey is real, not whose it is. Someone who can fully sign in
  as you could use a YubiKey of their own.
- **Turn it on at every broker.** One without it still issues certificates the others accept.
- **Certificates from your own CA aren't covered.** Your CA decides how those are made.
- **Certificates people already have** work until they expire, 12 hours at most unless you changed that.

Next: the page of your choice.
