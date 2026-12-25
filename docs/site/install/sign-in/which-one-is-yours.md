---
title: Choose how people sign in
description: Pick OIDC, client certificates or a directory password by what your company already has.
---

# Which one is yours?

Take the first row that is true for your people.

We recommend turning on a security key as well. With [`require_hardware_key_touch`](../../reference/config/port49d.md#broker-identity-issuance-require_hardware_key_touch) on, a stolen password or laptop alone can't create a certificate, because port49 also asks for a touch on a real YubiKey. [The steps and limits](which-one-is-yours.md#security-key).

| Your people | Choose | Know this first |
|---|---|---|
| sign in to company apps on one web page, such as Microsoft Entra ID, Okta or Keycloak | [OIDC](oidc.md), the standard behind that page | We have tested Keycloak only. |
| have a personal certificate from your company, on a laptop or a smart card | [Client certificate](client-certificate.md) | Your CA must publish which certificates it has revoked. |
| have only an Active Directory or LDAP password | [Directory password](directory-password.md) | They also type a code from an authenticator app. |

You can add a second way later.

**Do you want to give access by group?** Then you also need Active Directory or LDAP, whichever row you took: port49 can't read
groups from Entra ID or Okta. See [Groups from your directory](groups.md). Without one, you list each person in the policy.

## Turn on a security key (recommended) {#security-key}

It is off by default and never required, so you decide. When it is on, port49 gives a certificate only to a person who holds a YubiKey and touches it. It works with OIDC and with a directory password, not with a client certificate.

Set [`require_hardware_key_touch`](../../reference/config/port49d.md#broker-identity-issuance-require_hardware_key_touch) to `true` under `issuance`, and name
Yubico's roots in [`attestation_roots_file`](../../reference/config/port49d.md#broker-identity-per_login_mfa-hardware_key_touch-attestation_roots_file)
([where that file is](../../agents/sign-in.md#attestation-roots)). The broker won't start without it.

```yaml title="port49-broker.yaml"
broker:
  identity:
    issuance: {require_hardware_key_touch: true}
    per_login_mfa:
      hardware_key_touch: {attestation_roots_file: /usr/share/port49/yubico-piv-attestation-roots.pem}
```

Everyone then sets up a YubiKey first ([Hardware keys](../../use/hardware-keys.md)). Know these limits:

- port49 checks that the key is a genuine YubiKey, not whose it is. Anyone with a YubiKey and a person's password passes, so also use a second factor at your identity provider. Tying each key to a person comes after `v0.1.0`.
- A certificate from your own CA isn't port49's to issue, so this doesn't reach it. `check-config` says so if you list both.
- People who already have a certificate keep it until it expires.

Next: the page of your choice.
