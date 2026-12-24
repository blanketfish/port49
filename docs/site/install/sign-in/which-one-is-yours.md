---
title: Choose how people sign in
description: Pick OIDC, client certificates or a directory password by what your company already has.
---

# Which one is yours?

Pick by what your company already has. Most teams use their identity provider.

| You have | Choose | Know this first |
|---|---|---|
| An identity provider, such as Keycloak, Entra ID or Okta | [OIDC](oidc.md) | We have tested Keycloak only. With Entra ID, a logout there doesn't end port49 access. |
| A CA that gives people certificates | [Client certificate](client-certificate.md) | port49 must be able to ask whether a certificate was revoked: the CA needs an OCSP responder or a CRL. |
| Only an LDAP directory or Active Directory | [Directory password](directory-password.md) | People also enter a code from an authenticator app. |

You can offer more than one. The same domain can't sign in by password and by OIDC: the broker refuses that config, because an
attacker would choose the password.

To give access by group, port49 needs a directory whichever way people sign in. It doesn't read the identity provider's groups. See
[Groups from your directory](groups.md). Without a directory, list each person in the policy.

You set the choice in the broker's config at step 4 of the install. If you haven't, go back to it:
[systemd](../systemd.md#how-people-sign-in), [containers](../containers.md#how-people-sign-in) or [Helm](../helm.md#how-people-sign-in).

Next: the page of your choice.
