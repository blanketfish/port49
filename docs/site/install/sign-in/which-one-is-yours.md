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

**Do you want to give access by group?** Then you also need Active Directory or LDAP, whichever row you took: port49 can't read
groups from Entra ID or Okta. See [Groups from your directory](groups.md). Without one, you list each person in the policy.

Next: the page of your choice.
