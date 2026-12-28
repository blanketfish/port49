---
title: Choose how people sign in
description: Choose how people prove who they are, and where port49 finds their groups.
---

# Which one is yours?

You set up two things: how people prove who they are, and where port49 finds their groups.

## 1. How do your people sign in?

Take the first row that is true for them. You can add a second way later.

| Your people | Choose |
|---|---|
| sign in to company apps on one web page, such as Microsoft Entra ID, Okta or Keycloak | [OIDC](oidc.md), the standard behind that page |
| have a personal certificate from your company, on a laptop or a smart card | [Client certificate](client-certificate.md) |
| have only an Active Directory or LDAP password | [Directory password](directory-password.md) |

## 2. Where are their groups?

| You have | Do this |
|---|---|
| Active Directory or LDAP | [Connect it](groups.md). Your policy can then give access to a group. Directory passwords need it too. |
| neither | List each person in the policy by name. That works well for a small team. |

port49 can't read groups from Entra ID or Okta.

<a id="security-key"></a>

!!! tip "Highly recommended: require a YubiKey touch"
    A stolen password or laptop alone then can't sign in. [Turn it on](security-key.md) once everyone has a YubiKey. It works with OIDC and with a directory password.

Next: the page of your choice.
