---
title: How it works
description: "Why port49 behaves the way it does: how it knows who is logging in, what it stores for a login, and what ending access can and cannot do."
---

# How it works

These pages explain why port49 behaves the way it does. They have no steps to follow. To do something, use
the Install, Operate or Fix a problem pages instead. If you are new, read
[How a login works](../concepts/index.md) first.

## Logins and identity

- [Identities](identities.md): how port49 knows who is logging in, for people and for workloads.
- [Tokens, receipts and contexts](tokens-receipts-contexts.md): what port49 stores for one device login, and
  for how long.
- [Trust domains](trust-domains.md): why a workload can never act as a person.
- [Revocation](revocation.md): how access is ended, and what it can't reach.

## Devices

- [How port49 uses the inventory](the-inventory.md): why a device is named by where it connects from, why editing the
  inventory is a privilege, and what quarantine means.

## Stores and restores

- [What the stores do](stores.md): what the directory store and the session store hold, and what each does when it fails.
- [What a restore does](restore.md): what happens to revocations and tokens when etcd goes back to a snapshot, and why a
  restored token is refused.
