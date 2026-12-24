---
title: How it works
description: "Why port49 behaves the way it does: how it knows who is logging in, what it stores, what a restore does and what ending access can and cannot do."
---

# How it works

These pages explain why port49 behaves the way it does. Each one answers one question, and none has steps.
To do something, use the Install, Operate or Fix a problem pages. If you are new, read
[How a login works](../start/how-a-login-works.md) first.

## Logins and identity

- [Identities](identities.md): how does port49 know who is logging in, for people and for workloads?
- [Tokens, receipts and contexts](tokens-receipts-contexts.md): what does port49 store for one device login, and
  for how long?
- [Trust domains](trust-domains.md): why can a workload never act as a person?
- [Revocation](revocation.md): how is access ended, and what can't a revoke reach?

## Devices

- [How port49 uses the inventory](the-inventory.md): why is a device named by where it connects from, why is
  editing the inventory a privilege, and what does quarantine mean?
- [What happens at the connection limit](connection-limit.md): what does port49d do when it has no free
  connection slot?

## Stores, secrets and restores

- [What the stores do](../agents/stores.md): what do the directory store and the session store hold, and what does each do
  when it fails?
- [What a restore does](../agents/restores.md): what happens to revocations and tokens when etcd goes back to a snapshot, and
  why is a restored token refused?
- [How port49 reads secret files](secret-files.md): how does a policy name a secret, which files does port49
  accept, and why does it refuse the others?
