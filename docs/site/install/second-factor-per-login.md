---
title: A second factor at each device login
description: Require a touch on a hardware key or a fresh sign-in at your identity provider each time someone logs in to chosen devices.
---

# A second factor at each device login {#per_login_mfa}

At the end, a login to the devices you choose needs a fresh proof: a touch on the person's hardware key, or a new sign-in with a
second factor at your identity provider. The daily sign-in stays as it is.

!!! warning "Someone without the proof can't log in"
    Before you turn this on, everyone who needs these devices must have a [YubiKey set up](../use/hardware-keys.md), or your provider must be ready
    (below). A person whose session key is in a file can't use the touch.

## 1. Mark the devices in the policy

This asks for a touch on every device whose `tier` is `core`:

```yaml title="policy.yaml"
scopes:
  - name: core
    match: {tier: core}
    on_missing: include
    security_log: true
    per_login_mfa: {accept: [hardware_key_touch], reuse_for: 5m}
```

- [`accept`](../reference/config/policy.md#scopes-per_login_mfa-accept): `hardware_key_touch`, `idp_mfa` (the provider), or both.
- [`reuse_for`](../reference/config/policy.md#scopes-per_login_mfa-reuse_for): how long one proof counts, 15 minutes unless you set it.
- [`on_missing: include`](../reference/config/policy.md#scopes-on_missing): a device with no `tier` needs the proof too. With `exclude`, a sync that
  loses the `tier` would switch the proof off.

Use this scope only for the proof. port49 refuses a grant on an `include` scope, so your grants stay on other scopes.

## 2. Test it and put it in place

`port49 explain` ([reference](../reference/commands/port49.md#port49-explain)) shows what a login needs:

```sh title="In your policy repository"
port49 explain --policy policy.yaml --inventory inventory.yaml --principal user:alice@example.com --device core1 --command "show version"
```

You should see `per_login_mfa accept hardware_key_touch`. Then [put the policy in place](../operate/policy/put-in-place.md). Open sessions go on. Scripts
and services need no proof, unless you set [`applies_to_machines`](../reference/config/policy.md#defaults-per_login_mfa-applies_to_machines).

## The provider instead of a touch

`idp_mfa` needs an [OIDC](sign-in/oidc.md) provider whose sign-in says `mfa` in the token's `amr` claim. Keycloak doesn't by
default: [what to set](../agents/sign-in.md#per-login). We haven't tested another provider.
