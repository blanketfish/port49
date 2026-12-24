---
title: Set up admin access
description: Choose at least two people who may run port49 revoke and port49 directory, give them the right, and set up their security keys.
---

# Set up admin access

A port49 admin can end another person's access ([`port49 revoke`](../reference/commands/port49.md#port49-revoke)) and reset their second factor
(`port49 directory`). This is not about admin rights on your switches. At the end, at least two people can do it from their own
computers. Do it now: when someone steals a laptop, it's too late.

Each admin needs a YubiKey. Every admin command asks for a touch, so a stolen session alone can't run one.

## 1. Give two people the right

```yaml title="policy.yaml"
subjects:
  - {name: oncall_a, identity: ["user:a@example.com"], api: [revoke_others, lift_revocations]}
  - {name: oncall_b, identity: ["user:b@example.com"], api: [revoke_others, lift_revocations]}
```

- [`identity`](../reference/config/policy.md#subjects-identity) names the person. If they are already in the policy, add `api:` to that
  subject. port49 refuses a second one with the same name.
- [`api`](../reference/config/policy.md#subjects-api) lists the rights: `revoke_others` ends someone's access and `lift_revocations` undoes that.
  With directory passwords, add `reset_second_factor` and `unlock_sign_in`. [All rights](../operate/policy/roles-scopes-grants.md#api-rights).

!!! warning "Name at least two admins by `identity:`"
    A `group:` can hold these rights too, but port49 looks a group up in your directory, and that may be down when you need an admin.

[Put the policy in place](../operate/policy/put-in-place.md), on the brokers too.

## 2. Set up each admin's YubiKey

Each admin does this on their own computer, with the YubiKey plugged in.

**With OIDC or a directory password**, [`port49 hwkey setup`](../reference/commands/port49.md#port49-hwkey-setup) writes the two keys into
the client config. If the YubiKey has none yet, it prints the commands that make them:

```sh title="On your workstation"
port49 hwkey setup
port49 login
```

**With a client certificate**, the certificate's own key must be on the YubiKey, with a second key for the touch. Set
[`key`](../reference/config/client.md#key) and [`touch_key`](../reference/config/client.md#touch_key) yourself, as
[Hardware keys](../use/hardware-keys.md) shows, then run [`port49 login`](../reference/commands/port49.md#port49-login).

## 3. Check it

Each admin lifts a revocation that doesn't exist. It needs the right and a touch, and changes nothing:

```sh title="On your workstation"
port49 revoke --lift --principal user:nobody@example.com
```

You should see `no such revocation is in force`. If you see anything else, go to
[An admin command is refused](../fix/admin-command-refused.md).

## Another maker's keys

The broker accepts genuine YubiKeys only, because port49 ships Yubico's certificates. We tested one with firmware older than 5.7.4. For another
maker, add its certificates to a copy of that file and name the copy in
[`attestation_roots_file`](../reference/config/port49d.md#broker-identity-per_login_mfa-hardware_key_touch-attestation_roots_file)
([steps for each install method](../agents/sign-in.md#attestation-roots)).

If every broker is down, there is an [offline way to revoke](../operate/people/revoke.md#break-glass).

Next: [Turn on backups](backups.md).
