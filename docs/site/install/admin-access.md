---
title: Set up admin access
description: Choose at least two people who may run port49 revoke and port49 directory, give them the right, and set up their YubiKeys.
---

# Set up admin access

**Choose at least two port49 admins before you add your devices.** An admin can cut off someone's access, for example when a laptop is stolen, and reset a lost
second factor. This doesn't give them admin rights on your switches.

Each admin needs a [YubiKey](../use/hardware-keys.md). Every admin command that changes something asks for a touch, so a stolen session alone can't run one. Starting an inventory sync asks for none.

Run the commands on **your computer**.

## 1. Give them the right {#rights}

On **your computer**, add a directory group to the policy, and put your admins in that group:

```yaml title="policy.yaml"
subjects:
  - name: port49_admins
    group: "cn=port49-admins,ou=groups,dc=example,dc=com"
    api: [revoke_others, undo_revocations, reset_second_factor, unlock_sign_in, sync_inventory, read_key_status]
```

No [directory](sign-in/groups.md), or do you want to name people one by one? List them in one subject:

```yaml title="policy.yaml"
subjects:
  - name: port49_admins
    principal: ["user:alice@example.com", "user:bob@example.com"]
    api: [revoke_others, undo_revocations]
```

| Right in [`api`](../reference/config/policy.md#subjects-api) | Lets them |
|---|---|
| `revoke_others` | end someone's access |
| `undo_revocations` | give it back |
| `reset_second_factor` | let someone set up a new authenticator, with a directory password |
| `unlock_sign_in` | end the wait after wrong tries, with a directory password |
| `sync_inventory` | start an inventory sync, and approve changes that wait (with a touch) |
| `read_key_status` | see how far a change to a new key is (`port49 keys status`). This one needs no touch |
| `explain_others` | see what someone else may do. This one needs no touch |

- **This does not let them log in to any device.** That needs a grant.
- **Are they in the policy already?** Add `api:` to that subject. port49 refuses a policy that names one person in two subjects.
- **Whoever manages the group decides who is an admin.** Protect it like your other admin groups.
- **If your directory is down,** admin commands keep working for [4 hours](../reference/config/port49d.md#broker-directory-grace), like everything else. After that,
  use the [offline way to revoke](../operate/people/revoke.md#break-glass) on a broker server.

[Put the policy in place](../operate/policy/put-in-place.md), on the brokers too. `port49 policy test` fails on a policy where no person or group holds `revoke_others`.
With one person named alone it warns, `one_admin_person`: fine for a trial, and a group fixes it.

## 2. Set up each admin's YubiKey

Each admin does this on **their own computer**, with the YubiKey plugged in.

**With OIDC or a directory password**, [`port49 hwkey setup`](../reference/commands/port49.md#port49-hwkey-setup) writes the two keys into
the client config. If the YubiKey has none yet, it prints the commands that make them:

```sh title="On your computer"
port49 hwkey setup
port49 login
```

**With a client certificate**, the certificate's private key must be on the YubiKey, with a second key for the touch. Set
[`key`](../reference/config/client.md#key) and [`touch_key`](../reference/config/client.md#touch_key) yourself, as
[Hardware keys](../use/hardware-keys.md) shows, then run [`port49 login`](../reference/commands/port49.md#port49-login).

## 3. Check it

Each admin undoes a revocation that doesn't exist. It needs the right and a touch, and changes nothing:

```sh title="On your computer"
port49 revoke --undo --principal user:nobody@example.com
```

[`port49 revoke`](../reference/commands/port49.md#port49-revoke) should answer `no such revocation is in force`. If you see anything else, go to
[An admin command is refused](../troubleshoot/admin-command-refused.md).

## Using a different security key? {#another-makers-keys}

We have only tested YubiKeys. port49 refuses any other key.

Next: [Turn on backups](backups.md).
