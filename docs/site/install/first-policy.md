---
title: Write your first policy
description: Replace the starting policy with a small one of your own, test it, and see port49 use it.
---

# Write your first policy

Write a small policy for your first two devices: you may change them, a colleague may only read them, and nobody else gets in.

You need running [servers](index.md) and [your own client](your-client.md). The devices don't have to be in port49 yet: you test with a
list of your own, and set the devices up in the next step.

Run the commands on **your computer**.

## 1. Write a test inventory

The test commands read your devices from a file, also when your devices come from NetBox or Nautobot. Create a folder for your policy, best a git repository, and write
`inventory.yaml` in it with the first two devices you will set up:

```yaml title="inventory.yaml"
devices:
  - {name: leaf1, platform: arista_eos, addresses: [192.0.2.1]}
  - {name: router1, platform: cisco_iosxe, addresses: [192.0.2.21]}
```

Use your own names, [platforms](../reference/config/inventory.md#devices-platform) and addresses. With one device, leave the other out here
and in the policy.

!!! warning "Don't copy this file to the servers"
    It is for tests only. As soon as a device is in port49's own inventory, port49 answers it, and the device refuses its local account. In the
    middle of a setup that locks you out. The device's [setup page](device/index.md) says when to add it.

## 2. Write the policy

A policy answers three questions: **who** (`subjects`), **where** (`scopes`) and **what** (`roles`). A **grant** puts the three together: this person gets this role
on these devices. New to this? Read [How to write a policy](../operate/policy/roles-scopes-grants.md). Every key is in the
[policy file reference](../reference/config/policy.md).

Copy the policy your install uses into the same folder twice, as `policy.yaml` and as `old-policy.yaml`. It is `/etc/port49/policy.yaml` on a port49d server with systemd,
`config/policy.yaml` with containers, and the text under `policy:` in your `values.yaml` with Helm.

Edit `policy.yaml`. Keep its `platform_set:`, `key_groups:` and `keys:`. Replace everything else with this, and change the names:

```yaml title="policy.yaml"
platform_set: 1.4.0

subjects:                        # who
  - {name: alice, principal: ["user:alice@example.com"], username: alice, token_ttl: 15m, api: [revoke_others]}
  - {name: bob, principal: ["user:bob@example.com"], username: bob, token_ttl: 15m}

scopes:                          # where
  - {name: first_devices, match: {name: [leaf1, router1]}}

roles:                           # what
  - name: installer
    privilege: admin
    permit: ["**"]               # every command
    max_session_age: 8h
  - name: read_only
    privilege: readonly
    permit: ["show **", "terminal length *"]
    max_session_age: 8h

grants:                          # who gets what, where
  - {subject: alice, scope: first_devices, roles: [installer]}
  - {subject: bob, scope: first_devices, roles: [read_only]}

key_groups: [{match: {cidr: 192.0.2.0/24}, key_ref: example}]   # keep your own
keys:
  example:
    current: {version: 1, secret_ref: "file:/etc/port49/keys/example-v1"}

tests:
  - {principal: "user:alice@example.com", device: leaf1, privilege: admin}
  - {principal: "user:bob@example.com", device: leaf1, privilege: readonly}
  - {subject: bob, device: router1, command: "configure terminal", expect: deny}
```

- [`platform_set`](../reference/config/policy.md#platform_set) is required. It names the version of port49's settings for each device platform.
- [`principal`](../reference/config/policy.md#subjects-principal) is the name the person signs in with, after `user:`.
  [`username`](../reference/config/policy.md#subjects-username) is the name the device logs. If your broker has a directory, delete every
  `username:`. The directory gives the names, and the broker refuses the file otherwise.
- [`api: [revoke_others]`](../reference/config/policy.md#subjects-api) lets alice end another person's access. `port49 policy test` fails on a policy where nobody can.
- [`permit`](../reference/config/policy.md#roles-permit) lists the commands a role allows. port49 denies the rest.
- [`key_groups`](../reference/config/policy.md#key_groups-match-cidr) must cover the addresses of your devices. The TACACS+ key's file is in
  `/etc/port49/keys/` with all three installs, such as `/etc/port49/keys/tacacs_v1` with containers and `/etc/port49/keys/core_v1` with Helm.
- [`tests`](../reference/config/policy.md#tests-subject) say what the policy must decide. They run every time you check it.

Give yourself the admin role for now. When you set up a device, you save its configuration as a port49 user, and a smaller role can't do
that.

## 3. Test it

```sh title="On your computer, in your policy folder"
port49 policy test --policy policy.yaml --inventory inventory.yaml
```

```text title="You should see"
platform_set: 1.4.0
PASS user:alice@example.com on leaf1: session -> privilege admin, max_privilege none, priv_lvl 15, enable none
PASS user:bob@example.com on leaf1: session -> privilege readonly, max_privilege none, priv_lvl 1, enable none
PASS bob on router1: "configure terminal" -> deny no_rule_matched
3 tests, 0 failed; 0 shadowed denies, 0 unacknowledged; 0 quarantined, 0 projection refusals
```

A line `keys: checked against the default key_secret_refs ...` comes too, and a `report: one_admin_person` line: alice holds the right to end another person's access, and using it takes a YubiKey.
That is fine for now. [Set up admin access](admin-access.md) adds a group of admins. Most `report:` and `note:` lines are
information. If something is wrong, the command exits with code 1:

| The line says | Do this |
|---|---|
| `FAIL ... want ...` | The policy decided something else than the test wants. Correct one of them. |
| `device "leaf1" is not in the inventory` | Use the same name in `inventory.yaml` and in the policy. |
| `report: no_admin` | Nobody can end another person's access. Add `api: [revoke_others]` to a person's entry under `subjects:`, as alice's has. |
| `keys: ... refuses the policy` | The path in the policy is outside `/etc/port49/keys`. Correct the path if the file is there. If you moved the key folder, add `--port49d-config` with a [`key_secret_refs`](../reference/config/port49d.md#key_secret_refs-file_dir) that names it. |

Every option is in the reference: [`port49 policy test`](../reference/commands/port49.md#port49-policy-test).

## 4. Put it in place

Follow [Put a policy in place](../operate/policy/put-in-place.md), then come back here. It copies the file to the servers and checks that each one
uses it. Copy only `policy.yaml`.

## 5. See it work

Sign in ([`port49 login`](../reference/commands/port49.md#port49-login)) and ask the broker what you may do
([`port49 identity`](../reference/commands/port49.md#port49-identity)):

```sh title="On your computer"
port49 login
port49 identity
```

You should see `grants     first_devices [installer]`.

When you need it: [example policies](../operate/policy/examples.md) for a whole team.

Next: [Set up a device](device/index.md).
