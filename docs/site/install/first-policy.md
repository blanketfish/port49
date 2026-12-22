---
title: Write your first policy
description: Put a small policy in place, test it, and see it decide, so that one group can read your devices and nothing else.
---

# Write your first policy

This page gets a first working policy onto your servers. It takes about twenty minutes. At the end the group `netops` can
read your leaf and spine switches, port49 refuses everything else, and you have seen both answers. You need a running port49
([Install the servers](../operate/deploy/index.md)), your sign-in set up, and your devices in the
[inventory](../admin/inventory.md). [Policy](../admin/policy.md) explains every block.

## 1. Start from this policy

This policy lets the `netops` group read every leaf and spine in two data centers, and nothing else. Save it as
`policy.yaml` in your policy repository, and change these four things to yours: the key file path, the `site` and `role`
values, and the group's name.

```yaml title="policy.yaml"
platform_set: 1.4.0

keys:
  core:
    current: {version: 1, secret_ref: "file:/run/port49/keys/core-v1"}

key_groups:
  - {match: {cidr: 10.0.0.0/8}, key_ref: core}

scopes:
  - name: dc_fabric
    match: {site: [dc1, dc2], role: [leaf, spine]}
    on_missing: exclude

roles:
  - name: read_only
    privilege: readonly
    permit: ["show **", "terminal length *"]
    max_session_age: 8h

subjects:
  - name: netops
    group: "cn=netops,ou=groups,dc=example,dc=com"
    token_ttl: 300s

grants:
  - {subject: netops, scope: dc_fabric, roles: [read_only]}

tests:
  - {subject: netops, device: leaf1, command: "show version", expect: permit}
  - {subject: netops, device: leaf1, command: "configure terminal", expect: deny}
```

The keys that matter:

- [`platform_set`](../reference/config/policy.md#platform_set): which version of the platform knowledge to use
- [`scopes.match`](../reference/config/policy.md#scopes-match): which devices the scope selects, by their inventory attributes
- [`roles.permit`](../reference/config/policy.md#roles-permit): the commands the role allows. Anything else is denied.
- [`subjects.group`](../reference/config/policy.md#subjects-group): the directory group of people
- [`grants`](../reference/config/policy.md#grants-subject): ties the subject to the scope with the role

## 2. Test it

Run these in your policy repository, with your `inventory.yaml`. Command reference:
[`port49 policy test`](../reference/commands.md#port49-policy-test) and [`port49 explain`](../reference/commands.md#port49-explain).

```sh title="In your policy repository"
port49 policy test --policy policy.yaml --inventory inventory.yaml
port49 explain --policy policy.yaml --inventory inventory.yaml --subject netops --device leaf1
```

You should see `policy test` end with a count such as `2 tests, 0 failed` and exit 0. `explain` prints the subject, the grants
that matched, the roles, the level and the session age for that device.

## 3. Put it in place

Put the file where port49d and the broker read it, for your install method:
[Change the policy or the inventory file](../operate/change-the-policy.md). Do the check at the end of that page. You should
see each process say `reloaded` or `in force again` with your file's hash.

## 4. See it work

1. Log in as someone in `netops` ([Log in](../use/login.md)).
2. Connect to a leaf: `port49 ssh leaf1`. Run `show version`. It works.
3. Run `configure terminal`. It is refused, because no rule permits it.

## Next

- [Set up a device](../admin/devices/index.md), if a device doesn't yet use port49 for logins.
- [Set up admin access](../admin/admin-access.md).
