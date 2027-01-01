---
title: How to write a policy
description: "Who may do what on which devices: the parts of a policy file, how to write each one, and which rule wins when two match."
---

# How to write a policy

Start from an [example](examples.md), or write your own.

You edit the policy on **your computer**.

## The parts of a policy {#the-pieces}

A policy answers three questions, and a grant puts the answers together:

| Part | Question | Says |
|---|---|---|
| [`subjects`](../../reference/config/policy.md#subjects-name) | **Who?** | a person, a group or a job |
| [`scopes`](../../reference/config/policy.md#scopes-name) | **Where?** | a set of devices |
| [`roles`](../../reference/config/policy.md#roles-name) | **What?** | the commands, the privilege and how long a session lasts |
| [`grants`](../../reference/config/policy.md#grants-subject) | | this subject gets these roles in this scope |

This policy lets the `netops` group read every leaf and spine in two data centers:

```yaml title="policy.yaml"
platform_set: 1.4.0
subjects:                        # who
  - {name: netops, group: "cn=netops,ou=groups,dc=example,dc=com", token_ttl: 5m}
scopes:                          # where
  - {name: dc_fabric, match: {site: [dc1, dc2], role: [leaf, spine]}}
roles:                           # what
  - {name: read_only, privilege: readonly, permit: ["show **", "terminal length *"], max_session_age: 8h}
grants:                          # who gets what, where
  - {subject: netops, scope: dc_fabric, roles: [read_only]}
```

A complete file also has [`platform_set`](platform-sets.md), your devices' [TACACS+ keys](../keys/device-key.md) (`key_groups` and `keys`), and
[`tests`](test-and-review.md). Anything you don't permit is denied. Every setting is in the [policy reference](../../reference/config/policy.md).

## Subjects: who {#subjects}

A subject is one of these three:

| Write | Who | Needs |
|---|---|---|
| `principal: ["user:alice@example.com"]` | people or jobs, by name | [`username`](../../reference/config/policy.md#subjects-username), the name the device logs, unless your directory gives it |
| `group:` | a directory group of people, by full DN: two groups with one name make port49 ignore a name | a [directory](../../install/sign-in/groups.md). No `username` |
| <a id="workload_group"></a>`workload_group:` | a directory group of jobs | a [directory for jobs](../../install/script-identities.md). No `username` |

A job never matches `group:`, and a person never matches `workload_group:`.
[`token_ttl`](../../reference/config/policy.md#subjects-token_ttl), 30 seconds to 15 minutes, is how long a login token stays good.

### Rights over other people {#api-rights}

Everyone can end their own sessions. To revoke someone else's access or ask what they may do, a subject needs
[`api`](../../reference/config/policy.md#subjects-api):

```yaml title="policy.yaml"
subjects:
  - {name: port49_admins, group: "cn=port49-admins,ou=groups,dc=example,dc=com", token_ttl: 5m, api: [revoke_others, explain_others]}
```

Everything that changes something also needs a touch of the person's YubiKey ([Set up admin access](../../install/admin-access.md)).

## Scopes: where {#scopes}

[`match`](../../reference/config/policy.md#scopes-match) picks devices by what your [inventory](../../install/devices/index.md) says about them. A device must fit every key, and one value of each.

| Match on | From NetBox | From Nautobot | From a file |
|---|---|---|---|
| `name` | the name | the name | `name` |
| `platform` | the platform's slug | the platform's network driver | `platform` |
| `site` | the site's slug | the name of the location of the type `Site` | `attributes.site` |
| `location`, the room, floor or building inside the site | the location's slug | the location's name | `attributes.location` |
| `role`, the **device role** | the device role's slug | the role's name | `attributes.role` |
| `tenant`, `region` or a field of your own | one line in the sync's [`map`](../../install/devices/what-the-sync-reads.md#map) | the same | `attributes` |

You can't match on a tag, manufacturer, device type or rack; use a [custom field](../../install/devices/what-the-sync-reads.md#own-field).

| Write | It matches |
|---|---|
| no `match` | every device |
| `match: {name: [core1, core2]}` | these two devices |
| `match: {site: [dc1, dc2], role: leaf}` | devices with the device role `leaf` in either site |
| `match: {site: denver, location: room-1}` | devices in that room of that site. A room name can repeat in another site, so name both |
| `match: {platform: arista_eos, os_version: {lt: "4.31.2F"}}` | Arista switches older than a version. `os_version` is a field of your own |

### A device with a missing value {#on_missing}

If the inventory has no `site` for a device, is it in a scope that matches `site`? [`on_missing`](../../reference/config/policy.md#scopes-on_missing) decides:

- **The scope gives access:** `on_missing: exclude`, the default. port49 refuses a grant on an `include` scope.
- **The scope takes something away** (a `deny`, a second factor, a shorter session): `on_missing: include`, so a gap in the inventory can't lift the block.

If a role with a `deny` is used on a scope with a `match`, you must write the line yourself: `exclude` if a grant uses the scope, `include` if only
`attached_roles` does. In a grant on a scope that matches `site`, a `deny` never reaches a device with no site. This blocks a command on switches with an old version:

```yaml title="policy.yaml"
scopes:
  - name: eos_unpatched
    match: {platform: arista_eos, os_version: {lt: "4.31.2F"}}   # set os_version in your inventory first
    on_missing: include
    attached_roles: {humans: [no_bash]}
roles:
  - {name: no_bash, deny: ["bash **"]}
```

[`attached_roles`](../../reference/config/policy.md#scopes-attached_roles-humans) adds the role for every person who already has access there. Whoever can edit the version in the
inventory can lift such a block. port49 [logs](../../reference/config/policy.md#scopes-security_log) each device that joins or leaves the scope.
Don't turn that off with `security_log: false`.

### A value no device has {#a-value-no-device-has}

A misspelled value matches no device. In a scope that blocks a command or asks for a second factor, nobody notices. `port49 policy test` prints this line and doesn't fail:

```text title="You should see"
report: scope_value_absent: scope "dc_fabric" matches site "dc2", and no device in this inventory has it. Check the spelling. Values that devices have: dc1.
```

## Roles: what {#roles}

- [`privilege`](../../reference/config/policy.md#roles-privilege) is `readonly`, `operator` or `admin`. port49 turns it into the level each platform knows.
- <a id="max_session_age"></a>[`max_session_age`](../../reference/config/policy.md#roles-max_session_age) is how long a person's session may last, such as `8h`, or `never`. Without it, port49d's
  [default](../../reference/config/port49d.md#session-max_session_age_default) of 12 hours counts.
- [`per_login_mfa`](../../install/second-factor-per-login.md) asks for a second factor at each login.

### What `readonly` allows on each platform {#what-readonly-allows}

Use `readonly` where it is enough. With `permit: ["show **"]`, people get:

| Platform | `readonly` | `admin` |
|---|---|---|
| Arista EOS | no `show running-config`, no writing files | all of `show`, no writing files |
| Cisco IOS XE | the same as on EOS | all of `show`, and writes files with `redirect` after a pipe |
| Cisco NX-OS | the whole configuration, no writing files | the same, and writes files with `>` |
| Junos | all of `show`, and writes files with `save` after a pipe | the same |

On Arista EOS, port49 refuses `| grep`. Use `| include`.

### The commands {#writing-a-rule}

[`permit`](../../reference/config/policy.md#roles-permit) and [`deny`](../../reference/config/policy.md#roles-deny) are lists of commands, written word by
word. Upper and lower case are the same.

| Write | It matches |
|---|---|
| `word` | that word |
| `*` | exactly one word, any |
| `**` | any number of words, also none. Only at the end |
| `/regex/` | one word that fits the regular expression |

A rule must match the whole command: `show bgp summary` doesn't match `show bgp summary detail`, and `show bgp **` does.

Write no `|` in a rule. What may follow one is [up to the device](#what-readonly-allows).

#### When a permit and a deny both match

The permit wins only if it is more exact than the deny. Otherwise the command is denied. Order doesn't matter.

- `permit: ["show **"]` with `deny: ["show running-config **"]`: the running configuration is denied, because the deny is more exact.
- `permit: ["show ip bgp summary"]` with `deny: ["show ip bgp **"]`: the summary is allowed, because the permit is more exact.

List what a role needs: a list of denies easily misses a command.

!!! warning "Denies on Junos"
    Junos gets all rules at login, in one reply, and it can't use every deny. `deny: ["show running-config **"]` makes port49 refuse that person
    every command there. A long list can also make [a reply over 255 bytes](../../install/device/juniper-junos.md#junos-reply-size), which may lock people out.
    `port49 policy test` reports both.

## Grants: who gets what, where {#grants}

- [`expires`](../../reference/config/policy.md#grants-expires) ends a grant by itself: `expires: "2027-03-01"` stops at the start of that day, UTC.
- Someone with several grants on a device, also through two groups, gets the highest privilege, the shortest session, and every permit and deny.

## Tests {#writing-tests}

The `tests:` in the file say what the policy must decide, so a later change can't take or give access unnoticed.

Next: [Test and review a change](test-and-review.md).
