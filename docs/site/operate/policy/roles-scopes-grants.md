---
title: Roles, scopes and grants
description: "The parts of a policy file: who, where and what, how to write a rule, and which rule wins when two match."
---

# Roles, scopes and grants

The policy file decides who may log in to which device and what they may run there. With this page you can read any policy, and change
the one you copied from [Example policies](examples.md).

## The parts of a policy {#the-pieces}

This policy lets the `netops` group read every leaf and spine in two data centers:

```yaml title="policy.yaml"
platform_set: 1.4.0
subjects:
  - {name: netops, group: "cn=netops,ou=groups,dc=example,dc=com", token_ttl: 5m}
scopes:
  - {name: dc_fabric, match: {site: [dc1, dc2], role: [leaf, spine]}}
roles:
  - {name: read_only, privilege: readonly, permit: ["show **", "terminal length *"], max_session_age: 8h}
grants:
  - {subject: netops, scope: dc_fabric, roles: [read_only]}
```

| Part | Says |
|---|---|
| [`subjects`](../../reference/config/policy.md#subjects-name) | who: a person, a group or a job |
| [`scopes`](../../reference/config/policy.md#scopes-name) | where: a set of devices |
| [`roles`](../../reference/config/policy.md#roles-name) | what: the commands, the privilege and how long a session lasts |
| [`grants`](../../reference/config/policy.md#grants-subject) | who gets which roles where |
| [`platform_set`](../../reference/config/policy.md#platform_set) | the version of port49's settings for each platform. Required ([more](platform-sets.md)) |
| [`key_groups`](../../reference/config/policy.md#key_groups-key_ref), [`keys`](../../reference/config/policy.md#keys-name-current-version) | which shared key each device uses ([more](../keys/device-key.md)) |
| [`tests`](../../reference/config/policy.md#tests-subject) | what the policy must decide ([more](test-and-review.md)) |

Anything you don't permit is denied. Every setting is in the [policy reference](../../reference/config/policy.md).

## Write a rule {#writing-a-rule}

[`permit`](../../reference/config/policy.md#roles-permit) and [`deny`](../../reference/config/policy.md#roles-deny) are lists of commands, written word by
word. Upper and lower case are the same.

| Write | It matches |
|---|---|
| `word` | that word |
| `*` | exactly one word, any |
| `**` | any number of words, also none. Only at the end |
| `/regex/` | one word that fits the regular expression |

A rule must match the whole command: `show bgp summary` doesn't match `show bgp summary detail`, and `show bgp **` does.

What follows a `|` has its own list, [`pipe`](../../reference/config/policy.md#roles-pipe-permit). Without one, `include`, `exclude`, `begin`, `section`,
`json`, `count` and `no-more` are allowed.

### When a permit and a deny both match

The permit wins only if it is more exact than the deny. Otherwise the command is denied. The order of the lines doesn't matter.

- `permit: ["show **"]` with `deny: ["show running-config **"]`: the running configuration is denied, because the deny is more exact.
- `permit: ["show ip bgp summary"]` with `deny: ["show ip bgp **"]`: the summary is allowed, because the permit is more exact.

If you can, list what a role needs and write no deny. A list of denies easily misses a command.

!!! warning "Denies on Junos"
    Junos gets all rules at login, in one reply, and it can't use every deny. `deny: ["show running-config **"]` makes port49 refuse that person
    every command there. A long list can also make [a reply over 255 bytes](../../install/device/juniper-junos.md#junos-reply-size), which may lock people out.
    `port49 policy test` reports both. Read its lines about Junos before you put a policy in place.

## Roles

- [`privilege`](../../reference/config/policy.md#roles-privilege) is `readonly`, `operator` or `admin`. port49 turns it into the level each platform knows.
- <a id="max_session_age"></a>[`max_session_age`](../../reference/config/policy.md#roles-max_session_age) is how long a person's session may last, such as `8h`, or `never`. Without it, port49d's
  [default](../../reference/config/port49d.md#session-max_session_age_default) of 12 hours counts.
- [`per_login_mfa`](../../install/second-factor-per-login.md) asks for a second factor at each login.

## Subjects

A subject is one of these three:

| Write | Who | Needs |
|---|---|---|
| `identity: ["user:alice@example.com"]` | people or jobs, by name | [`username`](../../reference/config/policy.md#subjects-username), the name the device logs, unless your directory gives it |
| `group:` | a directory group of people | a [directory](../../install/sign-in/groups.md). No `username` |
| <a id="machine_group"></a>`machine_group:` | a directory group of jobs | a [directory for jobs](../../install/scripts-and-services.md). No `username` |

A job never matches `group:`, and a person never matches `machine_group:`.
[`token_ttl`](../../reference/config/policy.md#subjects-token_ttl), 30 seconds to 15 minutes, is how long a login token stays good.

### Rights over other people {#api-rights}

Everyone can end their own sessions. To revoke someone else's access or ask what they may do, a subject needs
[`api`](../../reference/config/policy.md#subjects-api):

```yaml title="policy.yaml"
subjects:
  - {name: alice_admin, identity: ["user:alice@example.com"], token_ttl: 5m, api: [revoke_others, explain_others]}
```

Everything that changes something also needs a touch of the person's security key ([Set up admin access](../../install/admin-access.md)).

## Scopes

[`match`](../../reference/config/policy.md#scopes-match) picks devices by what your [inventory](../../install/devices/index.md) says about them. A device must fit every key, and one value of each.

- No `match`: every device.
- `match: {name: [core1, core2]}`: these devices.
- `match: {platform: arista_eos, os_version: {lt: "4.31.2F"}}`: older than a version.

### A device with a missing value {#on_missing}

If the inventory has no `site` for a device, is it in a scope that matches `site`? [`on_missing`](../../reference/config/policy.md#scopes-on_missing) decides:

- **The scope gives access:** `on_missing: exclude`, the default. port49 refuses a grant on an `include` scope.
- **The scope takes commands away:** `on_missing: include`, so a gap in the inventory can't lift the block.

If a role with a `deny` is used on a scope with a `match`, you must write the line yourself: `exclude` if a grant uses the scope, `include` if only
`attached_roles` does. This blocks a command for everyone on switches with an old version:

```yaml title="policy.yaml"
scopes:
  - name: eos_unpatched
    match: {platform: arista_eos, os_version: {lt: "4.31.2F"}}
    on_missing: include
    attached_roles: {humans: [no_bash]}
roles:
  - {name: no_bash, deny: ["bash **"]}
```

[`attached_roles`](../../reference/config/policy.md#scopes-attached_roles-humans) adds the role for every person who already has access there. It gives nobody access. Whoever can edit the version in the
inventory can lift such a block, so port49 [logs](../../reference/config/policy.md#scopes-security_log) each device that joins or leaves the scope.
Don't turn that off with `security_log: false`: a lifted block would then leave no trace.

### A value no device has {#a-value-no-device-has}

A misspelled value matches no device. In a scope that blocks a command or asks for a second factor, nobody notices: the command
stays allowed, or people get in without the second factor. So look for this line when you
run `port49 policy test`. It doesn't make the test fail:

```text title="You should see"
report: scope_value_absent: scope "dc_fabric" matches site "dc2", and no device in this inventory has it. Check the spelling. Values that devices have: dc1.
```

## Grants

- [`expires`](../../reference/config/policy.md#grants-expires) ends a grant by itself: `expires: "2027-03-01"` stops at the start of that day, UTC.
- Someone with several grants on a device gets all the roles together: the highest privilege and the shortest session. All their permits and
  denies count.

## Tests {#writing-tests}

The `tests:` in the file say what the policy must decide, so a later change can't take or give access unnoticed.

Next: [Test and review a change](test-and-review.md).
