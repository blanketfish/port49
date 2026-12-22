---
title: Policy
description: Write the policy file that decides who may log in to which devices and what they may run, and check a change before it ships.
---

# Policy

The policy file decides who may log in to which devices and what they may run there. This page starts with a small policy
that works, explains it line by line, and then shows how to check a change. At the end you can read any port49 policy.

It is one YAML document in your repository, so a change to access is a change to a file that someone reviews, tests and
diffs before it ships. port49d reads the file on its watch interval and at SIGHUP, and refuses a file that doesn't load.
Every key is in the [policy reference](../reference/config/policy.md).

## A policy that works

This policy lets the `netops` group read every leaf and spine in two data centers, and nothing else:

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

### What each block does {#the-pieces}

A decision is made in four steps, and each has a block in the file:

1. **Who:** [`subjects`](../reference/config/policy.md#subjects-name). `netops` is everyone in that directory
   [`group`](../reference/config/policy.md#subjects-group). A subject can also be a group of workloads
   ([`machine_group`](../reference/config/policy.md#subjects-machine_group)) or a list of literal identities
   ([`identity`](../reference/config/policy.md#subjects-identity)).
   [`token_ttl`](../reference/config/policy.md#subjects-token_ttl) is how long the token it gets stays good.
2. **Where:** [`scopes`](../reference/config/policy.md#scopes-name). `dc_fabric` picks devices by their
   [inventory](inventory.md) attributes ([`match`](../reference/config/policy.md#scopes-match)): site `dc1` or `dc2`, and
   role `leaf` or `spine`. [`on_missing: exclude`](../reference/config/policy.md#scopes-on_missing) means a device with no
   `site` isn't in the scope.
3. **What:** [`roles`](../reference/config/policy.md#roles-name). `read_only` [permits](../reference/config/policy.md#roles-permit)
   any `show` command and `terminal length`, at the `readonly` [privilege](../reference/config/policy.md#roles-privilege)
   level, for up to 8 hours a session ([`max_session_age`](../reference/config/policy.md#roles-max_session_age)). Anything
   not permitted is denied.
4. **Who, where, what together:** [`grants`](../reference/config/policy.md#grants-subject). This one ties `netops` to
   `dc_fabric` with the role `read_only`.

Four more blocks do other jobs:

- [`keys:`](../reference/config/policy.md#keys) and
  [`key_groups:`](../reference/config/policy.md#key_groups-key_ref) say which shared secret admits which device
  ([Key rotation](key-rotation.md) covers them).
- [`tests:`](../reference/config/policy.md#tests-subject) says what the policy should decide, so a later edit can't change it
  unnoticed ([Policy tests](policy-tests.md)).
- [`platform_set:`](../reference/config/policy.md#platform_set) pins the version of the platform knowledge
  ([Platform sets](platform-sets.md)).

An unknown key, or a second document in the file, is refused, and the error names the key or the line.

## Pages

| Page | Covers |
|---|---|
| [Rules and scopes](policy-rules.md) | how a permit and a deny combine, how a scope selects devices, [`on_missing`](../reference/config/policy.md#scopes-on_missing) |
| [Roles and grants](roles-and-grants.md) | roles, subjects, `api:` rights, grants, [`per_login_mfa`](../reference/config/policy.md#roles-per_login_mfa-accept) |
| [Tests](policy-tests.md) | command and session tests, and how a test clears a diff finding |
| [Reviewing a change](policy-review.md) | `policy test`, `policy diff`, replay, explain, CI |
| [Platform sets](platform-sets.md) | pinning a platform set and moving the pin |
| [An edit that gives many devices another key](policy-key-changes.md) | why port49d refused a policy, and what to do |

## Writing a rule

A rule is a list of terms matched against the command, one term per argument:

| Term | Matches |
|---|---|
| `word` | that argument, ignoring case |
| `*` | exactly one argument, any value |
| `**` | any number of arguments; only as the last term |
| `@class` | one argument in a named set of entity names the platform defines |
| `/regex/` | one argument matching the RE2 expression |

A rule matches the whole command. `show bgp summary` does not match `show bgp summary detail` unless the rule ends in
`**`. [Rules and scopes](policy-rules.md) says what happens when a permit and a deny both match.

## Writing tests

The `tests:` block states what the policy should decide. [`port49 policy diff`](../reference/commands.md#port49-policy-diff) reads passing tests as evidence that a
widening is intended. [Policy tests](policy-tests.md) has the keys and a worked example.

## Checking a change

Run these on a workstation or in CI, before every merge. They need only the policy and the inventory files:

Command reference: [`port49 policy test`](../reference/commands.md#port49-policy-test), [`port49 explain`](../reference/commands.md#port49-explain).

```sh title="In your policy repository"
port49 policy test --policy policy.yaml --inventory inventory.yaml
port49 explain --policy policy.yaml --inventory inventory.yaml --subject netops --device leaf1
```

Look for these results. `policy test` ends with a count such as `2 tests, 0 failed` and exits 0. `explain` prints the
subject, the grants that matched, the roles, the level and the session age for that device.

On the server (where port49d runs), after an edit and before any restart, run [`sudo -u port49d port49d check-config`](../reference/commands.md#port49d-check-config).
A reload that is refused keeps the old bundle and sets `port49_policy_file_refused`. After a restart, port49d keeps it
too, but a new port49d fails on the bad file or takes it. The [reference](../reference/config/port49d.md#checking-a-config-before-a-restart) says
what the check covers.

### port49 policy diff

[`port49 policy diff --old main-policy.yaml --new policy.yaml --inventory inventory.yaml`](../reference/commands.md#port49-policy-diff) compares two versions of the
policy for every subject on every device. It exits 1 on a widening that no test or `acknowledge:` entry accounts for.
[Reviewing a change](policy-review.md#port49-policy-diff) lists what it catches and how CI runs it.

## An edit that gives many devices another key {#changed-keys}

port49d refuses a policy that gives more than 3 devices another shared key, because their logins would fail until you change
the devices. [What to do](policy-key-changes.md).
