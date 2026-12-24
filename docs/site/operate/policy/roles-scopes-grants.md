---
title: Roles, scopes and grants
description: "The blocks of a policy file: who, where and what, how a permit and a deny combine, and how a grant ties them together."
---

# Roles, scopes and grants

The policy file decides who may log in to which devices and what they may run there. This page starts with a small policy
that works, explains it line by line, and then shows how to check a change. At the end you can read any port49 policy.

It is one YAML document in your repository, so a change to access is a change to a file that someone reviews, tests and
diffs before it ships. port49d reads the file on its watch interval and at SIGHUP, and refuses a file that doesn't load.
Every key is in the [policy reference](../../reference/config/policy.md).

## A policy that works

The policy on [Write your first policy](../../install/first-policy.md) lets the `netops` group read every leaf and spine in two
data centers, and nothing else. Here is what each of its blocks does.

### What each block does {#the-pieces}

A decision is made in four steps, and each has a block in the file.

**1. Who: [`subjects`](../../reference/config/policy.md#subjects-name).** `netops` is everyone in that directory
[`group`](../../reference/config/policy.md#subjects-group). A subject can also be a group of workloads
([`machine_group`](../../reference/config/policy.md#subjects-machine_group)) or a list of literal identities
([`identity`](../../reference/config/policy.md#subjects-identity)).
[`token_ttl`](../../reference/config/policy.md#subjects-token_ttl) is how long the token it gets stays good.

```yaml title="policy.yaml"
subjects:
  - name: netops
    group: "cn=netops,ou=groups,dc=example,dc=com"
    token_ttl: 300s
```

**2. Where: [`scopes`](../../reference/config/policy.md#scopes-name).** `dc_fabric` picks devices by their
[inventory](../../install/devices/index.md) attributes ([`match`](../../reference/config/policy.md#scopes-match)): site `dc1` or `dc2`, and role
`leaf` or `spine`. [`on_missing: exclude`](../../reference/config/policy.md#scopes-on_missing) means a device with no `site`
isn't in the scope.

```yaml title="policy.yaml"
scopes:
  - name: dc_fabric
    match: {site: [dc1, dc2], role: [leaf, spine]}
    on_missing: exclude
```

**3. What: [`roles`](../../reference/config/policy.md#roles-name).** `read_only` [permits](../../reference/config/policy.md#roles-permit)
any `show` command and `terminal length`, at the `readonly` [privilege](../../reference/config/policy.md#roles-privilege) level,
for up to 8 hours a session ([`max_session_age`](../../reference/config/policy.md#roles-max_session_age)). Anything not
permitted is denied.

```yaml title="policy.yaml"
roles:
  - name: read_only
    privilege: readonly
    permit: ["show **", "terminal length *"]
    max_session_age: 8h
```

**4. Who, where and what together: [`grants`](../../reference/config/policy.md#grants-subject).** This one ties `netops` to
`dc_fabric` with the role `read_only`.

```yaml title="policy.yaml"
grants:
  - {subject: netops, scope: dc_fabric, roles: [read_only]}
```

Four more blocks do other jobs:

- [`keys:`](../../reference/config/policy.md#keys-name-current-version) and
  [`key_groups:`](../../reference/config/policy.md#key_groups-key_ref) say which shared secret admits which device
  ([What you have and when it expires](../keys/index.md) covers them).
- [`tests:`](../../reference/config/policy.md#tests-subject) says what the policy should decide, so a later edit can't change it
  unnoticed ([Test and review a change](test-and-review.md)).
- [`platform_set:`](../../reference/config/policy.md#platform_set) pins the version of the platform knowledge
  ([Move to a newer platform set](platform-sets.md)).

An unknown key, or a second document in the file, is refused, and the error names the key or the line.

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
`**`. [Rules and scopes](#rules-and-scopes) says what happens when a permit and a deny both match.

## Writing tests

The `tests:` block states what the policy should decide. [`port49 policy diff`](../../reference/commands/port49.md#port49-policy-diff) reads passing tests as evidence that a
widening is intended. [Test and review a change](test-and-review.md) has the keys and a worked example.

## Checking a change

Run these on a workstation or in CI, before every merge. They need only the policy and the inventory files:

Command reference: [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test), [`port49 explain`](../../reference/commands/port49.md#port49-explain). `port49d.yaml` is a copy of the file port49d reads ([why](../../install/first-policy.md#3-test-it)).

```sh title="In your policy repository"
port49 policy test --policy policy.yaml --inventory inventory.yaml --config port49d.yaml
port49 explain --policy policy.yaml --inventory inventory.yaml --subject netops --device leaf1
```

Look for these results. `policy test` ends with a count such as `2 tests, 0 failed` and exits 0. `explain` prints the
subject, the grants that matched, the roles, the level and the session age for that device.

On the server (where port49d runs), after an edit and before any restart, run [`sudo -u port49d port49d check-config`](../../reference/commands/port49d.md#port49d-check-config).
A reload that is refused keeps the old bundle and sets `port49_policy_file_refused`. After a restart, port49d keeps it
too, but a new port49d fails on the bad file or takes it. The [reference](../../reference/config/port49d.md#checking-a-config-before-a-restart) says
what the check covers.

### port49 policy diff

[`port49 policy diff --old main-policy.yaml --new policy.yaml --inventory inventory.yaml`](../../reference/commands/port49.md#port49-policy-diff) compares two versions of the
policy for every subject on every device. It exits 1 on a widening that no test or `acknowledge:` entry accounts for.
[Reviewing a change](test-and-review.md#port49-policy-diff) lists what it catches and how CI runs it.

## Rules and scopes

This page explains how permit and deny rules combine, and how a scope chooses devices. At the end you can predict what a
command gets. [Policy](#writing-a-rule) shows how a rule is written.

### When a permit and a deny both match

When several roles apply, their permits and denies are pooled. A permit wins only if it is more specific than every
deny that matches the command, at every word. Otherwise the command is denied. Two examples:

- A permit of `show **` does not beat a deny of `show running-config **`, because the deny names more of the command.
- A permit of `copy **` against a deny of `* * /^(tftp|ftp):/`: the permit names the command and the deny names the
  destination. Each wins a different word, neither dominates, and the deny stands.

Prefer literals, `*` and classes to regexes. A regex is the one term whose reach [`port49 policy diff`](../../reference/commands/port49.md#port49-policy-diff) can't enumerate.

A regex in a deny may not turn case-insensitivity off. port49 matches ignoring case, so a case-sensitive deny could be
walked past by changing the case of what is typed. A regex in a permit may.

#### Output modifiers

Output modifiers after a pipe are judged apart from the command, against the role's `pipe:` list. The list defaults to
`include **`, `exclude **`, `begin **`, `section **`, `json`, `count` and `no-more`. A role that sets
`pipe: {permit: []}` allows no pipe at all.

### Scopes

A scope selects devices by inventory attribute. `match: {site: [dc1, dc2], role: [leaf, spine]}` is every device whose
`site` is `dc1` or `dc2` and whose `role` is `leaf` or `spine`. A scope with no `match` selects every device, and
`match: {name: core-sw01}` pins one.

A version key takes a comparison, such as `os_version: {lt: "4.31.2F"}`. The comparison orders vendor version strings
token by token, not as semver.

#### A value no device has

A misspelled value selects nothing. In a scope that gives access you notice, because nobody gets in. In a scope that
delivers a deny or asks for a second factor, nobody notices: the command is allowed, or people log in without the second
factor. So [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) compares each scope with the inventory:

```text title="You should see"
report: scope_value_absent: scope "no_reload" matches site "amsterdm", and no device in this inventory has it. The scope delivers a deny, which doesn't apply there. Check the spelling. Values that devices have: amsterdam, dublin.
```

1. Compare the value with the list at the end of the line. It names up to ten, the nearest spellings first.
2. If the value is misspelled, correct it in the policy.
3. If it is right, look at the devices in your source of truth. The site may have no devices yet, or the last
   sync [left out](../../fix/devices-left-out.md#left-out-devices) or held back a device that has the value. The line goes away when the
   inventory has the device.

The report does not fail the run. [`port49d check-config`](../../reference/commands/port49d.md#port49d-check-config) and [`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config) print the same line as a
warning, for scopes that deliver a deny or ask for a second factor. A start and a reload do not print it.

Each value in a list is compared, and so is an `re:` pattern. A comparison such as `lt` is not. A device name that is not
in the inventory is reported in the same places as `pin_absent`, with the three nearest names.

#### `on_missing`

Sometimes the inventory cannot describe a device: the sync dropped its `os_version`, or its version string cannot be
ordered. The device then has no value for a match key, and [`on_missing`](../../reference/config/policy.md#scopes-on_missing) says which way it goes: `include` puts it in the
scope, `exclude` leaves it out. The safe direction depends on what the scope does:

- A scope that delivers a deny is the one a broken sync could silently lift. A missing value should mean the device is
  affected: `on_missing: include`.
- A scope that gives access should leave out a device it cannot describe: `on_missing: exclude`.

port49 refuses to guess. A scope with a match key that delivers a deny must write `on_missing`, whether the deny comes
through [`attached_roles`](../../reference/config/policy.md#scopes-attached_roles-humans) or through a grant whose role holds a deny. A file that leaves it out does not load. Any other
scope takes `on_missing: exclude`.

#### The include-scope grant refusal

A grant on an `on_missing: include` scope is refused at load, whatever its roles carry. A grant is what lets a login reach
a device, even when its roles only deny. On an include scope, a device the inventory can't describe would get a session from
the grant alone. The error reads:

```text title="You should see"
grants[1] (subject netops, scope eos_unpatched): scope "eos_unpatched" is on_missing: include and a grant lets
a login reach a device even when its roles only deny, so a device the inventory cannot describe would get a
session from this grant; put the grant on a separate scope with the same match and on_missing: exclude, and
put a mitigation's deny in the include scope's attached_roles
```

The fix is two scopes with the same match. The deny goes on the include scope and the grant on the exclude one:

```yaml title="policy.yaml"
scopes:
  - name: eos_unpatched
    match: {platform: arista_eos, os_version: {lt: "4.31.2F"}}
    on_missing: include
    security_log: true
    attached_roles:
      humans: [no_running_config]   # a role of denies alone
  - name: eos_unpatched_known
    match: {platform: arista_eos, os_version: {lt: "4.31.2F"}}
    on_missing: exclude             # a grant is earned by data

roles:
  - name: no_running_config
    deny: ["show running-config **"]
```

The keys that matter:

- [`match`](../../reference/config/policy.md#scopes-match): which devices the scope selects
- [`on_missing`](../../reference/config/policy.md#scopes-on_missing): include or exclude a device the inventory can't describe
- [`security_log`](../../reference/config/policy.md#scopes-security_log): log a device joining or leaving the scope
- [`attached_roles`](../../reference/config/policy.md#scopes-attached_roles-humans): roles added for everyone who already has a grant there

An include scope may attach only roles that cannot widen access: no `permit`, no `privilege`, no `attributes`. A role
that carries one is refused at load, and the error says to put it on an exclude scope.

A scope with no match key, or one pinned by `name` alone, is the exception to both the grant refusal and the
attached-roles rule. It has no attribute a device could be missing, so it has nothing to include.

#### `security_log`

Whoever can edit `os_version` can lift a mitigation without touching the policy, and a discovery tool often writes the
inventory, not a person. [`security_log`](../../reference/config/policy.md#scopes-security_log) makes a device joining or leaving a scope a security record in the log.

Without it, one case is still logged: a device that port49 already knew joins a scope that gives access, because a grant uses
the scope or an attached role adds to one. The [alert](../../reference/alerts.md#port49_inventory_privilege_changes) covers both.

It defaults to true for a scope that delivers a deny, so the log says when a device left the mitigation. A scope with
[`per_login_mfa`](../../reference/config/policy.md#roles-per_login_mfa-accept) and a match key other than `name` must say `security_log: true` outright.

`security_log: false` on a deny-bearing scope is allowed, because the file chose it, and [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) reports it:

```text title="You should see"
report: deny_scope_unlogged: scope "eos_unpatched" delivers a deny and says security_log: false: an edit of
os_version or platform that lifts the deny leaves no record
```

The report does not fail the run. Remove the line, or write `true`, unless you want the silence.

## Roles and grants

This page explains the three blocks of the policy file that decide who gets what. At the end you can write a role, name who
it applies to and grant it.

- A **role** is what may be done: command rules, a privilege level, a session length and an optional per-login proof.
- A **subject** is who.
- A **grant** gives a subject some roles in a scope.

Every key is in the [policy reference](../../reference/config/policy.md). [Roles, scopes and grants](roles-scopes-grants.md) shows how the pieces fit.

### Roles

```yaml title="policy.yaml"
roles:
  - name: read_only
    privilege: readonly
    permit: ["show **", "terminal length *"]
    max_session_age: 8h
  - name: bgp_operator
    privilege: operator
    permit: ["show bgp **", "clear bgp neighbor **"]
    deny: ["clear bgp all"]
    per_login_mfa: {accept: [hardware_key_touch]}
```

The keys that matter:

- [`name`](../../reference/config/policy.md#roles-name): the role's name
- [`privilege`](../../reference/config/policy.md#roles-privilege): the level the role gives
- [`permit`](../../reference/config/policy.md#roles-permit): commands it allows
- [`deny`](../../reference/config/policy.md#roles-deny): commands it refuses
- [`max_session_age`](../../reference/config/policy.md#roles-max_session_age): how long a session may last
- [`per_login_mfa`](../../reference/config/policy.md#roles-per_login_mfa-accept): a proof asked at each login

- `privilege` names a level from `privilege_levels:`. `readonly`, `operator` and `admin` always exist and keep that
  order. You may add levels with a `parent:`, the level a platform renders the new one as where it has no rendering.
- `baseline`, `reach_deny` and `rpc_entry` are port49's own rule names, so a role called any of them is refused at load.
- `permit` and `deny` follow the rules on [Policy](#writing-a-rule). `attributes:` adds attribute strings to
  the reply, and a grant may add its own.

#### `max_session_age`

[`max_session_age`](../../reference/config/policy.md#roles-max_session_age) is how long a person's session on a device may last: at least `1m`, or `never`. The ceiling is the
least across the roles that compose on that device. A role that says nothing takes [`session.max_session_age_default`](../../reference/config/port49d.md#session-max_session_age_default)
(12 hours unless you set it in [port49d.yaml](../../reference/config/port49d.md)), and if every role says `never`, so does
the session. [`port49 explain`](../../reference/commands/port49.md#port49-explain) prints one of these lines:

```text title="You should see"
max_session_age 8h0m0s (the least of its roles')
max_session_age the lesser of 8h0m0s and session.max_session_age_default
max_session_age session.max_session_age_default (no role names a finite one)
max_session_age never (every role says never)
```

They mean: every role names a duration; one names none; the default decides; no ceiling. Shortening a role reaches live
sessions at the next policy refresh. Lengthening it, or `never`, reaches a person's sessions only when they run
[`port49 refresh`](../../reference/commands/port49.md#port49-refresh) or log in again. [`port49 policy diff`](../../reference/commands/port49.md#port49-policy-diff) prints a
[`session ceiling:` line](test-and-review.md#the-ceiling-line) for the change.

### Subjects

A subject is exactly one of three things:

| Form | Who it names | Needs |
|---|---|---|
| `group:` | a directory group of people, by name or DN | `broker.directory` ([Groups from your directory](../../install/sign-in/groups.md)) |
| `machine_group:` | a group of workloads, by name or DN | a workload verifier whose `directory` maps the workload to an entry |
| `identity:` | literal principals: `user:<email>`, a SPIFFE ID, `system:serviceaccount:<namespace>:<name>`, or `app:<client_id>` | nothing |

```yaml title="policy.yaml"
subjects:
  - name: netops
    group: "cn=netops,ou=groups,dc=example,dc=com"
    token_ttl: 300s
  - name: ci_runners
    machine_group: "cn=ci-runners,ou=groups,dc=example,dc=com"
    token_ttl: 120s
  - name: svc_backup
    identity: ["system:serviceaccount:netops:backup"]
    username: svc-config-backup
    token_ttl: 60s
```

The keys that matter:

- [`name`](../../reference/config/policy.md#subjects-name): the subject's name
- [`group`](../../reference/config/policy.md#subjects-group): a directory group of people
- [`machine_group`](../../reference/config/policy.md#subjects-machine_group): a directory group of workloads
- [`identity`](../../reference/config/policy.md#subjects-identity): literal identities
- [`username`](../../reference/config/policy.md#subjects-username): the name the device sees
- [`token_ttl`](../../reference/config/policy.md#subjects-token_ttl): how long a token lasts, 30 to 900 seconds

A subject with both `group:` and `machine_group:`, or either with `identity:`, is refused. A subject is one
[trust domain](../../start/background/identities.md#trust-domains): a person never matches a `machine_group:` subject, a workload never
matches a `group:` subject, and `attached_roles.machines` reaches the machine domain alone. [`token_ttl`](../../reference/config/policy.md#subjects-token_ttl) (30 to 900
seconds) is required on any subject a grant names.

#### `machine_group:`

A `machine_group:` names a directory group whose members are workloads. The broker resolves a workload through
`broker.identity.machines[].directory`. With no mapping the subject mints for no one, and port49d's start says so.

It declares no `username:`, and one that does is refused, because one name for many workloads would put them all in one
device login. Members take the username their own entry gives, or the one an `identity:` subject listing the same SPIFFE ID
declares. See [Scripts and services](../../install/scripts-and-services.md).

The device sees a username, not a principal. The directory supplies a person's, so a `group:` subject, and an `identity:`
subject for a `user:` principal, declare none when `broker.directory` is on.

A literal machine identity declares one (`username: svc-config-backup` above): lowercase printable ASCII, never `remote`, a
`p49-` name or a platform's system user. A subject whose identities are all SPIFFE IDs may leave it out where the directory
mapping supplies one. An offline [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) reports `workload_no_username`.

#### `api:` rights

A [principal](../../reference/words-we-use.md) may always [mint](../../reference/words-we-use.md) for itself, end its own sessions
([`port49 revoke --mine`](../../reference/commands/port49.md#port49-revoke)) and explain its own decisions. Acting on other people is a right the subject declares:

```yaml title="policy.yaml"
subjects:
  - name: netops_oncall
    group: "cn=netops-oncall,ou=groups,dc=example,dc=com"
    token_ttl: 300s
    api: [revoke_others, explain_others]
```

The keys that matter:

- [`api`](../../reference/config/policy.md#subjects-api): rights over other people's sessions

The [policy reference](../../reference/config/policy.md) lists every right. In short:

- `revoke_others` and `lift_revocations` revoke and lift, and both list the revocations.
- `explain_others` explains another person.
- `forget_principals`, `reset_second_factor`, `unlock_sign_in` and `import_enrollments` manage directory pins, second
  factors, locked sign-ins and the enrollment store.
- `sync`, `keys_show` and `replay` are reserved and grant nothing.

Everything but `explain_others` and the list needs a press of the person's security key, bound to that one call, so an
exposed certificate or agent session alone authorizes nothing admin-level. A broker with no attestation roots refuses
every admin call ([Set up admin access](../../install/admin-access.md)).

CI treats an `api:` list as a grant of authority over other people's sessions. [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) prints a
`report: api_rights` line per subject, and [`port49 policy diff`](../../reference/commands/port49.md#port49-policy-diff) fails on a subject that gains a right until a session
test asserts the whole list ([Tests](test-and-review.md#session-tests)):

```yaml title="policy.yaml"
tests:
  - {subject: netops_oncall, device: leaf1, api: [revoke_others, explain_others]}
```

The keys that matter:

- [`api`](../../reference/config/policy.md#tests-api): the whole list of rights the subject must have

A lost right passes. A principal moved to a subject with more rights needs the assertion in a test naming the principal.

### Grants

```yaml title="policy.yaml"
grants:
  - {subject: netops, scope: dc_fabric, roles: [read_only]}
  - {subject: netops_oncall, scope: dc_fabric, roles: [bgp_operator], max_privilege: admin, expires: "2026-12-01"}
```

The keys that matter:

- [`subject`](../../reference/config/policy.md#grants-subject): who
- [`scope`](../../reference/config/policy.md#grants-scope): where
- [`roles`](../../reference/config/policy.md#grants-roles): what
- [`max_privilege`](../../reference/config/policy.md#grants-max_privilege): how far `enable` may go
- [`expires`](../../reference/config/policy.md#grants-expires): when the grant stops

A grant names a declared subject and scope and at least one role, each listed once. Two grants with the same subject, scope
and roles are refused.

- `expires` is a date (the start of that day, UTC) or an RFC 3339 time. After it the grant stops matching. `policy diff` and
  `policy test` read the policy at every later expiry as well as now.
- [`max_privilege`](../../reference/config/policy.md#grants-max_privilege) is a ceiling on the level a token from the grant may carry, which is how far `enable` may take the
  session.
- The subject's `enable` is `none` (the default), `auto` or `token`. With `none`, nothing escalates to it.

A grant on an `on_missing: include` scope is refused, except on a scope with no match key or pinned by `name` alone
([the include-scope refusal](#the-include-scope-grant-refusal)). When one person matches several
subjects, the grants compose and reordering them never changes a decision: roles are the union, the level is the
highest of the roles, the `max_privilege` ceiling is the highest across the grants, and [`max_session_age`](../../reference/config/policy.md#roles-max_session_age) is the least.

#### `per_login_mfa`

A policy may ask for a second factor at each login to the devices it marks. That has its own page:
[A second factor at each device login](../../install/second-factor-per-login.md).

### Reading why a grant applied

[`port49 explain --policy policy.yaml --inventory inventory.yaml --subject netops --device leaf1`](../../reference/commands/port49.md#port49-explain) shows the grants that
matched, the roles, the level, the ceiling, the session age and the [`per_login_mfa`](../../reference/config/policy.md#roles-per_login_mfa-accept) requirement for one device
([Reviewing a change](test-and-review.md#port49-explain)). Signed in, [`port49 identity`](../../reference/commands/port49.md#port49-identity) prints whom the broker resolves
you to (subject, grants, `api:` rights), and `port49 explain --device NAME` asks the broker from the policy in force.
[`port49 access review --policy FILE --inventory FILE --subject NAME`](../../reference/commands/port49.md#port49-access-review) prints one subject's grant table.

To offboard a machine subject or a literal identity, run [`port49 grants remove --subject NAME`](../../reference/commands/port49.md#port49-grants-remove). It prints the policy
without the subject's grants and its block, `--write` replaces the file, and `--pr` opens the pull request that carries
the removal. The result must load against the inventory before anything is written. People in a directory group are
offboarded in the directory.
