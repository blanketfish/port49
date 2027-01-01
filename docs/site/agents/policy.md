---
title: "Policy: every case"
description: Every rule of the policy engine and of policy diff that the short policy pages leave out, for an AI agent or a deep investigation.
---

# Policy: every case

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

This page holds the cases that [How to write a policy](../operate/policy/roles-scopes-grants.md) and
[Test and review a change](../operate/policy/test-and-review.md) leave out. It has no steps. Every key is in the
[policy reference](../reference/config/policy.md).

## Rules

- An `@class` term matches one argument in a named set of entity names that the platform defines. A role that names a class the platform doesn't define can't
  be used on a device of that platform.
- When several roles apply, their permits and denies are pooled. A permit wins only if it is more specific than every deny that matches the command, at
  every word. A permit of `copy **` against a deny of `* * /^(tftp|ftp):/`: the permit names the command and the deny names the destination. Each wins a
  different word, neither dominates, and the deny stands.
- Prefer literals, `*` and classes to regexes. A regex is the one term whose reach `port49 policy diff` can't enumerate.
- A regex in a deny may not turn case-insensitivity off. port49 matches ignoring case, so a case-sensitive deny could be walked past by changing the case of
  what is typed. A regex in a permit may.
- A regex that means the same as `*`, or as one plain word, is refused. The error says what to write.
- A role's `pipe:` list covers what follows a pipe when a device sends it with the command. No platform port49 ships does (`pipe_authorized: false`, and a
  policy that sets it to `true` is refused), so the list protects nothing there. `privilege` and the device decide which filters work:
  [the table](../operate/policy/roles-scopes-grants.md#what-readonly-allows).
- `port49 policy test`, `explain` and `policy diff` do apply the list to a command written with a pipe. The default is `include **`, `exclude **`,
  `begin **`, `section **`, `json`, `count` and `no-more`; `pipe: {permit: []}` is no filter at all. The lists of all roles are pooled, and a role that
  permits nothing adds none. So a `permit` there, or a `narrows:` line, says nothing about the device.
- Arista EOS asks about a filter that runs a program or writes a file (`grep`, `awk`, `sed`, `less`, `redirect`, `append`, `tee`) in a request of its own, with `|`
  as the command. No rule matches it, neither `permit` nor `pipe:`, so port49 answers `no_rule_matched` for every role. EOS prints
  `% Authorization denied for filter`. At `readonly`, EOS refuses these filters itself and doesn't ask. To filter, use `| include`.
- At `admin`, Cisco IOS XE (`| redirect`, `| append`, `| tee`) and NX-OS (`>`, `>>`) write a file once port49 permits the command before it. IOS XE's
  `| redirect` replaces a file without asking; NX-OS asks first. At `readonly` both refuse. Junos writes with `| save` at every privilege.
- `baseline`, `reach_deny` and `rpc_entry` are port49's own rule names, so a role called any of them is refused at load.

## Scopes

- `on_missing: exclude` is the default, but a scope with a match key that delivers a deny must write `on_missing`, whether the deny comes through
  `attached_roles` or through a grant whose role holds a deny. A file that leaves it out doesn't load.
- A grant on an `on_missing: include` scope is refused at load, whatever its roles carry. A grant is what lets a login reach a device, even when its roles
  only deny, so a device the inventory can't describe would get a session from the grant alone. Use two scopes with the same match: the deny in
  `attached_roles` of the include scope, the grant on the exclude scope.
- An include scope may attach only roles that can't widen access: no `permit`, no `privilege`, no `attributes`.
- A scope with no match key, or one pinned by `name` alone, is the exception to both. It has no attribute a device could be missing.
- A version comparison splits both strings into runs of digits and runs of letters. Digits compare as numbers. Letters can only be equal, so `M` against `F` has no
  order. A shorter version that starts the same is the lower: `21.4R3` is below `21.4R3-S5`. Where there is no order, `on_missing` decides.
- `security_log` makes a device joining or leaving a scope a security record. It defaults to true for a scope that delivers a deny. Whoever can edit
  `os_version` can lift a mitigation without touching the policy, and a discovery tool often writes the inventory. `security_log: false` on such a scope is
  allowed, and `port49 policy test` reports it as `deny_scope_unlogged`, without failing.
- Without `security_log`, one case is still logged: a device that port49 already knew joins a scope that gives access. The
  [alert](../reference/alerts.md#port49_inventory_privilege_changes) covers both.
- A scope with `per_login_mfa` and a match key other than `name` must say `security_log: true`.
- A role with `per_login_mfa` or `max_session_age` in the `attached_roles` of a scope chosen by an attribute, without `on_missing: include`, loads. A device that loses the
  attribute is left out of the scope and loses the second factor or the shorter session wherever a grant still reaches it. `port49 policy test` reports that as `attached_restriction_on_missing_exclude`, without failing, and not for a scope that matches on `platform` alone or that every grant uses itself. Put the role on a scope of its own with the same match and `on_missing: include`.
- A `deny` in a grant on a scope that matches `site` does not reach a device whose site is missing, and `include` is refused for a grant (spec §5.5). port49 logs the device joining or leaving
  the scope. `attached_roles` reach everyone, so a deny for one group alone can't be made safe against a gap.
- `scope_value_absent` compares each value in a list, and a `re:` pattern. It doesn't compare a comparison such as `lt`. It names up to ten values, the
  nearest spellings first. A device name that isn't in the inventory is reported as `scope_name_absent`, with the three nearest names. `port49d check-config` and
  `port49-broker check-config` print both as a warning, for scopes that deliver a deny or ask for a second factor. A start and a reload don't.

## Subjects and grants

- `port49 policy test` reports a group subject that takes something away and names its group by its name as `group_name_restriction`, without failing, and says to write the full DN. For a subject that only takes away it says that the restriction still applies when two groups share the name, also to the people in the second group, and not when the lookup stops at a limit.
- A group named by its name matches only while that name belongs to one group under `groups_base_dn`. When two groups share it, or the directory has been unreachable for longer than
  [`broker.directory.grace`](reference/config/port49d.md#broker-directory-grace), the name gives no access. A subject that does nothing but deny or limit (no `api`, no
  `max_privilege`, `enable: none`, roles with denies and limits alone) still applies through it. A subject that also gives access, or has `enable: token`, does not: name its group by its full DN.
  Nobody is logged out by this.
- A restriction that a dropped name carries and that can't be combined with what the person's other subjects ask for, two different second factors, is left out for them, and the log says so.
  If their other subjects ask for no second factor, someone who is only in the second group of the name needs the restriction's factor for a new token; their open session stays.
- A nested-group walk that stops at `max_depth` or 2000 groups leaves out the groups it did not reach, and a deny or limit they carry is missing. A full DN doesn't bring them back: raise
  `max_depth`; at the 2000-group limit, narrow `groups_base_dn` or `group_filter`; or make the person a direct member. The alert is [`port49_directory_walks_truncated`](reference/alerts.md#port49_directory_walks_truncated).
- A subject with both `group:` and `workload_group:`, or either with `principal:`, is refused. `attached_roles.workloads` reaches workloads alone.
- The broker resolves a `workload_group:` through `broker.identity.workloads[].directory`. With no mapping the subject mints for no one, and port49d's start
  says so. Members take the username their own entry gives, or the one a `principal:` subject listing the same SPIFFE ID declares.
- A subject that names a workload in `principal:` declares a `username:`: lowercase printable ASCII (`port49 ssh` and the libraries take only letters, digits and `.`, `_`, `-`, `@` and `+`, starting with a letter, a digit or `_`), never `remote`, a `p49-` name or a platform's system user. A subject whose
  identities are all SPIFFE IDs may leave it out where the directory mapping supplies one. An offline `port49 policy test` reports `workload_no_username`.
- An admin is a subject of people (`principal: user:...` or `group:`) with `revoke_others` in `api:`. A workload doesn't count. With no admin,
  `port49 policy test` fails with `no_admin`, and port49d and the broker start anyway, log it once and set `port49_policy_no_admin` to 1. With one admin named by
  `principal:` and no group holding the right, `policy test` and both `check-config` commands warn with `one_admin_person`. A group is enough, since port49
  can't count its members, so a group counts even where the broker has no `broker.directory`: the broker logs then that the group mints for no one.
  While a broker is held at start by a refused policy, `port49_policy_no_admin` shows the policy on disk, which isn't in force yet.
- When one person matches several subjects, the grants compose, and reordering them never changes a decision. Roles are the union, the level is the
  highest of the roles, `max_privilege` is the highest across the grants, and `max_session_age` is the least. One exception for `max_privilege`:
  if one of the subjects may use `enable` and another has `enable: none`, the second one's `max_privilege` counts only up to the level its own roles give.
- `max_privilege` is the highest privilege a token from the grant may carry, which is how far `enable` may take the session. The subject's `enable` is
  `none` (the default), `auto` or `token`. With `none`, nothing escalates to it.
- `privilege_levels:` may add levels with a `parent:`, the level a platform renders the new one as where it has no rendering. A level comes after its parent in
  the list, and `readonly`, `operator` and `admin` stay in it in that order.
- To offboard a workload, or a person whom a subject names in `principal:`, run [`port49 grants remove`](../reference/commands/port49.md#port49-grants-remove). It prints the new policy;
  `--write` changes the file and `--pr` opens a pull request. If the policy without the subject doesn't load against the inventory, nothing is written. People in a directory group are offboarded in the directory.

### Session length

`port49 explain` prints one of these:

| Line | Meaning |
|---|---|
| `max_session_age 8h0m0s (the least of its roles')` | every role names a duration |
| `max_session_age the lesser of 8h0m0s and session.max_session_age_default` | some role names none |
| `max_session_age session.max_session_age_default (no role names a finite one)` | the default decides |
| `max_session_age never (every role says never)` | the session has no end |

Shortening a role shortens live sessions at the broker's next policy refresh. Lengthening it, or `never`, reaches a person's sessions only when they run
`port49 refresh` or log in again. `policy diff` prints a `longest session:` line, which doesn't fail the run: a longer session is not a wider permission.
A raise of `max_privilege` is a `RAISES` and fails.

## Tests

A test is answered as the broker answers a request for a token:

- a subject with no grant on the device is a deny, `no_grants_matched`. This comes first, also on a device that has one of the next two problems;
- a device with no platform is refused, `device_unconfigured`;
- a subject with a grant on a quarantined device is a deny, `device_quarantined`;
- a token the broker would refuse to issue permits nothing.

The command is evaluated on the words the device sends for it. Where a platform splits an interface name from its index (IOS XE), the test splits it the same
way. A session test fails where no token would be minted, with one exception: a test that asserts `api` and nothing else passes on any device.

`policy test` exits 1 when the policy doesn't load, a test fails, a deny is shadowed by a more specific permit and no test exercises it, a device is
quarantined (now or at a later grant expiry), a projection gives a refusing reply, admission refuses a device, or a key is wrong.

## What clears a `policy diff` label {#what-clears-a-policy-diff-label}

`policy diff` compares the two files for every subject on every device, over every command form the rules distinguish, now and at every later grant expiry.

1. The test must be in the new file and must pass.
2. An `EXPANDS` needs an `expect: permit` test on a command the old policy denied. One test clears every command form of the same deny and permit, for that
   subject.
3. A test that asserts only `api` doesn't clear a `PRINCIPAL` or `USERNAME` change.
4. A `USERNAME` change is cleared by a session test naming any one of the subject's principals. A changed or new group needs a session test with
   `subject:`; one with `principal:` doesn't count.
5. A `PRINCIPAL` change whose new subject gives the person more API rights also needs `api:`, with the subject's whole list, in a test naming that principal. A
   lost right passes.
6. A `per_login_mfa_weakened` needs a session test that asserts the new requirement and is new or changed against the old file.
7. A `REGEX-CONSTRAINED` permit needs a passing `expect: permit` test on a command the rule decides. A deny needs one on a command it used to refuse, or an
   `acknowledge:` entry with the exact old rule. The entry counts only once that rule is gone from the new policy.
8. A test that expects `deny` never clears a widening, since it can't tell a deny rewritten narrower from one rewritten wider.

A cleared change still prints, in lowercase and marked: `expands (a policy test exercises it):`, `raises (a session test asserts it):`.

An `acknowledge:` entry with `platform`, `field` and `sha256` names the digest `policy diff` prints for the key's new value, so it covers that edit and no later
one. A key that a move to a newer platform set changes, on a platform no device in the inventory has, needs no entry. An entry that matches nothing is reported as `acknowledge_stale`; delete it. Don't use an entry for an ordinary expansion: a test clears those.

For a move of devices to another TACACS+ key: the entry counts only in the edit that adds it. For a later move between the same keys, change the entry, for
example its reason. An entry that stays in the file does no harm; delete it only once every port49d has the edit. The limit without an entry is 3 devices, or
`inventory.max_connection_changes` of the file given with `--port49d-config`. port49d refuses the policy above that limit too.
An edit that undoes one of the last 24 hours needs no entry in port49d; `policy diff` can't know that and still fails.
`policy diff` also prints a `keys:` line if a key set stops accepting its current version at once. That doesn't fail the run, because it is right after a leak.
A `REFUSED: keys:` line means that an existing key version points to another secret. Add a new version instead.

## Replay a decision log

[`port49 policy replay`](../reference/commands/port49.md#port49-policy-replay) decides the entries of a [decision log](../reference/decision-log.md) again, with the
policy blob each record carries. It checks that this build decides as the build that wrote the record did.

It prints each record that diverged or couldn't be checked, and `replayed N records: A agree, D diverge, U unverifiable; S not replayed`. A record denied before policy ran is counted
and not replayed. It exits 1 if any record diverged or is unverifiable. `--policy` and `--inventory` rebuild a blob that a redacted record hid.

## Changes and open sessions

On a platform that authorizes sessions only, the end of a session, the warning before it, a revocation and a username change act at the next authorization request. On
Junos the device makes one after login only if `authorization-time-interval` is set ([Junos](platforms/juniper-junos.md#sessions-classes-and-replies)). Junos asks
once, one interval after login, so a change made after that first check doesn't reach the session. On any other session-only platform the device isn't known to make
one. After a revocation, [end the session on the device](../operate/people/revoke.md).

`explain` records in the decision log carry hypothetical verdicts, so a dashboard of denials should filter `event!="explain"`.

## What `port49 platform upgrade` prints {#platform-upgrade}

The steps are on [Move to a newer platform set](../operate/policy/platform-sets.md). The report has:

- each key of a platform's settings that differs, even on a platform the inventory lacks, and how many devices and subjects it reaches;
- the `acknowledge:` entry each key marked `gated` needs;
- how many devices of each platform the inventory has, when something needs no entry because no device has the platform;
- each key a `platforms:` block keeps its own value for;
- what the move would quarantine, or turn into a reply that refuses (a projection refusal).

`--write` rewrites the `platform_set` line and nothing else, even when the report lists problems. A port49d that reads the file loads it within seconds, so use it on a copy.

A platform that no device in the inventory has needs no entry when the policy moves to a newer set. If port49d servers have different inventories, run
[`port49 platform upgrade`](../reference/commands/port49.md#port49-platform-upgrade) and [`port49 policy diff`](../reference/commands/port49.md#port49-policy-diff) once with
each. An entry is still needed:

- if the policy has a `platforms:` block for that platform, in the old or the new version;
- if the inventory has no devices at all.

[`port49 platform list`](../reference/commands/port49.md#port49-platform-list) and [`port49 platform show`](../reference/commands/port49.md#port49-platform-show) print the
newest set unless you give `--set` or the policy. A platform port49 ships no settings for gets the same generic ones in every set.

## What `devices check-config` reports on enable and login lists {#check-config-lists}

- **`arista_eos` and `cisco_iosxe`:** an enable list that holds `local`, `enable`, `line` or `none` anywhere in it, and a login list that holds `none`.
- **`arista_eos`:** a console enable list that holds `none`, and one that holds `local` when the configuration sets no `enable password` or
  `enable secret`. Without one, anyone who can log in on the console gets full access and is never asked for a password.
- **`cisco_iosxe`:** a router with no enable secret. With no enable list either, anyone who can log in on the console gets full control without a
  password. `enable password` also counts as set, but only `enable secret` was tested, so use that.

Command: [`port49 devices check-config`](../reference/commands/port49.md#port49-devices-check-config).
