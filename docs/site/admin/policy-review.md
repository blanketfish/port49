---
title: Reviewing a policy change
description: Check what a policy change grants or removes with policy test, policy diff, replay and explain, and run the checks in CI.
---

# Reviewing a policy change

This page shows how to check what a policy change grants or removes before it ships. At the end you can run the checks by
hand and in CI. Four commands read the policy: [`port49 policy test`](../reference/commands.md#port49-policy-test), [`port49 policy diff`](../reference/commands.md#port49-policy-diff), [`port49 policy replay`](../reference/commands.md#port49-policy-replay) and
[`port49 explain`](../reference/commands.md#port49-explain).

They take `--policy FILE --inventory FILE` (`policy diff` takes `--old` and `--new` with one `--inventory`). They never read
a secret, and with the files given they never ask a broker. Everything they print is redacted as the daemon's records are.
Run them on a workstation or in CI.

## port49 policy test

Command reference: [`port49 policy test`](../reference/commands.md#port49-policy-test).

```sh title="In your policy repository"
port49 policy test --policy policy.yaml --inventory inventory.yaml [--config port49d.yaml]
```

It loads the policy against the inventory as port49d does, so every load error is a failure. Then it prints the platform
set, the key check, the reports, the shadowed-deny report, one line per test and a summary. For the policy on
[Policy](policy.md), against an inventory whose `leaf1` is an `arista_eos` device with `site: dc1` and `role: leaf`:

```text title="You should see"
platform_set: 1.4.0
keys: checked against the default key_secret_refs (env: variables starting PORT49_KEY_, file: under /run/port49/keys); pass --config to check port49d.yaml's
report: group_subject: subject "netops" is a group: subject: it mints only with broker.directory configured, through which the broker matches a person to the group; explain and policy tests evaluate it by name
report: scope_value_absent: scope "dc_fabric" matches role "spine", and no device in this inventory has it. Check the spelling. Values that devices have: leaf.
report: scope_value_absent: scope "dc_fabric" matches site "dc2", and no device in this inventory has it. Check the spelling. Values that devices have: dc1.
PASS netops on leaf1: "show version" -> permit permit_dominates
PASS netops on leaf1: "configure terminal" -> deny no_rule_matched
2 tests, 0 failed; 0 shadowed denies, 0 unacknowledged; 0 quarantined, 0 projection refusals
```

It exits 1 when any of these is true:

- the policy doesn't load, or a test fails;
- a deny is shadowed by a more specific permit and no test exercises it;
- a device is quarantined (now or at a later grant expiry);
- a composition gets a projection's refusing reply, or admission refuses a device;
- a key is wrong: no `keys:` block, a `key_ref` the block doesn't define, or a `secret_ref` outside `key_secret_refs`.

`--config` checks against your port49d.yaml's `key_secret_refs`. Lines that begin `report:` are lint findings. They are
review questions and not failures. Here two of them say that no device is in `dc2` and none is a `spine`:
[a value no device has](policy-rules.md#a-value-no-device-has).

## port49 policy diff

Command reference: [`port49 policy diff`](../reference/commands.md#port49-policy-diff).

```sh title="In your policy repository"
port49 policy diff --old main-policy.yaml --new policy.yaml --inventory inventory.yaml
```

It compares the two files for every subject on every device, over every command form the rules distinguish, now and at
every later grant expiry. It prints each change and exits 1 on a widening that no test or acknowledgment accounts for.

A lowering, such as a narrower permit or a dropped right, prints and passes. The last line counts each kind. A
[newer platform set](platform-sets.md#move-to-a-newer-set) needs no entry for a platform that no device in the inventory has.

| Label | The change | What clears it |
|---|---|---|
| `EXPANDS` | a command a deny, pipeline stage or quarantine refused is now permitted | an `expect: permit` command test on a freed command, on a device of that group; one test clears every command form of the same deny and permit |
| `RAISES` | a level, `priv_lvl`, [`max_privilege`](../reference/config/policy.md#grants-max_privilege) or `enable` went up, or a reply changed | a session test asserting the new value |
| `REGEX-CONSTRAINED` | a permit gained a regex or class term, or a deny lost or rewrote one | a passing `expect: permit` test on a command the rule decides or, for a deny, on a command it used to refuse, or an [`acknowledge:`](#acknowledge) entry |
| `API` | `api:` rights added to a subject | a session test listing the whole new `api:` |
| `PRINCIPAL`, `USERNAME` | an identity resolves to another subject, or a `username:` changed | a session test naming the principal |
| `per_login_mfa_weakened` | a [`per_login_mfa`](../reference/config/policy.md#roles-per_login_mfa-accept) requirement removed or loosened | a session test asserting the new requirement, new or changed against the old file |
| `SUBJECT` | a subject's group changed, or a new group subject was added | a session test naming the subject |
| `ADAPTER` | an adapter key edit that changes what port49 decides | an [`acknowledge:`](#acknowledge) entry |
| `KEYS` | more than 3 devices get another shared key | [an `acknowledge:` entry](#many-devices-get-another-shared-key) |
| `QUARANTINES`, `REFUSED`, `UNRESOLVED` | a device newly quarantined, a mint or admission newly refused, a composition not comparable | fix the cause; no test clears these |

[Policy tests](policy-tests.md#clearing-a-diff-finding) has the details, such as which test counts for a `PRINCIPAL`
change that gains API rights.

### acknowledge:

Some widenings have no command to flip: a deny rewritten wider, such as `/^(wri|rel)/ **` as `/^wri/ **`, or an adapter
edit. The author acknowledges these in a top-level block that review reads beside the change:

```yaml title="policy.yaml"
acknowledge:
  - {role: guard, rule: "/^(wri|rel)/ **", reason: "rewritten as /^wri/: rel* commands are allowed on purpose"}
  - {platform: juniper_junos, field: rpc_entry_denies, sha256: <sha256>, reason: "moved to set 1.2.0"}
```

The keys that matter:

- [`role`](../reference/config/policy.md#acknowledge-role): the role whose rule you rewrote
- [`rule`](../reference/config/policy.md#acknowledge-rule): the exact rule
- [`reason`](../reference/config/policy.md#acknowledge-reason): why a reviewer should accept it

A `role` and `rule` entry names the exact removed or rewritten rule. A `platform`, `field` and `sha256` entry names the
digest `policy diff` prints for the key's new value, so it covers that edit and no later one. `reason` is required. An
entry that matches nothing is reported as `acknowledge_stale` and acknowledges nothing, so delete it. Do not use it for
an ordinary expansion: a test clears those.

### Many devices get another shared key

An edit of `key_groups:` can give many devices another key at once. Their logins fail until you change the devices, so `policy diff`
fails and prints the entry to add if you planned it:

```yaml title="policy.yaml"
acknowledge:
  - {key_from: room, key_to: core, devices: 412, reason: "room moves to the new key"}
```

The keys that matter:

- [`key_from`](../reference/config/policy.md#acknowledge-key_from): the key the devices had
- [`key_to`](../reference/config/policy.md#acknowledge-key_to): the key they get
- [`devices`](../reference/config/policy.md#acknowledge-devices): the most devices that may move

- `devices` is the most devices that may move. If the edit moves one more, the entry doesn't count.
- The entry counts only in the edit that adds it, so put both into one merge. For a later move between the same keys, change the entry, for
  example its reason.
- An entry that stays in the file does no harm. Delete it only once every port49d has the edit.
- Up to 3 devices pass without an entry. If your `port49d.yaml` sets [`inventory.max_connection_changes`](../reference/config/port49d.md#inventory-max_connection_changes), give the file with `--config`.

You often don't need an entry: [list the old key under `accept`](key-rotation-device-keys.md#device-keys) of the new key set first. The devices can
then log in with either key while you change them.

Before you add the first entry, update port49d, port49-broker, port49-inventory and the `port49` in your CI. An older version refuses a policy with
such an entry.

`policy diff` also prints a `keys:` line if a key set stops accepting its current version at once. That doesn't fail the run, because it is
right after a leak. Otherwise list the old version under `accept` first.

### The ceiling line

```text title="You should see"
session ceiling: netops on 1 devices: 8h0m0s or the default, whichever is less -> 24h0m0s (may lengthen: depends on session.max_session_age_default)
```

This line says a subject's [`max_session_age`](../reference/config/policy.md#roles-max_session_age) changed. It prints and does not fail the run, because a longer session is
not a wider permission, and it reaches live sessions only when they refresh. A raise of the [`max_privilege`](../reference/config/policy.md#grants-max_privilege) ceiling is a
`RAISES` and fails.

### A new grant is a reviewer's call

A subject that had no grant on a device and now has one gets one line. A new role on a device the subject already reaches
gets a `widens:` line per command form. Both exit 0 and demand no test:

```text title="You should see"
access: netops gains every grant on leaf1, leaf2
widens: netops on leaf1: "ping length" was no_rule_matched, now permitted by "ping *" (extra)
```

Read every such line, and run [`port49 access review --policy FILE --inventory FILE --subject NAME`](../reference/commands.md#port49-access-review) to see one subject's
grants, devices reached and expiries.

The gate still catches these, with exit 1:

- a new `group:` or `machine_group:` subject, on a `SUBJECT` line, until a session test names it (a new `identity:` subject
  is a `PRINCIPAL`);
- a grant that adds `api:` rights;
- a new identity or changed group for an existing subject;
- a [`per_login_mfa`](../reference/config/policy.md#roles-per_login_mfa-accept) weakening that no new test asserts;
- a privilege raise on a device the subject already reached.

## Run the checks in CI

Run [`port49 policy test`](../reference/commands.md#port49-policy-test) on every change and [`port49 policy diff`](../reference/commands.md#port49-policy-diff) on every pull request, with `--old` taken from the
branch it merges into. Both exit 1 on a failure and 2 on a usage error, so a nonzero exit fails the job. Neither reads a
secret or asks a broker, so the job needs no credentials. This is a GitHub Actions job, saved as `.github/workflows/policy.yml` in your policy repository. Any CI that runs a shell works:

```yaml title=".github/workflows/policy.yml"
name: policy
on: pull_request
jobs:
  policy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - name: Install port49
        env:
          PORT49_VERSION: "0.1.0"
        run: |
          base="https://github.com/blanketfish/port49/releases/download/v${PORT49_VERSION}"
          cd "$RUNNER_TEMP"
          curl -fsSLO "${base}/port49_${PORT49_VERSION}_linux_amd64.tar.gz"
          curl -fsSLO "${base}/SHA256SUMS"
          sha256sum --ignore-missing -c SHA256SUMS
          tar -xzf "port49_${PORT49_VERSION}_linux_amd64.tar.gz" port49
          echo "$RUNNER_TEMP" >> "$GITHUB_PATH"
          "$RUNNER_TEMP/port49" --version
      - name: port49 policy test
        run: port49 policy test --policy policy.yaml --inventory inventory.yaml
      - name: port49 policy diff
        run: |
          git fetch --depth=1 origin "$GITHUB_BASE_REF"
          git show FETCH_HEAD:policy.yaml > "$RUNNER_TEMP/old-policy.yaml"
          port49 policy diff --old "$RUNNER_TEMP/old-policy.yaml" --new policy.yaml --inventory inventory.yaml
```

The install step pins a release and checks it against `SHA256SUMS`. Raise `PORT49_VERSION` when you upgrade.
[Install the client](../use/install-client.md) has the same steps for a workstation.

## port49 policy replay

Command reference: [`port49 policy replay`](../reference/commands.md#port49-policy-replay).

```sh title="In your policy repository"
port49 policy replay [--line N] [--policy FILE --inventory FILE] decisions.jsonl
```

It re-runs the decisions in a [decision log](../reference/decision-log.md) against the policy blob each record carries. That
checks that this build still decides as the build that wrote the record did.

It prints each record that diverged and `replayed N records: A agree, D diverge, U unverifiable; S not replayed`. It exits 1
if any diverged or could not be verified. A record denied before policy ran is counted and not replayed. `--policy` and
`--inventory` rebuild a blob a redacted record hid, `--line N` replays one record, and `-` reads standard input.

## port49 explain

`explain` answers one hypothetical question: what would port49 decide for this subject, on this device, for this
command?

Command reference: [`port49 explain`](../reference/commands.md#port49-explain).

```sh title="In your policy repository"
port49 explain --policy policy.yaml --inventory inventory.yaml --subject netops --device leaf1 \
  --command "configure terminal"
```

```text title="You should see"
deny no_rule_matched
  subject     netops
  device      leaf1 (arista_eos)
  grants      dc_fabric [read_only]
  roles       read_only
  level       readonly; max_privilege none
  session     max_session_age 8h0m0s (the least of its roles')
  per_login_mfa none
  command     configure terminal
  rule        no permit matches
  permitted by none
note: arista_eos does not declare config_commands: whether a command typed in configuration mode is sent to port49 at all is unmeasured, so if this is a configuration-mode command the device may apply it whatever this answer says (spec §9, §12)
```

It prints one reason from the [reason codes](../reference/reason-codes.md) and, for a denial, names the role that would
permit the command. It exits 0 for permit and deny alike, and nonzero when a policy or a name did not load.

- Without `--command` it shows the session. `--show-attributes` adds where each attribute came from.
- With neither `--policy` nor `--inventory` it asks the broker through your agent, from the policy in force.
- `--principal` needs `api: [explain_others]`.
- The broker's `explain` records carry hypothetical verdicts, so a dashboard of denials should filter `event!="explain"`.

On a platform that authorizes sessions only, the note says a session ceiling, a revocation, a username change and the
ceiling warning act at the next authorization request. On Junos the device makes one after login only if
`authorization-time-interval` is set ([Junos](devices/juniper-junos-details.md#sessions-classes-and-replies)). On any other session-only
platform the device is not known to make one, and the note says not to rely on these controls.

!!! warning "Only one re-authorization"
    Junos re-authorizes an open session once, one interval after login. A control made after that first check does not reach the session, so don't rely on these controls to end a live Junos session. Close it on the device instead, for example with `request system logout user <name>` (a Junos command we haven't tested). [How we tested this](../reference/lab-register.md#l40)
