---
title: Test and review a change
description: Check what a policy change gives to whom before it ships, write a test, clear a failed diff, and ask why port49 decided something.
---

# Test and review a change

With this page you check a policy change before it reaches a device: that it still decides what you want, and who gains or loses access.

## Check a change {#review-a-policy-change}

You need the changed `policy.yaml`, the version in use now (here `old-policy.yaml`) and an `inventory.yaml` with the devices port49 has now. If they come from
NetBox or Nautobot, save the current list with [`port49 inventory export`](../../reference/commands/port49.md#port49-inventory-export). An old list can hide
a change.

```sh title="In your policy repository"
port49 policy test --policy policy.yaml --inventory inventory.yaml --config port49d.yaml
port49 policy diff --old old-policy.yaml --new policy.yaml --inventory inventory.yaml
```

- [`policy test`](../../reference/commands/port49.md#port49-policy-test) loads the file as port49d does and runs its tests. You should see `0 failed`.
  `port49d.yaml` is a copy of your server's file, which says where keys may be ([why](../../install/first-policy.md#3-test-it)). Read the `report:` lines too: they
  don't fail the test, and one may show a [misspelled scope](roles-scopes-grants.md#a-value-no-device-has) or a [Junos reply that is too
  long](../../install/device/juniper-junos.md#junos-reply-size).
- [`policy diff`](../../reference/commands/port49.md#port49-policy-diff) lists every change in access, for everyone on every device.

Both exit with code 1 if something needs you.

!!! warning "A passing diff still needs a reader"
    `policy diff` fails when a protection gets weaker. It passes when someone gets a new grant or a new command, and when someone loses access,
    you too. It also passes when a shared key stops working. If a change leaves nobody with a grant, the first line says `NO ACCESS LEFT`; one that strips a subject of every grant says `LOSES ALL ACCESS`. Read every `access:`, `widens:`, `narrows:` and `keys:` line:

    ```text title="You should see"
    access: bob gains every grant on leaf1
    access: alice loses every grant on core1
    widens: bob on core1: "clear counters" was no_rule_matched, now permitted by "clear counters **" (helpdesk)
    ```

## Write a test

A test is a line under [`tests:`](../../reference/config/policy.md#tests-subject) in the policy. There are two kinds:

```yaml title="policy.yaml"
tests:
  # may this person run this command?
  - {subject: bob, device: core1, command: "show version", expect: permit}
  - {subject: bob, device: core1, command: "show ip bgp", expect: deny, reason: no_permit_dominates_deny}
  # what does this person get at login?
  - {principal: "user:bob@example.com", device: core1, level: readonly}
```

Name a [`subject`](../../reference/config/policy.md#tests-subject), or one person or job with [`principal`](../../reference/config/policy.md#tests-principal).
An `expect: deny` passes for any reason, even if the person lost all access. Add a [`reason`](../../reference/config/policy.md#tests-reason) to make sure that a deny
rule did it.

## When the diff fails

It fails until you show that you mean the change. Mostly you do that with a test. For example, Bob's role goes from `readonly` to
`operator`, and the diff prints the test to add:

```text title="You should see"
RAISES: bob on core1: level readonly -> operator, ... no session test asserts it: add {subject: bob, device: core1, priv_lvl: 7, level: operator}
```

If the change is right, put that line under `tests:` and run both commands again.

| The line starts with | What changed | If you mean it |
|---|---|---|
| `EXPANDS` | a command that was denied is now allowed | add a test with that command and `expect: permit` |
| `RAISES` | a higher privilege, or another login reply | add the test it prints |
| `PRINCIPAL`, `USERNAME` | a person or job is new, moved to another subject, or has another username | add a login test with their `principal` |
| `SUBJECT` | a new `group:` or `machine_group:` subject, or another group | add a login test with the `subject` |
| `API` | a new right over other people | add a test with the whole new `api:` list |
| `per_login_mfa_weakened` | a second factor is asked less often, or not at all | add a test with the new `per_login_mfa:` |
| `REGEX-CONSTRAINED` | a rule with a regular expression changed | add a test with a command it now allows, or [acknowledge it](#acknowledge) |
| `ADAPTER` | port49's settings for a platform changed | [acknowledge it](#acknowledge) |
| `KEYS` | many devices get another shared key | [see below](#many-devices-get-another-shared-key) |
| `QUARANTINES`, `REFUSED`, `UNRESOLVED` | port49 would stop serving a device or a person | correct the policy. No test clears it |

If your test clears nothing, [every case](../../agents/policy.md#what-clears-a-policy-diff-label) has the exact rules.

### Acknowledge a change that no test can show {#acknowledge}

Some changes have no command to test. List them under [`acknowledge:`](../../reference/config/policy.md#acknowledge-reason) with a reason that a
reviewer can read. For a rule, copy the old rule exactly. For a platform setting, copy the entry the diff prints.

```yaml title="policy.yaml"
acknowledge:
  - {role: guard, rule: "/^(wri|rel)/ **", reason: "rel* commands are allowed on purpose"}
```

### Many devices get another shared key

If you edit `key_groups:`, devices may get another key, and nobody can log in to them until you change the key on the device too. For more than 3
devices the diff fails. Usually it is better to [let both keys work for a while](../keys/device-key.md). If you
planned the move, add the entry it prints, in the same change:

```yaml title="policy.yaml"
acknowledge:
  - {key_from: room, key_to: core, devices: 412, reason: "room moves to the new key"}
```

[`devices`](../../reference/config/policy.md#acknowledge-devices) is the most devices that may move.

## Run the checks on every pull request {#run-the-checks-in-ci}

This is a GitHub Actions job; other CI works the same. It needs no password or key. Keep a copy of `port49d.yaml` and an up-to-date
`inventory.yaml` in the repository.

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
          PORT49_VERSION: "0.1.0"   # raise it when you upgrade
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
        run: port49 policy test --policy policy.yaml --inventory inventory.yaml --config port49d.yaml
      - name: port49 policy diff
        run: |
          git fetch --depth=1 origin "$GITHUB_BASE_REF"
          git show FETCH_HEAD:policy.yaml > "$RUNNER_TEMP/old-policy.yaml"
          port49 policy diff --old "$RUNNER_TEMP/old-policy.yaml" --new policy.yaml --inventory inventory.yaml
```

## Ask why {#port49-explain}

[`port49 explain`](../../reference/commands/port49.md#port49-explain) says what port49 decides for one person, device and command:

```sh title="In your policy repository"
port49 explain --policy policy.yaml --inventory inventory.yaml --subject bob --device core1 --command "configure terminal"
```

You should see `deny no_rule_matched`, and further down `permitted by network_admin`: the role that would allow it.
[`port49 access review`](../../reference/commands/port49.md#port49-access-review) lists everything one subject may reach.

On Junos, a change reaches people when they log in the next time. An open session keeps its rights, so
[end it on the device](../people/revoke.md) if someone must lose access now.

Next: [Put a policy in place](put-in-place.md).
