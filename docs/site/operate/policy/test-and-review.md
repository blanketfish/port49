---
title: Test and review a change
description: Check what a policy change gives to whom before it ships, write a test, clear a failed diff, and see why port49 decided something.
---

# Test and review a change

Check what a policy change does, and who gains or loses access, before it reaches a device.

Run the commands on **your computer**.

## Check a change {#review-a-policy-change}

You need the changed `policy.yaml`, the version in use now (here `old-policy.yaml`) and an `inventory.yaml` with the devices port49 has now. From
NetBox or Nautobot, save it with [`port49 inventory export`](../../reference/commands/port49.md#port49-inventory-export).

```sh title="On your computer, in your policy folder"
port49 policy test --policy policy.yaml --inventory inventory.yaml
port49 policy diff --old old-policy.yaml --new policy.yaml --inventory inventory.yaml
```

- [`policy test`](../../reference/commands/port49.md#port49-policy-test) loads the file as port49d does and runs its tests. You should see `0 failed`.
  Read the `report:` lines too. Most don't fail the test, but `no_admin` and `projection_refused` do. They may show a [misspelled scope](roles-scopes-grants.md#a-value-no-device-has) or a [Junos reply that is too
  long](../../install/device/juniper-junos.md#junos-reply-size). Look-alike or hidden characters fail it, and `policy diff` too.
- [`policy diff`](../../reference/commands/port49.md#port49-policy-diff) lists every change in access, for everyone on every device.

Both exit with code 1 if something needs you.

!!! warning "A passing diff still needs a reader"
    `policy diff` fails when a protection gets weaker. It passes when someone gets a new grant or a new command, and when someone, you too, loses access,
    or you take away a TACACS+ key. It opens with `NO ACCESS LEFT` if nobody keeps a grant. Read every `access:`, `widens:`, `narrows:` and `keys:` line:

    ```text title="You should see"
    access: bob gains every grant on leaf1
    access: alice loses every grant on core1
    widens: bob on core1: "clear counters" was no_rule_matched, now permitted by "clear counters **" (helpdesk)
    ```

## Write a test

A test is a line under [`tests:`](../../reference/config/policy.md#tests-subject) in the policy. Test your groups first, with the name of the group's
[`subject`](../../reference/config/policy.md#tests-subject):

```yaml title="policy.yaml"
subjects:
  - {name: netops, group: "cn=netops,ou=groups,dc=example,dc=com", token_ttl: 5m}
tests:
  - {subject: netops, device: core1, command: "show version", expect: permit}
  - {subject: netops, device: core1, command: "reload", expect: deny, reason: no_rule_matched}
  - {subject: netops, device: core1, priv_lvl: 1}        # the privilege they get at login
```

Pick one device of each kind. For one person or job, write [`principal`](../../reference/config/policy.md#tests-principal) in place of `subject`:

```yaml title="policy.yaml"
tests:
  - {principal: "user:bob@example.com", device: core1, privilege: readonly}
```

A test is about that group alone, and it doesn't ask your directory who is in it. Someone in two groups gets the access of both together: the highest privilege, the
shortest session, and every permit and deny.

An `expect: deny` passes for any reason, even if the person lost all access. Add a [`reason`](../../reference/config/policy.md#tests-reason) to say which one
you mean.

## When the diff fails

It fails until you show that you mean the change. Mostly you do that with a test. For example, Bob's role goes from `readonly` to
`operator`, and the diff prints the test to add:

```text title="You should see"
RAISES: bob on core1: privilege readonly -> operator, ... no session test asserts it: add {subject: bob, device: core1, priv_lvl: 7, privilege: operator}
```

If the change is right, put that line under `tests:` and run both commands again.

| The line starts with | What changed | If you mean it |
|---|---|---|
| `EXPANDS` | a command that was denied is now allowed | add a test with that command and `expect: permit` |
| `RAISES` | a higher privilege, or another login reply | add the test it prints |
| `PRINCIPAL`, `USERNAME` | a person or job is new, moved to another subject, or has another username | add a login test with their `principal` |
| `SUBJECT` | a new `group:` or `workload_group:` subject, or another group | add a login test with the `subject` |
| `API` | a new right over other people | add a test with the whole new `api:` list |
| `per_login_mfa_weakened` | a second factor is asked less often, or not at all | add a test with the new `per_login_mfa:` |
| `REGEX-CONSTRAINED` | a rule with a regular expression changed | add a test with a command it now allows, or [acknowledge it](#acknowledge) |
| `PLATFORM` | port49's settings for a platform changed | [acknowledge it](#acknowledge) |
| `KEYS` | many devices get another TACACS+ key | [see below](#many-devices-get-another-shared-key) |
| `QUARANTINES`, `REFUSED`, `UNRESOLVED` | port49 would stop serving a device or a person | correct the policy. No test clears it |

Not cleared? [Every case](../../agents/policy.md#what-clears-a-policy-diff-label) has the exact rules.

### Acknowledge a change that no test can show {#acknowledge}

Some changes have no command to test. List them under [`acknowledge:`](../../reference/config/policy.md#acknowledge-reason) with a reason that a
reviewer can read. For a rule, copy the old rule exactly. For a platform setting, copy the entry the diff prints.

```yaml title="policy.yaml"
acknowledge:
  - {role: guard, rule: "/^(wri|rel)/ **", reason: "rel* commands are allowed on purpose"}
```

### Many devices get another TACACS+ key {#many-devices-get-another-shared-key}

If you edit `key_groups:`, devices may get another TACACS+ key, and nobody can log in to them until you change it on the device too. For more than 3
devices the diff fails. Usually it is better to [let both keys work for a while](../keys/device-key.md). If you
planned the move, add the entry it prints, in the same change:

```yaml title="policy.yaml"
acknowledge:
  - {key_from: room, key_to: core, devices: 412, reason: "room moves to the new key"}
```

[`devices`](../../reference/config/policy.md#acknowledge-devices) is the most devices that may move.

## Run the checks on every pull request {#run-the-checks-in-ci}

This is a GitHub Actions job. It needs no password or key. Keep an up-to-date `inventory.yaml` in the repository.

```yaml title=".github/workflows/policy.yml"
name: policy
on: pull_request
jobs:
  policy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Install port49
        env:
          PORT49_VERSION: "0.1.0"   # raise it when you upgrade
          GH_TOKEN: ${{ github.token }}
        run: |
          base="https://github.com/blanketfish/port49/releases/download/v${PORT49_VERSION}"
          cd "$RUNNER_TEMP"
          curl -fsSLO "${base}/port49_${PORT49_VERSION}_linux_amd64.tar.gz"
          gh attestation verify "port49_${PORT49_VERSION}_linux_amd64.tar.gz" --repo blanketfish/port49 \
            --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref "refs/tags/v${PORT49_VERSION}"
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

## See why port49 decided something {#port49-explain}

[`port49 explain`](../../reference/commands/port49.md#port49-explain) says what port49 decides for one person, device and command:

```sh title="On your computer, in your policy folder"
port49 explain --policy policy.yaml --inventory inventory.yaml --subject bob --device core1 --command "configure terminal"
```

You should see `deny no_rule_matched`, and further down `permitted by network_admin`: the role that would allow it.
[`port49 access review`](../../reference/commands/port49.md#port49-access-review) lists everything one subject may reach.

Next: [Put a policy in place](put-in-place.md).
