---
title: Ask for a second factor at each device login
description: Require a hardware key touch or a fresh identity-provider sign-in each time someone logs in to chosen devices.
---

# Ask for a second factor at each device login {#per_login_mfa}

Use this page to make chosen devices ask for a second factor at every login. At the end a login to those devices needs a
touch on a hardware key, or a fresh sign-in with a second factor at your identity provider. The requirement is a proof at the
device login, not the daily sign-in.

A policy may ask for a second factor at each login to the devices it marks. This is a proof at the device login, not the
daily sign-in. Write `per_login_mfa:` on `defaults:`, a role or a scope:

```yaml title="policy.yaml"
defaults:
  per_login_mfa: {accept: [hardware_key_touch, idp_mfa], reuse_for: 15m}
scopes:
  - name: core
    match: {tier: core}
    on_missing: include             # the requirement holds on a device the inventory cannot describe
    security_log: true
    per_login_mfa: {accept: [hardware_key_touch], reuse_for: 5m}
  - name: core_access
    match: {tier: core}
    on_missing: exclude             # the grant is earned by data
```

The keys that matter:

- [`defaults.per_login_mfa`](../reference/config/policy.md#defaults-per_login_mfa-accept): the requirement for every device
- [`scopes.per_login_mfa`](../reference/config/policy.md#scopes-per_login_mfa-accept): the requirement for one scope
- [`on_missing`](../reference/config/policy.md#scopes-on_missing): `include` keeps the requirement on a device the inventory can't describe
- [`reuse_for`](../reference/config/policy.md#scopes-per_login_mfa-reuse_for): how long one proof counts

The scope that carries the requirement is `include`, so a device whose `tier` is missing is still held to it. A grant on an
include scope is refused, so the grant goes on `core_access`, a second scope with the same match. [`port49 explain`](../reference/commands/port49.md#port49-explain) on
`core1` prints `per_login_mfa accept hardware_key_touch (defaults ∩ scope core); reuse_for 5m (scope core); applies to humans`.

!!! warning "Don't put the requirement on an exclude scope"
    Do not put the requirement on an `on_missing: exclude` scope to be able to grant on it. [`port49 policy test`](../reference/commands/port49.md#port49-policy-test) reports
    `per_login_mfa_on_missing_exclude`, because a sync that drops `tier` lifts the proof from the device.

The keys:

- `accept` is `hardware_key_touch` (a touch on the token holding the session key), `idp_mfa` (a fresh
  identity-provider sign-in showing a second factor) or both.
- `reuse_for` runs from `0m` to `8h` (`15m` by default).
- Leaving the block out means no requirement. There is no `none`.

How the levels combine and what a refusal looks like:

1. The strictest level wins. On a device the requirement is the intersection of the `accept` lists of every level that
   applies, with the least `reuse_for`. An empty intersection is a load error.
2. A scope that selects by an attribute other than `name` must declare [`on_missing`](../reference/config/policy.md#scopes-on_missing) and `security_log: true`.
3. A machine principal is exempt unless a level sets `applies_to_machines: true`, and then it proves with
   `hardware_key_touch` alone.
4. An unmet requirement answers `deny` with `per_login_mfa_required`, or `per_login_mfa_unavailable` when no method this
   broker can verify satisfies it.
5. It gates logins and refreshes, never a live session. Adding one revokes nothing.

[`port49 policy diff`](../reference/commands/port49.md#port49-policy-diff) fails, as `per_login_mfa_weakened`, on a weakening that no session test asserts. The test must be
new or changed against the old file. Widening the scope above to `accept: [hardware_key_touch, idp_mfa]` prints this and
exits 1:

```text title="You should see"
per_login_mfa_weakened: netops on core1: accept [hardware_key_touch] reuse_for 5m (defaults ∩ scope core) -> accept [hardware_key_touch, idp_mfa] reuse_for 5m (defaults ∩ scope core); no session test asserts it: add {subject: netops, device: core1, per_login_mfa: {accept: [hardware_key_touch, idp_mfa], reuse_for: 5m}}
```

