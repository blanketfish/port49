---
title: Example policies
description: A complete policy to copy, where network admins may run everything and helpdesk may only run show commands.
---

# Example policies

Copy the example, change the names, and test it before you put it in place.

If you know tac_plus or ISE: a **role** is a command set plus a privilege level, a **subject** is a user group, a **scope** is a
device group, and a **grant** ties the three together.

## Network admins and helpdesk

Two teams reach every device. Network admins may run every command at full privilege. Helpdesk may run `show` commands and
nothing else.

```yaml title="policy.yaml"
platform_set: 1.4.0

scopes:
  - name: all_devices            # no match: every device in the inventory

roles:
  - name: network_admin
    privilege: admin             # level 15 on Cisco and Arista
    permit: ["**"]               # every command
    max_session_age: 12h
  - name: helpdesk
    privilege: readonly          # level 1
    permit: ["show **", "terminal length *"]
    max_session_age: 4h          # anything not permitted is denied

subjects:
  - name: network_admins
    group: "cn=network-admins,ou=groups,dc=example,dc=com"
    token_ttl: 300s
  - name: helpdesk
    group: "cn=helpdesk,ou=groups,dc=example,dc=com"
    token_ttl: 300s

grants:
  - {subject: network_admins, scope: all_devices, roles: [network_admin]}
  - {subject: helpdesk, scope: all_devices, roles: [helpdesk]}

key_groups: [{match: {cidr: 192.0.2.0/24}, key_ref: example}]   # keep your own
keys:
  example:
    current: {version: 1, secret_ref: "file:/run/port49/keys/example-v1"}

tests:
  - {subject: network_admins, device: core1, command: "configure terminal", expect: permit}
  - {subject: network_admins, device: core1, priv_lvl: 15}
  - {subject: helpdesk, device: core1, command: "show ip interface brief", expect: permit}
  - {subject: helpdesk, device: core1, command: "configure terminal", expect: deny}
  - {subject: helpdesk, device: leaf1, command: "reload", expect: deny}
  - {subject: helpdesk, device: core1, priv_lvl: 1}
```

The keys that matter:

- [`scopes`](../../reference/config/policy.md#scopes-name): a scope with no `match` selects every device.
- [`roles.privilege`](../../reference/config/policy.md#roles-privilege): `readonly`, `operator` or `admin`. port49 turns it into
  each platform's own level.
- [`roles.permit`](../../reference/config/policy.md#roles-permit): `**` is any number of words, `*` is exactly one.
- [`subjects.group`](../../reference/config/policy.md#subjects-group): a group in your directory.
- [`grants`](../../reference/config/policy.md#grants-subject): who gets which role on which devices.
- [`tests`](../../reference/config/policy.md#tests-subject): what the policy must decide. They run on every change.

Keep the `key_groups:` and `keys:` of the policy you already run. Use device names from your own inventory in `tests:`.

### No directory?

`group:` needs a [directory](../../install/sign-in/groups.md). Without one, list each person by the name they sign in with:

```yaml title="policy.yaml"
subjects:
  - {name: alice, identity: ["user:alice@example.com"], username: alice, token_ttl: 300s}
  - {name: bob, identity: ["user:bob@example.com"], username: bob, token_ttl: 300s}

grants:
  - {subject: alice, scope: all_devices, roles: [network_admin]}
  - {subject: bob, scope: all_devices, roles: [helpdesk]}
```

Each person gets a subject of their own, because [`username`](../../reference/config/policy.md#subjects-username) is the name the
device logs and must be unique. Change the subjects in `tests:` too.

### Test it

```sh title="In your policy repository"
port49 policy test --policy policy.yaml --inventory inventory.yaml
```

On systemd, add `--config port49d.yaml` ([why](../../install/first-policy.md#3-test-it)). You should see six `PASS` lines and this last line:

```text title="You should see"
6 tests, 0 failed; 0 shadowed denies, 0 unacknowledged; 0 quarantined, 0 projection refusals
```

Lines that start with `report:` are notes. Two say that the group subjects need the directory to log anyone in.
[`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) has the rest.

### Hide the configuration from helpdesk

On Cisco and Arista, add a deny. A deny needs a scope with
[`on_missing: exclude`](../../reference/config/policy.md#scopes-on_missing) when the scope has a `match`:

```yaml title="policy.yaml"
scopes:
  - name: cisco_and_arista
    match: {platform: [cisco_iosxe, cisco_nxos, arista_eos]}
    on_missing: exclude
roles:
  - name: helpdesk
    privilege: readonly
    permit: ["show **", "terminal length *"]
    deny: ["show running-config **", "show startup-config **"]
```

Then point the helpdesk grant at `cisco_and_arista`.

!!! warning "On Junos, don't use this deny"
    Junos gets its rules at login, in one reply. With this role `port49 policy test` fails with `projection_refused`, and helpdesk is
    refused every command on Junos. Give helpdesk a role without a deny there: it can then read the configuration. A longer Junos deny list can
    make [a reply over 255 bytes](../../install/device/juniper-junos.md#junos-reply-size), which may lock people out.

Next: [Put a policy in place](put-in-place.md).
