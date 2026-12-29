---
title: Example policies
description: "Three complete policies to copy: a small team, teams per site with an on-call group, and a backup account that can only read."
---

# Example policies

Copy the closest example, change the names, and [try it](#try-it). Each is a whole policy.

If you know tac_plus or ISE: a **role** is a command set with a privilege level, a **subject** is a user or a user group, a **scope** is
a device group, and a **grant** ties the three together ([how to write a policy](roles-scopes-grants.md)).

In every example, keep the `key_groups:` and `keys:` of the policy you run now, and use device names from your own inventory in `tests:`.

Run the commands on **your computer**.

## A small team

Alice and Carol may do everything. Bob, on the helpdesk, may only run `show` commands. Everyone is listed by name, so you need no directory.

```yaml title="policy.yaml"
platform_set: 1.4.0

subjects:
  - {name: alice, principal: ["user:alice@example.com"], username: alice, token_ttl: 5m, api: [revoke_others]}
  - {name: carol, principal: ["user:carol@example.com"], username: carol, token_ttl: 5m}
  - {name: bob, principal: ["user:bob@example.com"], username: bob, token_ttl: 5m}

scopes:
  - name: all_devices            # no match: every device

roles:
  - name: network_admin
    privilege: admin             # level 15 on Cisco and Arista
    permit: ["**"]               # every command
    max_session_age: 12h
  - name: helpdesk
    privilege: readonly          # level 1 on Cisco and Arista
    permit: ["show **", "terminal length *"]   # the rest is denied
    max_session_age: 4h

grants:
  - {subject: alice, scope: all_devices, roles: [network_admin]}
  - {subject: carol, scope: all_devices, roles: [network_admin]}
  - {subject: bob, scope: all_devices, roles: [helpdesk]}

key_groups: [{match: {cidr: 192.0.2.0/24}, key_ref: example}]   # keep your own
keys:
  example:
    current: {version: 1, secret_ref: "file:/etc/port49/keys/example-v1"}

tests:
  - {principal: "user:alice@example.com", device: core1, privilege: admin}
  - {principal: "user:carol@example.com", device: core1, privilege: admin}
  - {principal: "user:bob@example.com", device: core1, privilege: readonly}
  - {subject: bob, device: core1, command: "show ip interface brief", expect: permit}
  - {subject: bob, device: leaf1, command: "reload", expect: deny}
```

If your broker has a directory, delete each [`username:`](../../reference/config/policy.md#subjects-username), or use groups as in the next example.

### Hide the configuration from the helpdesk {#hide-the-configuration}

`show **` includes the running configuration. To hide it, permit only what the helpdesk needs:

```yaml title="policy.yaml"
roles:
  - name: helpdesk
    privilege: readonly
    permit: ["show version", "show interface **", "show interfaces **", "show ip **", "show route **", "terminal length *"]
    max_session_age: 4h
```

!!! warning "Don't deny `show running-config **` instead"
    On Junos, that deny makes port49 refuse the helpdesk every command. Elsewhere it misses commands that also print the
    configuration, such as `show tech-support`.

## Teams per site, with an on-call group

Each team may do everything at its own site and only read at the other one. The on-call group may do everything everywhere. The teams are directory groups: add a person there, not in the policy. You need a [directory](../../install/sign-in/groups.md) and a `site` on each
device in your [inventory](../../install/devices/index.md).

!!! warning "Be in one of the groups before you use it"
    Only members of the three groups get in. If you aren't in one, you lose your own access.

```yaml title="policy.yaml"
platform_set: 1.4.0

subjects:
  - {name: amsterdam_team, group: "cn=net-amsterdam,ou=groups,dc=example,dc=com", token_ttl: 5m}
  - {name: dublin_team, group: "cn=net-dublin,ou=groups,dc=example,dc=com", token_ttl: 5m}
  - {name: on_call, group: "cn=net-on-call,ou=groups,dc=example,dc=com", token_ttl: 5m, api: [revoke_others]}

scopes:
  - name: all_devices
  - name: amsterdam
    match: {site: ams}           # a device with no site is not in here
  - name: dublin
    match: {site: dub}

roles:
  - name: network_admin
    privilege: admin
    permit: ["**"]
    max_session_age: 12h
  - name: read_only
    privilege: readonly
    permit: ["show **", "terminal length *"]
    max_session_age: 12h

grants:
  - {subject: amsterdam_team, scope: amsterdam, roles: [network_admin]}
  - {subject: amsterdam_team, scope: all_devices, roles: [read_only]}
  - {subject: dublin_team, scope: dublin, roles: [network_admin]}
  - {subject: dublin_team, scope: all_devices, roles: [read_only]}
  - {subject: on_call, scope: all_devices, roles: [network_admin]}

key_groups: [{match: {cidr: 192.0.2.0/24}, key_ref: example}]   # keep your own
keys:
  example:
    current: {version: 1, secret_ref: "file:/etc/port49/keys/example-v1"}

tests:                           # core1 is in Amsterdam, leaf2 in Dublin
  - {subject: amsterdam_team, device: core1, privilege: admin}
  - {subject: amsterdam_team, device: leaf2, privilege: readonly}
  - {subject: amsterdam_team, device: leaf2, command: "configure terminal", expect: deny}
  - {subject: dublin_team, device: leaf2, privilege: admin}
  - {subject: dublin_team, device: core1, command: "configure terminal", expect: deny}
  - {subject: on_call, device: core1, privilege: admin, api: [revoke_others]}
  - {subject: on_call, device: leaf2, privilege: admin}
```

Someone in two groups gets both. For access that ends by itself, add [`expires`](../../reference/config/policy.md#grants-expires) to a grant, such as
`expires: "2027-03-01"`.

## A backup account that can only read

A backup job logs in as itself and may only run Oxidized's commands. It proves who it is with a
[certificate of its own](../../install/script-identities.md).

!!! warning "Add this to the policy you have"
    As your only policy, it lets only the backup job in. Copy its scopes, roles, subject, grants and tests into your own file.

```yaml title="policy.yaml"
platform_set: 1.4.0

subjects:
  - name: svc_backup
    principal: ["spiffe://example.com/host/backup-01"]
    username: svc-backup
    token_ttl: 15m
  - {name: alice, principal: ["user:alice@example.com"], username: alice, token_ttl: 15m, api: [revoke_others]}

scopes:
  - name: backup_cli
    match: {platform: [arista_eos, cisco_iosxe, cisco_nxos]}
  - name: backup_junos
    match: {platform: juniper_junos}

roles:
  - name: config_backup
    privilege: admin             # show running-config needs it
    permit:                      # and these are all it may run
      - "show running-config **"
      - "show startup-config"
      - "show inventory"
      - "show inventory all"
      - "show version"
      - "show vtp status"
      - "terminal length *"
      - "terminal width *"
  - name: config_backup_junos
    privilege: readonly
    permit: ["show **"]
    pipe: {permit: ["display omit"]}

grants:
  - {subject: svc_backup, scope: backup_cli, roles: [config_backup]}
  - {subject: svc_backup, scope: backup_junos, roles: [config_backup_junos]}

key_groups: [{match: {cidr: 192.0.2.0/24}, key_ref: example}]   # keep your own
keys:
  example:
    current: {version: 1, secret_ref: "file:/etc/port49/keys/example-v1"}

tests:
  - {principal: "spiffe://example.com/host/backup-01", device: core1, privilege: admin}
  - {subject: svc_backup, device: core1, command: "show running-config", expect: permit}
  - {subject: svc_backup, device: core1, command: "configure terminal", expect: deny}
  - {subject: svc_backup, device: edge1, command: "show configuration", expect: permit}
  - {subject: svc_backup, device: edge1, command: "configure", expect: deny}
  - {principal: "user:alice@example.com", device: core1, api: [revoke_others]}
```

`policy test` prints `fallback_exposure` for this account: if port49 can't answer, a device may let its session run more.
We tested the commands with Oxidized 0.37.0 on these four platforms.

!!! warning "Protect the backups, and know what they lack"
    Our example hides the secrets Oxidized knows, but not the TACACS+ key on Arista. Let only the backup user read the folder.
    A restored device needs its secrets again:
    [what to put back](https://github.com/blanketfish/port49/blob/main/examples/oxidized/README.md#put-a-device-back-from-a-backup).

## Try it

```sh title="On your computer, in your policy folder"
port49 policy test --policy policy.yaml --inventory inventory.yaml
```

You should see a `PASS` line for each test and `0 failed`. If it says a key is outside the allowed folder, the path in the policy is
wrong: the keys of all three installs are in `/etc/port49/keys`. Most `report:` and `note:` lines are information, but `no_admin` and `projection_refused` fail the test. Reference:
[`port49 policy test`](../../reference/commands/port49.md#port49-policy-test).

Next: [Put a policy in place](put-in-place.md).
