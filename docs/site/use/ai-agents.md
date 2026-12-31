---
title: Let an AI agent run commands
description: Give an AI agent its own identity and a read-only role, so it can run show commands on the devices you choose.
---

# Let an AI agent run commands

Let an AI agent run a few `show` commands on the devices you choose, under a name of its own. Your policy allows
it exactly that, and port49 records every command it runs.

- **Never let an agent use a person's login.** Don't start it where someone has run `port49 login`. Its commands would run with that
  person's access and be recorded under their name.
- **Give it no access to devices you keep for people.** Asking for a second factor there isn't enough: by default a workload is exempt
  from it ([`applies_to_workloads`](../reference/config/policy.md#roles-per_login_mfa-applies_to_workloads)).

Run the commands on **your computer**.

## 1. Give the agent an identity

Give it a certificate of its own, like any other program ([Script and workload identities](../install/script-identities.md)). In this example its
name is `spiffe://example.com/agent/netops-readonly`.

## 2. Write its policy {#the-worked-example-one-read-only-agent}

The agent may run three commands on the leaf switches of `dc1`. If your policy has the first three parts already, add the rest to it.

```yaml title="policy.yaml"
platform_set: 1.4.0
keys:
  core:
    current: {version: 1, secret_ref: "file:/etc/port49/keys/core-v1"}
key_groups:
  - {match: {cidr: 192.0.2.0/24}, key_ref: core}

subjects:
  - {name: alice, principal: ["user:alice@example.com"], username: alice, token_ttl: 15m, api: [revoke_others]}   # an admin: skip it if your policy has one
  - name: agent_readonly
    principal: ["spiffe://example.com/agent/netops-readonly"]
    username: svc-agent-ro
    token_ttl: 120s

scopes:
  - name: dc_fabric
    match: {site: [dc1], role: [leaf]}
    on_missing: exclude

roles:
  - name: read_only
    privilege: readonly
    permit: ["show version", "show interfaces status", "terminal length *"]
    deny: ["show running-config **", "show startup-config **", "show tech-support **", "show session-config **"]
    max_session_age: 1h

grants:
  - {subject: agent_readonly, scope: dc_fabric, roles: [read_only]}

tests:
  - {subject: agent_readonly, device: leaf1, command: "show version", expect: permit}
  - {subject: agent_readonly, device: leaf1, command: "show running-config", expect: deny}
  - {subject: agent_readonly, device: leaf1, command: "configure terminal", expect: deny}
  - {subject: agent_readonly, device: core1, command: "show version", expect: deny}
```

- [`permit`](../reference/config/policy.md#roles-permit) lists every command the agent may run. Name each one, and don't use `show **`.
- [`deny`](../reference/config/policy.md#roles-deny) keeps out the commands that print the configuration, because it holds passwords and
  keys. These four are Arista EOS's. Other platforms have others. Don't use them for Junos: there port49 would refuse
  the agent every command ([why](../operate/policy/roles-scopes-grants.md#when-a-permit-and-a-deny-both-match)).
- Keep a test like the last one for each device that stays with people.

!!! warning "Let the agent connect over SSH only, never eAPI or NETCONF"
    Over SSH, an EOS switch sends port49 each command spelled out, so a deny catches `sh run` too. We haven't tested the other two.

## 3. Test it, then put it in place

[`port49 policy test`](../reference/commands/port49.md#port49-policy-test) checks the policy against your inventory file:

```sh title="On your computer, in your policy folder"
port49 policy test --policy policy.yaml --inventory inventory.yaml
```

**You should see** `PASS` for each test and `4 tests, 0 failed`. The last one ends in `deny no_grants_matched`: the agent has no access
there. A person reads this and [puts the policy in place](../operate/policy/put-in-place.md), never the agent.

## 4. Start the agent

Point the agent at [Rules for an agent at a device](../agents/rules.md). It says what the agent may never do, and has a ready Ansible play
and Python script that keep the passwords out of the agent's sight.

## What is recorded {#3-what-is-recorded}

Every command the device asks port49 about is an `authorize_command` line in the
[decision log](../reference/decision-log.md), denied ones too. It has the agent's own name and the command.
