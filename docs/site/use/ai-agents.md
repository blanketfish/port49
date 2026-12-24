---
title: Let an AI agent run commands
description: Let an AI agent operate network devices through port49 with its own identity and a read-only role.
---

# Let an AI agent run commands

This page shows how to let an AI agent run commands on network devices through port49. It is for the operator who sets
the agent up. The agent itself reads [Rules for an agent at a device](../agents/rules.md). At the end the agent has an identity of its own, a
read-only grant on the devices you choose, and its own records in the decision log.

An AI agent that runs commands on network devices is a workload: a program with no person at the keyboard. Three things keep
it in its place:

- **Never let an agent use a person's login.** Don't start it from a shell where someone has run
  [`port49 login`](../reference/commands/port49.md#port49-login): its commands would be recorded under that person.
- **Give it a subject of its own, with the narrowest role.**
- **Give it no grant on a device you keep for people.** A per-login second factor alone doesn't keep a machine off a device:
  a machine is exempt unless the level says `applies_to_machines: true`.

## The worked example: one read-only agent

One agent, `netops-readonly`, may run `show` commands on `leaf1` and nothing on `core1`. The agent's identity
is a workload certificate with the SPIFFE ID `spiffe://example.com/agent/netops-readonly`. Every value here is
a placeholder.

### 1. Identity, subject and grant

The human who administers the policy writes this. The subject lists the agent's one identity and its device
username, and the grant ties it to the `dc_fabric` scope with the read-only role.

```yaml title="policy.yaml"
platform_set: 1.4.0

keys:
  core:
    current: {version: 1, secret_ref: "file:/run/port49/keys/core-v1"}

key_groups:
  - {match: {cidr: 192.0.2.0/24}, key_ref: core}

scopes:
  - name: dc_fabric
    match: {site: [dc1], role: [leaf]}
    on_missing: exclude

roles:
  - name: read_only
    privilege: readonly
    permit:
      - "show version"
      - "show interfaces status"
      - "show ip interface brief"
      - "show ip bgp summary"
      - "show lldp neighbors"
      - "terminal length *"
    deny:
      - "show running-config **"
      - "show startup-config **"
      - "show tech-support **"
      - "show session-config **"
    max_session_age: 1h

subjects:
  - name: agent_readonly
    identity: ["spiffe://example.com/agent/netops-readonly"]
    username: svc-agent-ro
    token_ttl: 120s

grants:
  - {subject: agent_readonly, scope: dc_fabric, roles: [read_only]}

tests:
  - {subject: agent_readonly, device: leaf1, command: "show version", expect: permit}
  - {subject: agent_readonly, device: leaf1, command: "configure terminal", expect: deny}
  - {subject: agent_readonly, device: leaf1, command: "show running-config", expect: deny}
  - {subject: agent_readonly, device: leaf1, command: "show startup-config", expect: deny}
  - {subject: agent_readonly, device: leaf1, command: "show tech-support", expect: deny}
  - {subject: agent_readonly, device: leaf1, command: "show session-config", expect: deny}
  - {subject: agent_readonly, device: core1, command: "show version", expect: deny}
```

The permits list the `show` commands the agent needs. That allow-list is what protects the agent. A `show`
that prints the device's configuration puts its AAA lines and its local users' secrets into the agent's
context. So the role also denies each of those commands.

Over SSH, the denies also hold if someone later widens the permit to `show **`. Each of the four is then
`deny no_permit_dominates_deny`, because an interactive SSH session on `arista_eos` sends the command with
its words spelled out, so `sh run` reaches port49 as `show running-config`. EOS ships no policy class for
configuration views, so the denies name the commands. Before you grant another platform, add its
equivalents from its [device page](../install/device/index.md).

!!! warning "Unmeasured"
    We haven't tested whether EOS sends a command spelled out over eAPI or NETCONF. Over a transport that
    sends `show run` as typed, a full-word deny may not bind, and a role widened to `show **` would permit
    it. The allow-list is what protects the agent there.

??? info "How we tested this"
    The lab measured an interactive SSH session on `arista_eos`, which sends `sh run` as
    `show running-config` (`expands_abbreviations: true` in `platforms/1.4.0/arista_eos.yaml`). See
    [L21-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L21-arista_eos.md).

The agent connects over SSH only: Ansible `network_cli` or Netmiko through `port49.netmiko.connect`, never eAPI,
`httpapi` or NETCONF. If a play or a script would use another transport, stop and ask a human.

The inventory has both devices, and only `leaf1` is in the scope:

```yaml title="inventory.yaml"
devices:
  - {name: leaf1, platform: arista_eos, addresses: [192.0.2.1], attributes: {site: dc1, role: leaf}}
  - {name: core1, platform: arista_eos, addresses: [192.0.2.2], attributes: {site: dc1, role: core}}
```

### 2. Check the policy before it is merged

Run [`port49 policy test`](../reference/commands/port49.md#port49-policy-test) in your policy repository, where the policy and inventory files are kept. It is offline and needs no broker.
To check, look for the final line `7 tests, 0 failed`. If port49d was installed with systemd, add
`--config port49d.yaml`, a copy of the server's `/etc/port49/port49d.yaml`. Without it the command reports a key fault for
keys in `/etc/port49/keys`.

```sh title="In your policy repository"
port49 policy test --policy policy.yaml --inventory inventory.yaml
```

```text title="You should see"
platform_set: 1.4.0
keys: checked against the default key_secret_refs (env: variables starting PORT49_KEY_, file: under /run/port49/keys); pass --config to check port49d.yaml's
PASS agent_readonly on leaf1: "show version" -> permit permit_dominates
PASS agent_readonly on leaf1: "configure terminal" -> deny no_rule_matched
PASS agent_readonly on leaf1: "show running-config" -> deny no_rule_matched
PASS agent_readonly on leaf1: "show startup-config" -> deny no_rule_matched
PASS agent_readonly on leaf1: "show tech-support" -> deny no_rule_matched
PASS agent_readonly on leaf1: "show session-config" -> deny no_rule_matched
PASS agent_readonly on core1: "show version" -> deny no_grants_matched
7 tests, 0 failed; 0 shadowed denies, 0 unacknowledged; 0 quarantined, 0 projection refusals
```

The agent has no grant on `core1`, so a refusal there is `no_grants_matched`: keep a test like it for every
device that stays human. A human reads this output and merges the policy
([why](../agents/set-up-port49.md#stop-and-ask-a-human)).

### 3. What is recorded

Each command the device asks about is one `authorize_command` record in the
[Decision log](../reference/decision-log.md). Denied commands are recorded too. Each record holds:

- the agent's principal (`spiffe://example.com/agent/netops-readonly`, never a person's)
- the command, as `request.vector`
- the matching subject, as `policy.subject` (here `agent_readonly`)

A query on the principal returns the agent's commands and nothing else.

The steps that set all this up, in order, with the check after each, are in the
[setup runbook](../agents/set-up-port49.md).
