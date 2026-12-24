---
title: AI agents quick start
description: Letting an AI agent operate network devices through port49 with its own identity, and what it reads back when a device refuses it.
---

# AI agents quick start

This page shows how to let an AI agent run commands on network devices through port49. Both the operator
who sets it up and the agent itself should read it. At the end the agent has an identity of its own, a
read-only grant on the devices you choose, and its own records in the decision log.

An AI agent that runs commands on network devices is a workload: a program with no person at the keyboard.

## The rules

1. **The agent never holds a person's login.** It does not run [`port49 login`](../reference/commands/port49.md#port49-login), and it is never started from
   a person's shell with that person's agent running: its commands would be recorded under the person.
2. **The agent has a subject of its own, with the narrowest roles.** The subject names the agent's one
   identity: a workload certificate (`spiffe://<trust domain>/<path>`), a Kubernetes service account
   (`system:serviceaccount:<namespace>:<name>`) or a machine OIDC client (`app:<client_id>`). Give it a
   read-only role first, and widen it only when a human decides to ([Workloads](../install/workloads/index.md),
   [Roles and grants](../operate/policy/roles-and-grants.md#machine_group)).

3. **The tooling [mints](../start/words-we-use.md) and presents the token. The token never enters the
   agent's context.** Use one of these two, each of which hands the token to the connection and nowhere
   else:

    - the Ansible lookup, which reads the token from the `port49` command
    - the Python library's `port49.netmiko.connect` with a `port49.Workload`, which mints with the
      agent's own certificate ([step 4b](#4b-or-run-it-from-python))

    Never use `port49.Agent`, and never call `connect` without `workload=`: both use a person's session.

    Never run [`port49 token`](../reference/commands/port49.md#port49-token), [`port49 workload token`](../reference/commands/port49.md#port49-workload-token) or [`port49 ssh`](../reference/commands/port49.md#port49-ssh) in a shell. Each uses a person's
    login or prints the token on standard output, which is the transcript.

    Never print, log or `cat` a token, a key file, a password, an ID token, or a dump of the environment.
    Keep `no_log: true` on every Ansible task that holds one. The agent passes the key file's path to the
    tooling and never opens it. It never reads a file under the secrets directories
    ([Secrets](../how-it-works/secret-files.md)).

4. **A refusal arrives as a reason code.** The agent reads the code from its tooling and stops. It never
   retries a deny, and never tries another device, another identity or a person's login to get round it.
5. **Every command is recorded under the agent's [principal](../start/words-we-use.md)**
   ([what is recorded](#5-what-is-recorded)).
6. **A device that asks for a person's second factor stays human: the agent's subject has no grant on it**
   ([per_login_mfa_required devices](#per_login_mfa_required-devices-stay-human)).
7. **The agent never calls `Workload.tokens()` or prints its result:** `res.tokens` holds tokens.
8. **The agent never changes its own access or a device.** It never widens its own policy, grant or role.
   It never runs a command that prints the device's configuration unsanitized. It never touches a device's
   AAA configuration: that is a human's change ([Devices](../install/device/index.md)).

## How a refusal reaches the agent

A refusal is a deny with a reason code from [Reason codes](../reference/reason-codes.md). The agent reads it
from the tooling it already runs:

| Path | What the agent sees | Where the code is |
|---|---|---|
| `port49 ssh:` | `port49 ssh: <device>: <sentence> (<reason>)` on standard error | the last word of the line, in brackets |
| `port49 workload token:` | `port49 workload token: <device>: deny <reason>: <detail>` on standard error | in the line |
| The Python library | a `Denied` whose message is `port49: <device>: <sentence> (<reason>)` | `.reason` and `.code`; match on those, not on the message |
| The Ansible lookup | the failed task's error, `port49: <device>: <sentence> (<reason>)` | the message, by ansible-core version (below) |

The exit codes are in [Client exit codes and JSON](../reference/commands/port49.md#exit-codes-and-json).

- **A line starting `port49 ssh:` means the agent ran a person's path** (rule 1): stop, and tell a human.
- **On ansible-core 2.16 to 2.18 the code is in the warning.** Those versions censor the message of a failed
  `no_log` task and show only `censored`. The lookup also raises the same message as a `[WARNING]` line
  beside it, so read the code there. The warning can wrap over several lines, and the code is at its end.
  On 2.19 and later, the task's error holds it.
- **A second factor is `per_login_mfa_required`**, and the Python `MFARequired` message advises a person's
  [`port49 ssh <device>`](../reference/commands/port49.md#port49-ssh). **`port49 ssh` is a person's path (rule 1).
  An agent runs neither it nor [`port49 token`](../reference/commands/port49.md#port49-token).** It stops and asks a human
  ([below](#per_login_mfa_required-devices-stay-human)).

## `per_login_mfa_required` devices stay human

A device can require a proof at each login: a touch on a hardware key, or a fresh sign-in at the identity
provider ([Roles and grants](../install/second-factor-per-login.md#per_login_mfa)). Keep those devices for people.

- **A machine is exempt from the requirement by default.** A `per_login_mfa` level applies to a workload
  only when it says `applies_to_machines: true`. So a requirement alone does **not** keep an agent off the
  device. What keeps it off is that **no grant of the agent's subject reaches the device**. For the agent
  that is `deny no_grants_matched`, as the worked example shows.
- **With `applies_to_machines: true` an agent cannot meet it.** A workload proves only with
  `hardware_key_touch`, from a PKCS#11 key and a touch key on one token. An agent has nobody to touch it.
  The mint is `deny per_login_mfa_required`. A Kubernetes service account has no key to touch. A
  requirement the broker cannot verify is `deny per_login_mfa_unavailable`
  ([Reason codes](../reference/reason-codes.md)).

On either code the agent stops, names the device and the code, and asks a human.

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
([why](ai-agents-setup.md#stop-and-ask-a-human)).

### 3. The agent's own check

To see which rule answers one command, run [`port49 explain`](../reference/commands/port49.md#port49-explain) in the same place. Read the first line of the output:
`permit` or `deny`, then the reason code.

```sh title="In your policy repository"
port49 explain --policy policy.yaml --inventory inventory.yaml --subject agent_readonly \
  --device leaf1 --command "show version"
```

```text title="You should see"
permit permit_dominates
  subject     agent_readonly
  device      leaf1 (arista_eos)
  grants      dc_fabric [read_only]
  roles       read_only
  level       readonly; max_privilege none
  session     max_session_age 1h0m0s (the least of its roles')
  per_login_mfa none
  command     show version
  rule        show version (read_only) [3 3]
note: we haven't tested whether arista_eos asks port49 about commands typed in configuration mode, so the device may run such a command whatever this answer says
```

[`port49 explain`](../reference/commands/port49.md#port49-explain) is offline, prints no secret, and exits 0 for a permit or a deny.

### 4. Run a `show` command through the Ansible lookup

Run this play on the machine the agent runs on. It mints once, in a `set_fact` with `no_log: true`. Giving
all four of `broker`, [`broker_ca`](../reference/config/client.md#broker_ca), `cert` and `key` makes the lookup run [`port49 workload token`](../reference/commands/port49.md#port49-workload-token) instead of
using any person's agent. The certificate and key stay in files that only the agent can read. Never open
them.

```yaml title="play.yml"
- hosts: leaf1
  gather_facts: false
  pre_tasks:
    - name: mint this host's token
      ansible.builtin.set_fact:
        port49: "{{ lookup('port49.client.token', inventory_hostname, field='all',
                           broker='https://broker.example.com:8443', broker_ca='/etc/port49/ca.pem',
                           cert='/etc/port49/agent-cert.pem', key='/etc/port49/agent-key.pem') }}"
      no_log: true
  vars:
    ansible_connection: ansible.netcommon.network_cli
    ansible_network_os: arista.eos.eos
    ansible_user: "{{ port49.username | default(omit) }}"
    ansible_password: "{{ port49.login | default(omit) }}"
    ansible_look_for_keys: false
  tasks:
    - name: show version
      arista.eos.eos_command:
        commands: ["show version"]
      register: out
      no_log: true
    - name: the command's output, and only that
      ansible.builtin.debug:
        var: out.stdout_lines
```

The command task keeps `no_log: true` because it receives `ansible_password`. `register: out` keeps its
result, so the `debug` prints one key, the command's output, which holds no token.

- Never drop `no_log` from the mint or the command task to see output.
- Never `debug` `port49`, `out` or `ansible_password`.
- Keep `gather_facts: false`, the mint first, and `| default(omit)` as shown, for the reasons on
  [Ansible collection](ansible.md).

If the mint is refused, the play stops for that host. Report the line that holds the code, and stop. The
table above says where the code is on each ansible-core version.

**Always give all four of `broker`, `broker_ca`, `cert` and `key`.** Leave out any one, and the lookup
would use a person's agent instead of the agent's certificate. A Kubernetes service-account agent is a
human's setup ([Workloads](../install/workloads/index.md#kubernetes-service-accounts)).

### 4b. Or run it from Python

Run this on the machine the agent runs on. `port49.netmiko.connect` with `workload=` mints through
`port49 workload token` with the agent's certificate. It checks the device's host key under its inventory
name before the token is sent ([Python library](python.md)). It returns a Netmiko connection.

**The token reaches no return value except the connection itself**, and is in no exception or traceback.
Until `disconnect()`, the connection holds it as Netmiko's `password` and `secret`. Call `disconnect()`, or
use the connection as a context manager, when done. Never print, log or pickle the connection's attributes.

```python title="check_leaf1.py"
import port49
from port49.netmiko import connect

workload = port49.Workload(broker="https://broker.example.com:8443", broker_ca="/etc/port49/ca.pem",
                           cert="/etc/port49/agent-cert.pem", key="/etc/port49/agent-key.pem")
try:
    conn = connect("leaf1", workload=workload)
except port49.Port49Error as e:
    print(e.device, e.code)   # a code, never a token
    raise SystemExit(1)
try:
    print(conn.send_command("show version"))   # the command's output, and only that
finally:
    conn.disconnect()
```

### 5. What is recorded

Each command the device asks about is one `authorize_command` record in the
[Decision log](../reference/decision-log.md). Denied commands are recorded too. Each record holds:

- the agent's principal (`spiffe://example.com/agent/netops-readonly`, never a person's)
- the command, as `request.vector`
- the matching subject, as `policy.subject` (here `agent_readonly`)

A query on the principal returns the agent's commands and nothing else.

The steps that set all this up, in order, with the check after each, are in the
[setup runbook](ai-agents-setup.md).
