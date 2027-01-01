---
title: Rules for an agent at a device
description: What an AI agent that runs commands on network devices may never do, and what it reads when port49 refuses it.
---

# Rules for an agent at a device

This page is for the agent. The person who sets the agent up starts at [Let an AI agent run commands](../use/ai-agents.md).

In short: use only your own certificate, through the Ansible lookup or `port49.netmiko.connect` with a `Workload`. Never let a token
into your context. On any refusal, stop, report the device and the code, and ask a person.

## The rules

1. **The agent never holds a person's login.** It does not run [`port49 login`](../reference/commands/port49.md#port49-login), and it is never started from
   a person's shell with that person's agent running: its commands would be recorded under the person.
2. **The agent has a subject of its own, with the narrowest roles.** The subject names the agent's one
   identity: a workload certificate (`spiffe://<trust domain>/<path>`), a Kubernetes service account
   (`system:serviceaccount:<namespace>:<name>`) or a workload OIDC client (`app:<client_id>`). Give it a
   read-only role first, and widen it only when a human decides to ([Script and service identities](../install/script-identities.md),
   [How to write a policy](../operate/policy/roles-scopes-grants.md#workload_group)).

3. **The tooling [mints](../reference/glossary.md) and presents the token. The token never enters the
   agent's context.** Use one of these two, each of which hands the token to the connection and nowhere
   else:

    - the Ansible lookup, which reads the token from the `port49` command
    - the Python library's `port49.netmiko.connect` with a `port49.Workload`, which mints with the
      agent's own certificate ([from Python](#or-run-it-from-python))

    Never use `port49.Agent`, and never call `connect` without `workload=`: both use a person's session.

    Never run [`port49 token`](../reference/commands/port49.md#port49-token), [`port49 workload token`](../reference/commands/port49.md#port49-workload-token) or [`port49 ssh`](../reference/commands/port49.md#port49-ssh) in a shell. Each uses a person's
    login or prints the token on standard output, which is the transcript.

    Never print, log or `cat` a token, a key file, a password, an ID token, or a dump of the environment.
    Keep `no_log: true` on every Ansible task that holds one. The agent passes the key file's path to the
    tooling and never opens it. It never reads a file under the secrets directories
    ([Secrets](../install/secret-managers.md#how-port49-reads-secret-files)).

4. **A refusal arrives as a reason code.** The agent reads the code from its tooling and stops. It never
   retries a deny, and never tries another device, another identity or a person's login to get round it.
5. **Every command is recorded under the agent's [principal](../reference/glossary.md)**
   ([what is recorded](../use/ai-agents.md#3-what-is-recorded)).
6. **A device that asks for a person's second factor stays human: the agent's subject has no grant on it**
   ([per_login_mfa_required devices](#per_login_mfa_required-devices-stay-human)).
7. **The agent never calls `Workload.tokens()` or prints its result:** `res.tokens` holds tokens.
8. **The agent never changes its own access or a device.** It never widens its own policy, grant or role.
   It never runs a command that prints the device's configuration unsanitized. It never touches a device's
   AAA configuration: that is a human's change ([Before you change a device](../install/device/index.md)).
9. **The agent connects over SSH only:** Ansible `network_cli`, or Netmiko through `port49.netmiko.connect`. Never eAPI, `httpapi` or
   NETCONF ([why](#what-protects-the-configuration)). If a play or a script would use another transport, stop and ask a human.

## How a refusal reaches the agent

A refusal is a deny with a reason code from [Reason codes](../reference/reason-codes.md). The agent reads it
from the tooling it already runs:

| Path | What the agent sees | Where the code is |
|---|---|---|
| `port49 ssh:` | `port49 ssh: <device>: <sentence> (<reason>)` on standard error | the last word of the line, in brackets |
| `port49 workload token:` | `port49 workload token: <device>: deny <reason>: <detail>` on standard error | in the line |
| The Python library | a `Denied` whose message is `port49: <device>: <sentence> (<reason>)` | `.reason` and `.code`; match on those, not on the message |
| The Ansible lookup | the failed task's error, `port49: <device>: <sentence> (<reason>)` | the message, by ansible-core version (below) |

The exit codes are in [Client commands](../reference/commands/port49.md#exit-codes-and-json).

- **A line starting `port49 ssh:` means the agent ran a person's path** (rule 1): stop, and tell a human.
- **On ansible-core 2.16 to 2.18 the code is in the warning.** Those versions censor the message of a failed
  `no_log` task and show only `censored`. The lookup also raises the same message as a `[WARNING]` line
  beside it, so read the code there. The warning can wrap over several lines, and the code is at its end.
  On 2.19 and later, the task's error holds it.
- **A second factor is `per_login_mfa_required`**, and the Python `MFARequired` message advises a person's
  [`port49 ssh <device>`](../reference/commands/port49.md#port49-ssh). **`port49 ssh` is a person's path (rule 1).
  An agent runs neither it nor [`port49 token`](../reference/commands/port49.md#port49-token).** It stops and asks a human
  ([below](#per_login_mfa_required-devices-stay-human)).

### What each refusal says

The first column is the sentence, and the second is the code to report. The advice in the sentences is for a person. An agent doesn't
follow it: it reports the line and stops.

--8<-- "docs/site/_snippets/refusals.md"

The codes of errors that aren't refusals, such as an unreachable broker, are on
[Client and Python library: every case](client.md#errors). Of those, an agent may run its command again later only for
`broker_unavailable`, `revocation_running` and `connection_changed`, and it says so to the person: a workload run may already have
minted.

## `per_login_mfa_required` devices stay human

A device can require a proof at each login: a touch on a hardware key, or a fresh sign-in at the identity
provider ([Second factor per login](../install/second-factor-per-login.md#per_login_mfa)). Keep those devices for people.

- **A workload is exempt from the requirement by default.** A `per_login_mfa` level applies to a workload
  only when it says `applies_to_workloads: true`. So a requirement alone does **not** keep an agent off the
  device. What keeps it off is that **no grant of the agent's subject reaches the device**. For the agent
  that is `deny no_grants_matched`, as the worked example shows.
- **With `applies_to_workloads: true` an agent cannot meet it.** A workload proves only with
  `hardware_key_touch`, from a PKCS#11 key and a touch key on one token. An agent has nobody to touch it.
  The mint is `deny per_login_mfa_required`. A Kubernetes service account has no key to touch. A
  requirement the broker cannot verify is `deny per_login_mfa_unavailable`
  ([Reason codes](../reference/reason-codes.md)).

On either code the agent stops, names the device and the code, and asks a human.

## What protects the device's configuration {#what-protects-the-configuration}

A `show` that prints the configuration puts the device's AAA lines and its local users' secrets into the agent's context. The role in
the example stops that twice:

- **The permits name each command.** This is what protects the agent on every transport.
- **The denies name the commands that print the configuration.** They still hold over SSH if someone widens the permit to `show **`. The
  answer is then `deny no_permit_dominates_deny`. An interactive SSH session on `arista_eos` sends a command with its words spelled out,
  so `sh run` reaches port49 as `show running-config`
  ([measured](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L21-arista_eos.md)).

We haven't tested whether EOS spells a command out over eAPI or NETCONF. Over a transport that sends `show run` as typed, a deny of the
full words may not match, and a role widened to `show **` would permit it.

EOS ships no policy class for configuration views, so the denies name the commands. Before a human grants another platform, the role
needs that platform's equivalents, from its [device page](../install/device/index.md).

## Run a command

The examples use the policy from [Let an AI agent run commands](../use/ai-agents.md#the-worked-example-one-read-only-agent): one agent,
`netops-readonly`, that may run three commands on `leaf1` and nothing on `core1`.

### Check one command first

To see which rule answers one command, run [`port49 explain`](../reference/commands/port49.md#port49-explain) in the same place. Read the first line of the output:
`permit` or `deny`, then the reason code.

```sh title="On your computer, in your policy folder"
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

### Run a `show` command through the Ansible lookup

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
- Keep `gather_facts: false`, the mint first, and `| default(omit)` as shown
  ([why](../use/ansible.md#keep-these-lines-as-they-are)).

If the mint is refused, the play stops for that host. Report the line that holds the code, and stop. The
table above says where the code is on each ansible-core version.

**Always give all four of `broker`, `broker_ca`, `cert` and `key`.** Leave out any one, and the lookup
would use a person's agent instead of the agent's certificate. A Kubernetes service-account agent is a
human's setup ([Script and service identities](../install/script-identities.md#kubernetes-service-accounts)).

### Or run it from Python

Run this on the machine the agent runs on. `port49.netmiko.connect` with `workload=` mints through
`port49 workload token` with the agent's certificate. It checks the device's host key under its inventory
name before the token is sent ([Python library](../use/python.md)). It returns a Netmiko connection.

**The token reaches no return value except the connection itself**, and is in no exception or traceback.
As long as the connection object exists, it holds the token as Netmiko's `password` and `secret`, also after
`disconnect()`: Netmiko logs in again with it. Call `disconnect()`, or use the connection as a context manager, when
done, and don't keep the object. Never print, log or pickle the connection's attributes.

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
