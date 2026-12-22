---
title: Explain a decision and replay a log
description: Ask port49 what it would decide for one subject, device and command, and re-run the decisions in a log against the policy.
---

# Explain a decision and replay a log

Use this page to find out why port49 decided something, or to check that a new build still decides as an old one did. At the
end you have read one decision's reason, or one log's agree-and-diverge count. Both run on your workstation, with the policy
and inventory files.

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
