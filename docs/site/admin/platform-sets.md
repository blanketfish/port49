---
title: Platform sets
description: Pin a platform set in the policy and move the pin to a newer set as a reviewed change.
---

# Platform sets

A platform set is a numbered version of what port49 knows about each platform: what its reply looks like, which commands it
sends and how its privilege is written. Your policy pins one with `platform_set:`. This page shows how to move to a newer
set as a reviewed change. At the end the policy names a set, and you know what changed.

A policy that pins none uses `1.0.0` on every later binary, so upgrading port49 never changes what a policy renders.
[`port49 platform list`](../reference/commands.md#port49-platform-list) and `show` print the newest set unless you pass `--set` or the policy.

## Do you need to move?

A policy with no `platform_set:` misses these things, compared with the newest set, `1.4.0`:

| Platform | What `1.0.0` lacks |
|---|---|
| `arista_eos` | The stricter [`port49 devices check-config`](../reference/commands.md#port49-devices-check-config) of `1.4.0`. The replies are the same. |
| `cisco_iosxe` | The stricter `port49 devices check-config` of `1.4.0`. The replies are the same. |
| `cisco_nxos` | Nothing. The settings are the same. |
| `juniper_junos` | Your `permit` and `deny` rules and the role's `privilege:` are not sent. What a user can run depends on the login class on the device and on any `attributes:` in the policy. |

A platform port49 ships no settings for gets the same generic ones in every set.

port49d and the broker print a notice at start and at each reload while the policy names no set. `check-config` and
[`port49 policy test`](../reference/commands.md#port49-policy-test) print it too. It refuses nothing.

- **No Junos devices:** move when you like, with the steps below.
- **A new deployment with Junos:** put `platform_set: 1.4.0` in the policy from the start, before you add Junos devices.
- **Junos devices already in use:** don't edit the pin first. Follow [Moving Junos devices](platform-sets-junos.md). In the
  wrong order, the change can lock people out of those devices or give them more rights than before.

## What each set adds

| Set | What it adds |
|---|---|
| `1.0.0` | The first set. Junos is session-only and no level is rendered. |
| `1.1.0` | Junos renders your command rules into the session reply (`command_projection: junos_regex`): permission bits with their reach, carve-outs and the smallest bits a grant needs. |
| `1.2.0` | `rpc_entry_denies: ["junoscript **", "op **"]` on Junos. Where a deny is the only guard beneath a sent bit, the reply adds them. That closes the CLI's `xml-mode` and `op url` routes into a native RPC and that session's NETCONF. |
| `1.3.0` | `deny_reach_bits: [view-configuration]` on Junos. A reply may send that bit where the grant permits a carve-out of it, with the rest of its reach denied on the wire. Read only where `rpc_entry_denies` is kept. |
| `1.4.0` | A stricter `check-config` on `arista_eos` and `cisco_iosxe` (see below). |

Sets 1.1.0 to 1.3.0 change only `juniper_junos`. Set 1.4.0 changes what [`port49 devices check-config`](../reference/commands.md#port49-devices-check-config) reports for
`arista_eos` and `cisco_iosxe`:

- Both: it reports an enable list that holds `local`, `enable`, `line` or `none` anywhere in it. Set 1.3.0 read only a list
  that ended in `local` or `enable`. It also reports a login list that holds `none`.
- `arista_eos`: it also reports a console enable list that holds `none`. It reports one that holds `local` when the
  configuration sets no `enable password` or `enable secret`. With none, anyone who can log in on the console gets full
  access and is never asked for a password.
- `cisco_iosxe`: it also reports a router with no enable secret. With no enable list either, anyone who can log in on the
  console gets full control without a password. `enable password` also counts as set, but we only tested `enable secret`, so
  use that.

## Move to a newer set {#move-to-a-newer-set}

!!! warning "Do not edit [`platform_set`](../reference/config/policy.md#platform_set) by hand"
    A moved pin changes what the policy renders, so moving it is a reviewed change. Use the command below.

1. Upgrade every port49 binary first. A binary that doesn't have the new set can't load a policy pinned to it.
2. Work on a copy of the policy, because port49 loads a change to the live file within seconds. On a workstation that has
   the copy and the inventory, run:

    Command reference: [`port49 platform upgrade`](../reference/commands.md#port49-platform-upgrade).

    ```sh title="In your policy repository"
    port49 platform upgrade --policy policy.yaml --inventory inventory.yaml --to 1.4.0
    ```

3. Read what the move changes. The command writes nothing unless you add `--write`, which rewrites the pin and nothing else.
4. Run [`port49 policy diff --old policy.yaml --new copy.yaml --inventory inventory.yaml`](../reference/commands.md#port49-policy-diff). It fails on the move until each
   gated key is acknowledged.
5. Add the [`acknowledge:`](policy-review.md#acknowledge) entries it asks for, each with a reason a reviewer can read.
6. Run `port49 policy diff` again and look for a pass.
7. Have the copy reviewed, then deploy it as the policy.

### What the command prints

- each adapter key that differs, even on a platform your inventory lacks, and how many devices and subjects it reaches;
- the `acknowledge:` entry each key marked `gated` needs;
- how many devices of each platform the inventory has, when something needs no entry because no device has the platform;
- each key a `platforms:` block keeps its own value for;
- what the move would quarantine, or turn into a reply that refuses (a projection refusal).

Moving to `1.4.0` asks you to acknowledge `config_checks` of `arista_eos` and of `cisco_iosxe`, each only if you have such
devices. It changes what `check-config` reports, and no reply.

For a policy pinned to `1.1.0` with one Junos device, moved to `1.3.0` to keep the example short:

```text title="You should see"
platform_set 1.1.0 -> 1.3.0
  platforms.juniper_junos.rpc_entry_denies
    null -> ["junoscript **","op **"]
    affects 1 devices, 0 subjects
    gated: add {platform: juniper_junos, field: rpc_entry_denies, sha256: <sha256>, reason: "..."} under acknowledge:
  platforms.juniper_junos.deny_reach_bits
    null -> ["view-configuration"]
    affects 1 devices, 0 subjects
    gated: add {platform: juniper_junos, field: deny_reach_bits, sha256: <sha256>, reason: "..."} under acknowledge:
  port49 policy diff fails on the move until every gated entry above is under acknowledge: (spec §12); it also shows the replies the move changes
```

The `<sha256>` placeholders stand for the 64-character digests the tool prints.

### When you are asked for an entry

A platform that no device in the inventory has needs no entry when you move to a newer set. So use the inventory that
port49d has now: an old file can lack devices that are really there. If your port49d have different inventories, run both
commands once with each. You are still asked:

- if the policy has a `platforms:` block for that platform, in the old or the new version;
- if the inventory has no devices at all;
- if you move back to an older set, also for platforms you don't have. `policy diff` prints the entries ready to paste.

Before you add the first device of a platform, read [its page](devices/index.md) and run [`port49 devices check-config`](../reference/commands.md#port49-devices-check-config) on the
device's configuration.

??? info "How we tested this"
    The [Junos page](devices/juniper-junos.md) lists the two images these were measured on and links each note.
    [Moving Junos devices](platform-sets-junos.md) to `1.4.0` and back was measured on the same two, the steps in the right
    and in the wrong order ([L101](../reference/lab-register.md#l101), closed). There, on `1.0.0`, someone whose role denies
    `show snmp **` could run `show snmp statistics`.

    Under set 1.2.0's reply, REST, the XML API (`xnm-clear-text`, `xnm-ssl`) and `outbound-ssh` were closed. A user with the
    measured bits (`view`, `view-configuration`, `clear`, `network`, `trace`) could not read `/config` over `scp`, `sftp` or
    `ftp`, with or without the deny ([L59](../reference/lab-register.md#l59), closed). A readonly can still write a file
    with `| save` or the pager's `s`.

    `port49 devices check-config` passes `rest`, `xnm-clear-text`, `xnm-ssl` and `outbound-ssh` under set 1.2.0 or later. It
    still reports `xnm-ssh`, `web-management` and `extension-service`, which are unmeasured. On vSRX the REST result comes
    from one clean run, because `web-api` restarted during the other REST requests.

    This holds on the two images measured. What these replies do on a Junos release or hardware family the lab didn't run
    is unknown. Test a policy on the device before you rely on it there.

## Moved sections

- <a id="junos-from-1-0-0"></a><a id="move-junos"></a><a id="junos-classes-first"></a><a id="junos-go-back"></a>Moving Junos devices that are in use: [Moving Junos devices](platform-sets-junos.md)
- <a id="junos-reply-size"></a>A reply over 255 bytes: [A Junos reply over 255 bytes](platform-sets-junos-reply-size.md)
