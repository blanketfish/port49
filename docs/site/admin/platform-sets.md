---
title: Platform sets
description: Pin a platform set in the policy and move the pin to a newer set as a reviewed change.
---

# Platform sets

The shipped adapters say what each platform's reply looks like, which commands it sends and how its privilege is
rendered. They come in numbered platform sets, and your policy pins one with `platform_set:`. A policy that pins none
renders with `1.0.0` on every later binary, so upgrading port49 never changes what a policy renders. `port49 platform list`
and `show` print the newest set unless you pass `--set` or the policy. Sets 1.1.0 to 1.3.0 change only `juniper_junos`; set 1.4.0 changes what `port49 devices check-config` reports for `arista_eos` and `cisco_iosxe`.

| Set | What it adds |
|---|---|
| `1.0.0` | The first set. Junos is session-only and no level is rendered. |
| `1.1.0` | Junos renders your command rules into the session reply (`command_projection: junos_regex`): permission bits with their reach, carve-outs and the smallest bits a grant needs. |
| `1.2.0` | `rpc_entry_denies: ["junoscript **", "op **"]` on Junos: where a deny is the only guard beneath a sent bit, the reply adds them, closing the CLI's `xml-mode` and `op url` routes into a native RPC and that session's NETCONF. |
| `1.3.0` | `deny_reach_bits: [view-configuration]` on Junos: a reply may send that bit where the grant permits a carve-out of it, with the rest of its reach denied on the wire. Read only where `rpc_entry_denies` is kept. |
| `1.4.0` | `check-config` on `arista_eos` and `cisco_iosxe` reports an enable list that holds `local`, `enable`, `line` or `none` anywhere in it, where 1.3.0 read only a list that ended in `local` or `enable`, and a login list that holds `none`. On `arista_eos` it also reports a console enable list that holds `none`, and one that holds `local` when the configuration sets no `enable password` or `enable secret`: with none, anyone who can log in on the console gets full access and is never asked for a password. On `cisco_iosxe` it also reports a router with no enable secret: with no enable list either, anyone who can log in on the console gets full control without a password. `enable password` also counts as set. The lab measured only `enable secret`, so use that. |

The [Junos page](devices/juniper-junos.md) lists the two images these were measured on and links each note.

!!! note "Measured"
    Under set 1.2.0's reply, REST, the XML API (`xnm-clear-text`, `xnm-ssl`) and `outbound-ssh` were closed. A user
    with the measured bits (`view`, `view-configuration`, `clear`, `network`, `trace`) could not read `/config` over
    `scp`, `sftp` or `ftp`, with or without the deny ([L59](../reference/lab-register.md#l59), closed). A readonly can still
    write a file with `| save` or the pager's `s`. `port49 devices check-config` passes `rest`, `xnm-clear-text`,
    `xnm-ssl` and `outbound-ssh` under set 1.2.0 or later, and still reports `xnm-ssh`, `web-management` and
    `extension-service`, which are unmeasured. On vSRX the REST result comes from
    one clean run, because `web-api` restarted during the other REST requests. This holds on the two images measured; what these replies do on a Junos
    release or hardware family the lab did not run is unknown. Test a policy on the device before you rely on it there.

## Move to a newer set

!!! warning "Do not edit `platform_set` by hand"
    A moved pin changes what the policy renders, so moving it is a reviewed change. Use the command below.

Upgrade every port49 binary before you move the pin: a binary that does not have the new set cannot load a policy pinned to it.

On a workstation that has the policy and the inventory, run:

```sh
port49 platform upgrade --policy policy.yaml --inventory inventory.yaml --to 1.3.0
```

It prints what the move changes:

- each adapter key that differs on a platform your inventory has, and how many devices and subjects it reaches;
- the `acknowledge:` entry each gated key needs;
- each key a `platforms:` block keeps its own value for;
- what the move would quarantine, or turn into a reply that refuses (a projection refusal).

For a policy pinned to `1.1.0` with one Junos device:

```text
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

The `<sha256>` placeholders stand for the 64-character digests the tool prints. The command writes nothing unless you
add `--write`, which rewrites the pin and nothing else. Then:

1. Commit the policy.
2. Run `port49 policy diff`. It fails on the move until each gated key is acknowledged.
3. Add the [`acknowledge:`](policy-review.md#acknowledge) entries it asks for, each with a reason a reviewer can read.
4. Run `port49 policy diff` again and look for a pass.
