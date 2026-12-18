---
title: Platform sets
description: Pin a platform set in the policy and move the pin to a newer set as a reviewed change.
---

# Platform sets

The shipped adapters say what each platform's reply looks like, which commands it sends and how its privilege is
rendered. They come in numbered platform sets, and your policy pins one with `platform_set:`. A policy that pins none
renders with `1.0.0` on every later binary, so upgrading port49 never changes what a policy renders. `port49 platform list`
and `show` print the newest set unless you pass `--set` or the policy. Only `juniper_junos` differs between the sets.

| Set | What it adds |
|---|---|
| `1.0.0` | The first set. Junos is session-only and no level is rendered. |
| `1.1.0` | Junos renders your command rules into the session reply (`command_projection: junos_regex`): permission bits with their reach, carve-outs and the smallest bits a grant needs. |
| `1.2.0` | `rpc_entry_denies: ["junoscript **", "op **"]` on Junos: where a deny is the only guard beneath a sent bit, the reply adds them, closing the CLI's `xml-mode` and `op url` routes into a native RPC and that session's NETCONF. |
| `1.3.0` | `deny_reach_bits: [view-configuration]` on Junos: a reply may send that bit where the grant permits a carve-out of it, with the rest of its reach denied on the wire. Read only where `rpc_entry_denies` is kept. |

## What a policy with no platform set misses

A policy with no `platform_set:` uses `1.0.0`. Compared with the newest set, `1.3.0`:

| Platform | What `1.0.0` lacks |
|---|---|
| `arista_eos` | Nothing. The settings are the same. |
| `cisco_iosxe` | Nothing. The settings are the same. |
| `cisco_nxos` | Nothing. The settings are the same. |
| `juniper_junos` | Your `permit` and `deny` rules and the role's `privilege:` are not sent. What a user can run depends on the login class on the device and on any `attributes:` in the policy. |

A platform port49 ships no settings for gets the same generic ones in every set.

port49d and the broker print a notice at start and at each reload while the policy names no set. `check-config` and
`port49 policy test` print it too. It refuses nothing. To choose a set, follow [Move to a newer set](#move-to-a-newer-set).
With Junos devices, follow [Junos: from 1.0.0 to a newer set](#junos-from-1-0-0): in the wrong order, the change can
leave people unable to run commands on those devices.

## What was measured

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

Work on a copy of the policy: port49 loads a change to the live file within seconds. On a workstation that has the copy
and the inventory, run:

```sh
port49 platform upgrade --policy policy.yaml --inventory inventory.yaml --to 1.3.0
```

It prints what the move changes:

- each adapter key that differs, even on a platform your inventory lacks, and how many devices and subjects it reaches;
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

1. Run `port49 policy diff --old policy.yaml --new copy.yaml --inventory inventory.yaml`. It fails on the move until each
   gated key is acknowledged.
2. Add the [`acknowledge:`](policy-review.md#acknowledge) entries it asks for, each with a reason a reviewer can read.
3. Run `port49 policy diff` again and look for a pass.
4. Have the copy reviewed, then deploy it as the policy. Coming from `1.0.0` with Junos devices, follow the next section
   first.

### Junos: from 1.0.0 to a newer set {#junos-from-1-0-0}

This change sends command rules to devices that had none. Deploy the policy first, then change the devices. In the other
order, people who log in through port49 can run almost nothing until the policy arrives.

1. Work on a copy of the policy. port49 loads a change to the live file within seconds.
2. If a role or grant sets `local-user-name` or another login attribute for Junos, the new set refuses it. Replace it
   with `permit` and `deny` rules.
3. Run `port49 platform upgrade` on the copy with `--write`, then
   `port49 policy diff --old policy.yaml --new copy.yaml --inventory inventory.yaml`, and add the entries it asks for.
4. Check how long each reply is. Run `port49 policy test --policy copy.yaml --inventory inventory.yaml` and read the
   `projection` lines: each gives the size of what port49 sends that subject, such as `the reply is 263 bytes`. If it is
   over 255, follow [A reply over 255 bytes](#junos-reply-size) before you go on.
5. Make sure one person who will do the work has a role that permits everything, and that you have console access and a
   working local account. With `authentication-order tacplus` alone, the device takes the local account only while port49
   does not answer.
6. Deploy the policy. Open sessions keep what they had. New logins get the rules, but the device's own class can still
   allow more until step 7.
7. On one device, keep a session open, load the output of
   `port49 platform export --classes --config port49d.yaml juniper_junos`, and use `commit confirmed`. Log in as each kind
   of user, then `commit`. Then do the other devices.

#### A reply over 255 bytes {#junos-reply-size}

On Junos hardware, a reply over 255 bytes in total may lock the user out.

!!! warning "Unmeasured: a reply over 255 bytes on hardware"
    An operator has seen this lock-out on hardware in production. The lab has not measured hardware
    ([L78](../reference/lab-register.md#l78), open). It saw no lock-out on two virtual images.

It takes very little: a role with `permit: ["show **"]` and `deny: ["show configuration **"]` is 263 bytes on `1.3.0`. On
`1.0.0` port49 sends nothing for it.

- **Shorten the role.** Replace the deny with a short list of permits. `permit: ["show version", "show interfaces **",
  "show route **"]` is 109 bytes. Do not only remove the deny: that also permits what it denied.
- **If you can't,** try it before you deploy: the live policy reaches every device at once. Run a second port49d with the
  copy, point one hardware device at it, and log in there as that user, with another session open and the console at
  hand. If the login fails, don't deploy the copy.

A person who matches several subjects gets one reply made from all of them, which `policy test` does not add up. For them,
run `port49 explain` with `--principal`, `--device` and `--show-attributes`, and add up the attributes it prints.
