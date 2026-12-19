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

## What a policy with no platform set misses

A policy with no `platform_set:` uses `1.0.0`. Compared with the newest set, `1.4.0`:

| Platform | What `1.0.0` lacks |
|---|---|
| `arista_eos` | The stricter `port49 devices check-config` of `1.4.0`. The replies are the same. |
| `cisco_iosxe` | The stricter `port49 devices check-config` of `1.4.0`. The replies are the same. |
| `cisco_nxos` | Nothing. The settings are the same. |
| `juniper_junos` | Your `permit` and `deny` rules and the role's `privilege:` are not sent. What a user can run depends on the login class on the device and on any `attributes:` in the policy. |

A platform port49 ships no settings for gets the same generic ones in every set.

port49d and the broker print a notice at start and at each reload while the policy names no set. `check-config` and
`port49 policy test` print it too. It refuses nothing. To choose a set, follow [Move to a newer set](#move-to-a-newer-set).
With Junos devices, read [Junos and the platform set](#junos-from-1-0-0) first: in the wrong order, the change can lock
people out of those devices or give them more rights than before.

## What was measured

The [Junos page](devices/juniper-junos.md) lists the two images these were measured on and links each note.
[Moving Junos devices](#move-junos) to `1.4.0` and back was measured on the same two, the steps in the right and in the
wrong order ([L101](../reference/lab-register.md#l101), closed). There, on `1.0.0`, someone whose role denies `show snmp **`
could run `show snmp statistics`.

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

Junos devices already in use on `1.0.0`, or on a policy that names no set? Read
[Junos and the platform set](#junos-from-1-0-0) instead.

Upgrade every port49 binary before you move the pin: a binary that does not have the new set cannot load a policy pinned to it.

Work on a copy of the policy: port49 loads a change to the live file within seconds. On a workstation that has the copy
and the inventory, run:

```sh
port49 platform upgrade --policy policy.yaml --inventory inventory.yaml --to 1.4.0
```

It prints what the move changes:

- each adapter key that differs, even on a platform your inventory lacks, and how many devices and subjects it reaches;
- the `acknowledge:` entry each key marked `gated` needs;
- how many devices of each platform the inventory has, when something needs no entry because no device has the platform;
- each key a `platforms:` block keeps its own value for;
- what the move would quarantine, or turn into a reply that refuses (a projection refusal).

Moving to `1.4.0` asks you to acknowledge `config_checks` of `arista_eos` and of `cisco_iosxe`, each only if you have such
devices. It changes what `check-config` reports, and no reply.

A platform that no device in the inventory has needs no entry when you move to a newer set. So use the inventory that port49d
has now: an old file can lack devices that are really there. If your port49d have different inventories, run both commands
once with each. You are still asked

- if the policy has a `platforms:` block for that platform, in the old or the new version;
- if the inventory has no devices at all;
- if you move back to an older set, also for platforms you don't have. `policy diff` prints the entries ready to paste.

Before you add the first device of a platform, read [its page](devices/index.md) and run `port49 devices check-config` on
the device's configuration.

For a policy pinned to `1.1.0` with one Junos device, moved to `1.3.0` to keep the example short:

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
4. Have the copy reviewed, then deploy it as the policy.

## Junos and the platform set {#junos-from-1-0-0}

- **A new deployment:** put `platform_set: 1.4.0` in the policy from the start, before you add Junos devices.
- **Junos devices already in use, on a policy that names no set or names `1.0.0`:** [move them](#move-junos) with the
  login classes first and the policy second.

### Move Junos devices that are in use {#move-junos}

- **Do you need this?** Only if port49 handles logins on your Junos devices and your policy names no `platform_set`, or
  `1.0.0`. Nothing breaks if you stay there. But port49 sends Junos none of your rules, so a `deny` in a role does nothing.
  What people can do depends on the login class on the device and on any `attributes:` in the policy. `port49 policy test`
  reports them as `unenforced_rules`. port49d and the broker warn of each role whose `deny` does nothing, at a start and
  at each reload. On the newer sets your rules count.
- **The order: first the login classes on every device, then the policy.** The other way round, a person who could only
  read may be able to open configuration mode. [Why](#junos-classes-first).
- **The way back: first the old policy, then the old classes.** Keep the old policy file. Each device still has its old
  classes under `rollback`, until later commits push them out. [The steps](#junos-go-back).

All Junos devices on one policy move together. We tested the steps on virtual Junos devices, not on hardware.

!!! warning "Between steps 5 and 6, some people can do nothing"
    From the moment a device has the new classes until the new policy is in force, people without a `local-user-name`
    can still log in there, but every command is refused. With many devices, this lasts from the first device's commit
    to the policy. So prepare every device first (step 4), and then do steps 5 and 6 in one go, at an announced time.
    Pause backup jobs such as Oxidized for that time: their commands are refused too.

#### What happens to people during the move

- Open sessions keep the rights they had at login. Someone who gets fewer rights on the newer set keeps the old ones
  until they log out. On a device with `authorization-time-interval` this may differ, because Junos asks port49 again.
- People whose grant sets `local-user-name` keep working as before until step 6.
- People whose role is limited, such as `show **` alone, have no NETCONF on the newer set. `port49 policy test` names them.
- An [Oxidized](workloads-oxidized.md) backup no longer has the two lines for the TACACS+ keys, so the first new backup
  shows them as removed. They are still on the device. The keys were never in the backup: before, Junos showed
  `/* SECRET-DATA */` in their place. Keep them somewhere else, because a device you restore needs them.

#### Before you start

- Try the steps first with one device of your own, apart from the live system, with its own broker and store.
- Read what each role permits. On `1.0.0` the class on the device was the limit, so nobody may have noticed that a role
  permits everything.
- On each device, keep a session open that may change the configuration, and don't close it until you're done.
  [Break-glass](../concepts/index.md#glossary) won't help while port49 is running: with `authentication-order tacplus`
  alone, Junos refuses the local account as long as it reaches port49.
- Leave the old template users, such as `netops`, on the devices until the end.

#### The steps

1. **Write the new policy as a copy.** On a workstation, set `platform_set: 1.4.0` in `copy.yaml` and take the Junos
   attributes out: `local-user-name`, `user-permissions`, `allow-commands` and `deny-commands`. port49 refuses the copy
   while one is left, and names the first it finds.
2. **See what changes for whom.** On the workstation:

    ```sh
    port49 policy diff --old policy.yaml --new copy.yaml --inventory inventory.yaml
    ```

    Each `RAISES:` line shows a person's old reply and the new one. Where the old reply is `[]`, the class of the device's
    `remote` user was the limit until now. If a line is right, add the test it prints. For each `ADAPTER:` line, add the
    [`acknowledge:`](policy-review.md#acknowledge) entry. Run it again until it passes.

    Then look at the size of the replies, which the diff doesn't show:

    ```sh
    port49 policy test --policy copy.yaml --inventory inventory.yaml
    ```

    If it reports a reply over 255 bytes, [shorten that role first](#junos-reply-size): on Junos hardware, that person may
    be locked out. When the diff passes and no reply is too long, have the copy reviewed.
3. **Print the classes.** On the workstation, with your `port49d.yaml`:

    ```sh
    port49 platform export --classes --config port49d.yaml --policy copy.yaml --inventory inventory.yaml juniper_junos
    ```

    It prints `set` and `delete` lines for the class `p49-remote`, the user `remote` and `strict-authorization`. Copy only
    these lines. The explanation printed with them is for you, not for the device.
4. **Try the classes on every Junos device without committing.** In the session you kept open, type `configure exclusive`
   and `load set terminal`, paste the lines and end with Ctrl-D. `commit check` must say `configuration check succeeds`.
   Then type `rollback 0` and `exit`, so that nobody commits the lines by accident. Nothing has changed for anyone yet.
5. **Commit on all devices, shortly after each other.** Load the same lines again and type `commit confirmed 10`. Within the
   10 minutes, log in to that device from another window as someone with a `local-user-name` and run a command. If it works,
   type `commit`. If you don't, Junos puts the old configuration back.

    If nobody has a `local-user-name`, log in as anyone. The login must work, and every command is refused until step 6.
    Then type `commit` in the session you kept open.

    A tool such as Ansible can do steps 4 and 5 on many devices at once, if its account has a `local-user-name` with full
    rights: without one, it can't log in again to confirm the commit.
6. **Deploy the copy** to every broker and every port49d as soon as the last device is committed.
7. **Check.** Run `port49 token` again, because a token made before the change may be refused. Log in as someone with full
   access and as someone with a limited role. Try a command each may run and one the second may not.
8. **Tidy up** after a few days: remove the old template users from the devices, but keep the user `remote`. Without it,
   the device ends every new login of a port49 user, and its log says `User remote is authenticated successfully but no
   logical login-id configured`.

#### Why the classes go first {#junos-classes-first}

The new replies no longer name a template user, so everybody lands in the class of `remote`, and Junos adds port49's
rights to that class. Loading the classes first makes it a class without rights.

If the policy comes first and `remote` has a broad class, only the deny rules in the reply hold people back. They are
made for `p49-remote`, so they don't cover everything a broader class allows. In a test with `remote` in `super-user`:

- Someone whose role permits `show **` and denies `show snmp **`, and whose old template user had a smaller class, could
  open configuration mode. Before, they could only read.
- Someone with a read-only role that permits `**` could do everything.

If the device has no user `remote`, every new login of a port49 user ends at once.

#### Go back {#junos-go-back}

Put the old policy back first, and then the old classes on all devices, shortly after each other. Until a device has its
old classes, people without a `local-user-name` can do nothing there in a new login. If you removed the old template
users, put those back before the policy.

1. Deploy the old policy to every broker and every port49d.
2. On each device, type `show system rollback compare 2 0`. If nothing was committed since the move, `rollback 2` has the old
   classes, shown in lines that start with `-`. `rollback 1` is the same as now, because the move took two commits. If
   something was committed since, look for a higher number.
   In configuration mode, load it with `rollback 2`, read `show | compare`, and commit. This also takes back every other
   change made since.

### A reply over 255 bytes {#junos-reply-size}

On Junos hardware, a login reply over 255 bytes may lock the user out. `port49 policy test` prints the size of each reply
to a device that gets its rules at login, such as `the reply is 272 bytes`, and warns over 255.

!!! warning "Unmeasured: a reply over 255 bytes on hardware"
    The limit comes from a production report on Junos hardware, and it isn't known which total counts. port49 counts the
    whole body of the reply: 6 bytes, 1 for each attribute, and the attributes. The lab has not measured hardware
    ([L78](../reference/lab-register.md#l78), open). It saw no lock-out on two virtual images.

It takes very little: a role with `permit: ["show **"]` and `deny: ["show configuration **"]` is 272 bytes on `1.3.0`. On
`1.0.0` port49 sends nothing for it.

- **Shorten the role.** Replace the deny with a short list of permits. `permit: ["show version", "show interfaces **",
  "show route **"]` is 118 bytes. Do not only remove the deny: that also permits what it denied.
- **If you can't,** try it apart from the live system, with its own broker and store, and one hardware device. Log in as
  that user with another session open and the console at hand. If the login fails, don't deploy that policy. A second
  port49d on the live store proves nothing, because the live broker decides what is sent.

`the reply is at least` means that a name is sent which `policy test` can't know, such as the user name of someone in a
directory group. Add its length yourself.

If your `port49d.yaml` lists `juniper_junos` or a Junos platform of your own under
[`session.ceiling_warning_platforms`](../reference/config/port49d.md#session-ceiling_warning_platforms), port49 adds a
warning of up to 52 bytes in a login shortly before the session ends. **Run `policy test` with `--config port49d.yaml`**,
and it counts the warning too. Junos didn't show that warning in our tests, so you lose nothing if you take Junos off that
list.

Someone who matches several subjects gets one reply made from all of them, and `policy test` can't add it up. To see its
size, work on a scratch copy of the policy. Add one made-up subject with an `identity:` and a `username:` as long as that
person's, copy every grant of those subjects to it, and run `policy test`. Don't deploy that copy.
