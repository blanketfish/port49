---
title: Move Junos devices to a newer set
description: Move Junos devices that are already in use from platform set 1.0.0 to a newer one, in the order that keeps people logged in.
---

# Move Junos devices to a newer set {#junos-from-1-0-0}

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

This page moves Junos devices that port49 already handles from platform set `1.0.0` to the newest. At the end your `permit` and `deny` rules reach the devices, and nobody lost access. For
everyone else, see [Move to a newer platform set](../operate/policy/platform-sets.md).

!!! warning "The order matters"
    **First the login classes on every device, then the policy.** The other way round, a person who could only read may be
    able to open configuration mode ([why](#junos-classes-first)). **The way back is the reverse:** first the old policy,
    then the old classes ([the steps](#junos-go-back)).

## Do you need this? {#move-junos}

Only if port49 handles logins on your Junos devices and your policy says [`platform_set: 1.0.0`](../reference/config/policy.md#platform_set). Nothing breaks if
you stay there. But port49 sends Junos none of your rules, so a `deny` in a role does nothing. What people can do depends on
the login class on the device and on any `attributes:` in the policy.

[`port49 policy test`](../reference/commands/port49.md#port49-policy-test) reports them as `unenforced_rules`. port49d and the broker warn of each role whose `deny` does nothing,
at a start and at each reload. On the newer sets your rules count.

A policy that names no set is refused. If yours names none, write `platform_set: 1.0.0` first: that changes nothing on the devices. Then follow this page.
Don't write a newer set to get past the refusal.

All Junos devices on one policy move together. We tested the steps on virtual Junos devices, not on hardware.

## Before you start

- Try the steps first with one device of your own, apart from the live system, with its own broker and store.
- Read what each role permits. On `1.0.0` the class on the device was the limit, so nobody may have noticed that a role
  permits everything.
- On each device, keep a session open that may change the configuration, and don't close it until you're done.
  [Break-glass](../reference/glossary.md) won't help while port49 is running: with `authentication-order tacplus`
  alone, Junos refuses the local account as long as it reaches port49.
- Leave the old template users, such as `netops`, on the devices until the end.

!!! warning "Between steps 5 and 6, some people can do nothing"
    From the moment a device has the new classes until the new policy is in force, people without a `local-user-name` can
    still log in there, but every command is refused. With many devices, this lasts from the first device's commit to the
    policy.

    So prepare every device first (step 4), and then do steps 5 and 6 in one go, at an announced time. Pause backup jobs such
    as Oxidized for that time: their commands are refused too.

## The steps

1. **Write the new policy as a copy.** On your computer, set `platform_set: 1.4.0` in `copy.yaml` and take the Junos
   attributes out: `local-user-name`, `user-permissions`, `allow-commands` and `deny-commands`. port49 refuses the copy while
   one is left, and names the first it finds.
2. **See what changes for whom.** On your computer:

    Command reference: [`port49 policy diff`](../reference/commands/port49.md#port49-policy-diff).

    ```sh title="On your computer, in your policy folder"
    port49 policy diff --old policy.yaml --new copy.yaml --inventory inventory.yaml
    ```

    Each `RAISES:` line shows a person's old reply and the new one. Where the old reply is `[]`, the class of the device's
    `remote` user was the limit until now. If a line is right, add the test it prints. For each `ADAPTER:` line, add the
    [`acknowledge:`](../operate/policy/test-and-review.md#acknowledge) entry. Run it again until it passes.

    Then look at the size of the replies, which the diff doesn't show:

    Command reference: [`port49 policy test`](../reference/commands/port49.md#port49-policy-test).

    ```sh title="On your computer, in your policy folder"
    port49 policy test --policy copy.yaml --inventory inventory.yaml --config port49d.yaml
    ```

    `port49d.yaml` is a copy of the file port49d reads (`/etc/port49/port49d.yaml` with systemd).

    If it reports a reply over 255 bytes, [shorten that role first](../install/device/juniper-junos.md#junos-reply-size). On Junos hardware,
    that person may be locked out. When the diff passes and no reply is too long, have the copy reviewed.

3. **Print the classes.** On your computer, with your `port49d.yaml`:

    Command reference: [`port49 platform export`](../reference/commands/port49.md#port49-platform-export).

    ```sh title="On your computer"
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
    rights. Without one, it can't log in again to confirm the commit.

6. **Deploy the copy** to every broker and every port49d as soon as the last device is committed.
7. **Check.** Run [`port49 token`](../reference/commands/port49.md#port49-token) again, because a token made before the change may be refused. Log in as someone with full
   access and as someone with a limited role. Try a command each may run and one the second may not.
8. **Tidy up** after a few days. Remove the old template users from the devices, but keep the user `remote`. Without it, the
   device ends every new login of a port49 user, and its log says `User remote is authenticated successfully but no logical
   login-id configured`.

## What happens to people during the move

- Open sessions keep the rights they had at login. Someone who gets fewer rights on the newer set keeps the old ones until
  they log out. On a device with `authorization-time-interval` this may differ, because Junos asks port49 again.
- People whose grant sets `local-user-name` keep working as before until step 6.
- People whose role is limited, such as `show **` alone, have no NETCONF on the newer set. [`port49 policy test`](../reference/commands/port49.md#port49-policy-test) names them.
- An [Oxidized](../install/script-identities.md#step-ca) backup no longer has the two lines for the TACACS+ keys, so the first new backup shows
  them as removed. They are still on the device. The keys were never in the backup: before, Junos showed `/* SECRET-DATA */`
  in their place. Keep them somewhere else, because a device you restore needs them.

## Go back {#junos-go-back}

Put the old policy back first, and then the old classes on all devices, shortly after each other. Until a device has its old
classes, people without a `local-user-name` can do nothing there in a new login. If you removed the old template users, put
those back before the policy.

1. Deploy the old policy to every broker and every port49d.
2. On each device, type `show system rollback compare 2 0`. If nothing was committed since the move, `rollback 2` has the old
   classes, shown in lines that start with `-`. `rollback 1` is the same as now, because the move took two commits. If
   something was committed since, look for a higher number.
3. In configuration mode, load it with `rollback 2`, read `show | compare`, and commit. This also takes back every other
   change made since.

## Why the classes go first {#junos-classes-first}

The new replies no longer name a template user, so everybody lands in the class of `remote`, and Junos adds port49's rights
to that class. Loading the classes first makes it a class without rights.

If the policy comes first and `remote` has a broad class, only the deny rules in the reply hold people back. They are made
for `p49-remote`, so they don't cover everything a broader class allows. In a test with `remote` in `super-user`:

- Someone whose role permits `show **` and denies `show snmp **`, and whose old template user had a smaller class, could open
  configuration mode. Before, they could only read.
- Someone with a read-only role that permits `**` could do everything.

If the device has no user `remote`, every new login of a port49 user ends at once.

## What each set adds {#what-each-set-adds}

A policy must name a set. Without the line, port49d, the broker and the policy commands refuse the file, and the error names the line to write.
`port49 platform upgrade` still reads such a file, as `1.0.0`. [`port49 platform list`](../reference/commands/port49.md#port49-platform-list) and
[`port49 platform show`](../reference/commands/port49.md#port49-platform-show) print the newest set unless you give `--set` or the policy.

| Set | What it adds |
|---|---|
| `1.0.0` | The first set. Junos is session-only and no level is rendered. |
| `1.1.0` | Junos renders your command rules into the session reply (`command_projection: junos_regex`): permission bits with their reach, carve-outs and the smallest bits a grant needs. |
| `1.2.0` | `rpc_entry_denies: ["junoscript **", "op **"]` on Junos. Where a deny is the only guard beneath a sent bit, the reply adds them. That closes the CLI's `xml-mode` and `op url` routes into a native RPC and that session's NETCONF. |
| `1.3.0` | `deny_reach_bits: [view-configuration]` on Junos. A reply may send that bit where the grant permits a carve-out of it, with the rest of its reach denied on the wire. Read only where `rpc_entry_denies` is kept. |
| `1.4.0` | A stricter `port49 devices check-config` on `arista_eos` and `cisco_iosxe`. |

A platform port49 ships no settings for gets the same generic ones in every set.

What `check-config` reports from `1.4.0` on:

- **Both platforms:** an enable list that holds `local`, `enable`, `line` or `none` anywhere in it. Set `1.3.0` read only a list that ended in `local` or
  `enable`. It also reports a login list that holds `none`.
- **`arista_eos`:** a console enable list that holds `none`, and one that holds `local` when the configuration sets no `enable password` or
  `enable secret`. Without one, anyone who can log in on the console gets full access and is never asked for a password.
- **`cisco_iosxe`:** a router with no enable secret. With no enable list either, anyone who can log in on the console gets full control without a
  password. `enable password` also counts as set, but only `enable secret` was tested, so use that.

### What `port49 platform upgrade` prints

- each adapter key that differs, even on a platform the inventory lacks, and how many devices and subjects it reaches;
- the `acknowledge:` entry each key marked `gated` needs;
- how many devices of each platform the inventory has, when something needs no entry because no device has the platform;
- each key a `platforms:` block keeps its own value for;
- what the move would quarantine, or turn into a reply that refuses (a projection refusal).

`--write` rewrites the `platform_set` line and nothing else, even when the report lists problems. A port49d that reads the file loads it within seconds, so use it on a copy.

A platform that no device in the inventory has needs no entry when the policy moves to a newer set. If port49d servers have different inventories, run both commands once
with each. An entry is still needed:

- if the policy has a `platforms:` block for that platform, in the old or the new version;
- if the inventory has no devices at all;
- when moving back to an older set, also for platforms you don't have. `policy diff` prints the entries.

### What was measured

[L101](lab-register.md#l101) (closed) moved Junos devices to `1.4.0` and back on two virtual images, with the steps in the right and in the wrong order. On `1.0.0`,
someone whose role denies `show snmp **` could run `show snmp statistics`.

Under set `1.2.0`'s reply, REST, the XML API (`xnm-clear-text`, `xnm-ssl`) and `outbound-ssh` were closed. A user with the measured bits (`view`,
`view-configuration`, `clear`, `network`, `trace`) could not read `/config` over `scp`, `sftp` or `ftp`, with or without the deny ([L59](lab-register.md#l59), closed). A readonly
user can still write a file with `| save` or the pager's `s`.

`port49 devices check-config` passes `rest`, `xnm-clear-text`, `xnm-ssl` and `outbound-ssh` under set `1.2.0` or later. It still reports `xnm-ssh`, `web-management` and
`extension-service`, which are unmeasured. On vSRX the REST result comes from one clean run, because `web-api` restarted during the other REST requests.

What these replies do on a Junos release or hardware family the lab didn't run is unknown.
