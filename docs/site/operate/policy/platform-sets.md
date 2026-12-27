---
title: Move to a newer platform set
description: See what a newer platform set changes for your devices, and move your policy to it as a reviewed change.
---

# Move to a newer platform set

A platform set is a numbered version of port49's settings for each device platform, such as how a login reply looks. Your policy names one with
[`platform_set`](../../reference/config/policy.md#platform_set), and port49 refuses a policy that names none. So an upgrade of port49 never changes what
your devices get. You move to a newer set when you choose to.

Run the commands on **your computer**.

## Do you need to move?

If your policy says `platform_set: 1.4.0`, you have the newest and there is nothing to do. This is what the oldest set lacks, compared with
the newest set, `1.4.0`:

| Platform | What `1.0.0` lacks |
|---|---|
| `arista_eos` | Some checks of your device configuration in [`port49 devices check-config`](../../reference/commands/port49.md#port49-devices-check-config). What the devices get is the same. |
| `cisco_iosxe` | The same checks. What the devices get is the same. |
| `cisco_nxos` | Nothing. |
| `juniper_junos` | Your `permit` and `deny` rules. port49 doesn't send them, so a `deny` does nothing there, and the login class on the device decides. |

!!! warning "Junos devices in use on `1.0.0`: don't just change the number"
    The login classes on the devices have to change first. In the wrong order, people can be locked out or get more rights than before. Follow
    [Move Junos devices to a newer set](../../agents/platform-sets-junos.md) instead of the steps here.

## Steps {#move-to-a-newer-set}

1. Upgrade every port49d, broker, port49-inventory and client first. An older version refuses a set it doesn't know.
2. See what the move changes. You need the inventory port49 has now: a device that is missing from the file is missing from the answer.

    ```sh title="On your computer, in your policy folder"
    port49 platform upgrade --policy policy.yaml --inventory inventory.yaml --to 1.4.0
    ```

    You should see each setting that changes and how many devices it affects. This writes nothing
    ([`port49 platform upgrade`](../../reference/commands/port49.md#port49-platform-upgrade)). It works on a policy with no `platform_set` too, and compares it with `1.0.0`.

    ```text title="You should see"
    platform_set 1.3.0 -> 1.4.0
      platforms.arista_eos.config_checks
        ...
        affects 1 devices, 2 subjects
        gated: add {platform: arista_eos, field: config_checks, sha256: <sha256>, reason: "..."} under acknowledge:
    ```

3. Copy `policy.yaml` to `old-policy.yaml`. If it names no set, write `platform_set: 1.0.0` in the copy, or the comparison refuses it. In `policy.yaml`, change `platform_set`, and add each line that says `gated: add` under
   [`acknowledge:`](test-and-review.md#acknowledge), with your reason.
4. Test it, and compare the two:

    ```sh title="On your computer, in your policy folder"
    port49 policy test --policy policy.yaml --inventory inventory.yaml --config port49d.yaml
    port49 policy diff --old old-policy.yaml --new policy.yaml --inventory inventory.yaml
    ```

    You should see `0 failed` from [`policy test`](../../reference/commands/port49.md#port49-policy-test), and exit code 0 from both. If
    [`policy diff`](../../reference/commands/port49.md#port49-policy-diff) fails, see [When the diff fails](test-and-review.md#when-the-diff-fails). With Junos devices, look
    for a [reply over 255 bytes](../../install/device/juniper-junos.md#junos-reply-size): it may lock people out.
5. Have the change reviewed, and [put the policy in place](put-in-place.md).

We measured each set on the platforms and versions in [How each platform behaves](../../agents/platforms/index.md). Try the new set on one device first if
yours differ.
