---
title: Move to a newer platform set
description: What a platform set is, how to see what a newer one changes for your devices, and how to move your policy to it.
---

# Move to a newer platform set

A platform set is a numbered version of port49's settings for each device platform, such as how a login reply looks. Your policy names one with
[`platform_set`](../../reference/config/policy.md#platform_set), and port49 refuses a policy that names none. So an upgrade of port49 never changes what
your devices get. You move to a newer set when you choose to.

--8<-- "docs/site/_snippets/platform-sets.md"

If your policy names the newest set, there is nothing to do. When a release of port49 brings a newer one, its release notes say so, and
[`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) prints a `notice:`. Then follow the steps below.

Run the commands on **your computer**. [`port49 platform list`](../../reference/commands/port49.md#port49-platform-list) shows the same table. With your policy and inventory, it
marks the set that your policy uses:

```sh title="On your computer, in your policy folder"
port49 platform list --policy policy.yaml --inventory inventory.yaml
```

!!! warning "Junos devices: don't just change the number"
    A new set can change what port49 sends to Junos at login. Then the login classes on the devices have to change first, or people can be locked out or get more rights than
    before. Do [the classes first](../../install/device/juniper-junos.md#junos-classes-first), between steps 4 and 5.

## Steps {#move-to-a-newer-set}

1. Upgrade every port49d, broker, port49-inventory and client first. An older version refuses a set it doesn't know.
2. See what the move changes, with the new set's number in place of `<new-set>`. You need the inventory port49 has now: a device that is missing from the file is missing
   from the answer.

    ```sh title="On your computer, in your policy folder"
    port49 platform upgrade --policy policy.yaml --inventory inventory.yaml --to <new-set>
    ```

    You should see each setting that changes and how many devices it affects. This writes nothing. Reference:
    [`port49 platform upgrade`](../../reference/commands/port49.md#port49-platform-upgrade), and [every line it can print](../../agents/policy.md#platform-upgrade).
3. Copy `policy.yaml` to `old-policy.yaml`. In `policy.yaml`, change `platform_set`, and add each line that says `gated: add` under
   [`acknowledge:`](test-and-review.md#acknowledge), with your reason.
4. Test it, and compare the two:

    ```sh title="On your computer, in your policy folder"
    port49 policy test --policy policy.yaml --inventory inventory.yaml --port49d-config port49d.yaml
    port49 policy diff --old old-policy.yaml --new policy.yaml --inventory inventory.yaml
    ```

    You should see `0 failed` from [`policy test`](../../reference/commands/port49.md#port49-policy-test), and exit code 0 from both. If
    [`policy diff`](../../reference/commands/port49.md#port49-policy-diff) fails, see [When the diff fails](test-and-review.md#when-the-diff-fails). With Junos devices, look
    for a [reply over 255 bytes](../../install/device/juniper-junos.md#junos-reply-size): it may lock people out.
5. Have the change reviewed, and [put the policy in place](put-in-place.md).

We measured the set on the platforms and versions in [How each platform behaves](../../agents/platforms/index.md). Try a new set on one device first if
yours differ.
