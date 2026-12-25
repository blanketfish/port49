---
title: Give someone access
description: Give a person access to devices, through a directory group or in the policy, and check that it works.
---

# Give someone access

This page gives a person access to devices. At the end they can sign in and open a device.

## If your policy uses groups

1. Find the group that has the access they need: look for `group:` under `subjects:` in your `policy.yaml`.
2. Add the person to that group in your directory. The policy stays as it is.

It works at their next sign-in. For someone who is signed in already, port49 looks at the groups again every
[5 minutes](../../reference/config/port49d.md#broker-refresh_interval).

## If your policy names people

1. In `policy.yaml`, add the person, and a grant that gives them a role:

    ```yaml title="policy.yaml"
    subjects:
      - {name: carol, identity: ["user:carol@example.com"], username: carol, token_ttl: 300s}
    grants:
      - {subject: carol, scope: all_devices, roles: [helpdesk]}
    ```

    After `user:` comes the name they sign in with. [`username`](../../reference/config/policy.md#subjects-username) is the name on the device, and no two
    people may share one. Use a scope and a role that your policy already has ([Example policies](../policy/examples.md)).
2. [Test the change](../policy/test-and-review.md) and [put it in place](../policy/put-in-place.md).

## If they sign in with a directory password

They set up an authenticator app at their first sign-in. port49 allows that for 14 days after their directory entry was made. For an older entry, open a
new window as in [Reset a second factor](reset-second-factor.md#they-lost-their-authenticator).

## Check it

Have the person [install the client](../../use/install-client.md) and sign in. Then they run
[`port49 explain`](../../reference/commands/port49.md#port49-explain):

```sh title="On your workstation"
port49 explain --device <device>
```

They should see `permit`, and the grant that covers the device. `deny no_grants_matched` means that no grant of theirs reaches it.

Next: they [log in to a device](../../use/log-in.md).
