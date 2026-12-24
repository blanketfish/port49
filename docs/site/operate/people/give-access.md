---
title: Give someone access
description: Give a person access to devices by adding them to a directory group or to the policy, and check that it works.
---

# Give someone access

This page gives a person access to devices. At the end they can sign in and open a device.

## With a directory

1. Find the group that has the access they need: look for `group:` under `subjects:` in your `policy.yaml`.
2. Add the person to that group in your directory. You don't change the policy.

port49 re-checks groups every 5 minutes by default ([`broker.refresh_interval`](../../reference/config/port49d.md#broker-refresh_interval)).

## Without a directory

1. In `policy.yaml`, add a subject for the person, and a grant that ties it to a role:

    ```yaml title="policy.yaml"
    subjects:
      - {name: carol, identity: ["user:carol@example.com"], username: carol, token_ttl: 300s}
    grants:
      - {subject: carol, scope: all_devices, roles: [helpdesk]}
    ```

    The name after `user:` is the one they sign in with. [`username`](../../reference/config/policy.md#subjects-username) is what the
    device logs, and no two subjects may share one. Use a scope and a role your policy already has
    ([Example policies](../policy/examples.md)).
2. [Test the change](../policy/test-and-review.md) and [put it in place](../policy/put-in-place.md).

## If they sign in with a directory password

They set up an authenticator at their first sign-in. By default port49 allows that for 14 days after their directory entry was
created. For an older entry, an admin opens a new window of 24 hours:

```sh title="On your workstation"
port49 directory reset-second-factor user:carol@example.com
```

A window lets anyone who knows the password set up the authenticator, so tell the person to do it right away
([the windows](../../install/sign-in/directory-password.md#enrolling-the-authenticator),
[`port49 directory reset-second-factor`](../../reference/commands/port49.md#port49-directory-reset-second-factor)).

## Check it

Have the person [install the client](../../use/install-client.md) and sign in. Then they run:

```sh title="On your workstation"
port49 explain --device <device>
```

You should see `permit` and the grant that covers the device. `deny no_grants_matched` means that no grant of theirs reaches it.
[`port49 explain`](../../reference/commands/port49.md#port49-explain) has every form.

Next: they [log in to a device](../../use/log-in.md).
