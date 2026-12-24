---
title: Reset a lost authenticator or hardware key
description: Let someone enroll a new authenticator, clear a sign-in lock, or end access after a lost hardware key.
---

# Reset a lost authenticator or hardware key

Use this page when someone loses their authenticator app or hardware key, or is locked out of sign-in. At the end they can
sign in again, and a lost key can no longer be used. Run these commands on your workstation, through your agent. Each needs
its `api:` right and a press of your security key ([admin access](../../install/admin-access.md)).

## A lost authenticator (directory password sign-in)

1. Open an enrollment window for that person. Command reference:
   [`port49 directory reset-second-factor`](../../reference/commands/port49.md#port49-directory-reset-second-factor).

    ```sh title="On your workstation"
    port49 directory reset-second-factor user:alice@example.com
    ```

2. Tell them to sign in within 24 hours ([`enrollment.reopen_for`](../../reference/config/port49d.md#broker-identity-humans-enrollment-reopen_for)).
   They enroll a new authenticator at that sign-in.

!!! warning "A window weakens the second factor"
    Inside a window, the directory password alone lets the first caller enroll an authenticator. If the password is stolen,
    the thief can enroll first. Keep the window short, and watch for `enroll` records.

## Someone is locked out of sign-in

After too many wrong attempts the answer is `429 sign_in_throttled`. Clear one person's count:

```sh title="On your workstation"
port49 directory unlock user:alice@example.com
```

Command reference: [`port49 directory unlock`](../../reference/commands/port49.md#port49-directory-unlock).

## A lost or stolen hardware key

If a hardware key is lent, lost or taken, [revoke](revoke.md) the person or their certificate. That ends their
sessions and refuses new ones until you lift it.

## Nobody's second factor works any more

If the enrollment store is lost and you have no backup, let everyone enroll again with
[`port49 directory reset-second-factor --all`](../../reference/commands/port49.md#port49-directory-reset-second-factor). The page on
[the enrollment store](../../install/sign-in/directory-password.md#the-enrollment-store) says when not to use `--all`.
