---
title: Reset a second factor
description: Let someone set up a new authenticator, clear a sign-in lock, or end access after a lost hardware key.
---

# Reset a second factor

Help someone who lost their authenticator app or YubiKey, or who is locked out of sign-in. The commands need an
admin right and your YubiKey ([admin access](../../install/admin-access.md)).

Run the commands on **your computer**.

## They lost their authenticator

This is for people who sign in with a directory password.

!!! warning "Until they are done, the password alone is enough"
    The first person who signs in with the password sets up the new authenticator. If the password may be known to someone else, change it first.

1. Make sure that it is really them who asks: call them back on a number you know.
2. If someone else may have the authenticator and know the password, take the person's access away first with [`port49 revoke`](../../reference/commands/port49.md#port49-revoke):

    ```sh title="On your computer"
    port49 revoke --principal user:alice@example.com
    ```

    Change the password too. The reset doesn't end a certificate from an earlier sign-in, which works until it ends, 12 hours after the sign-in by default. Give the access back only when every
    certificate from before the new authenticator has ended or is revoked ([how](revoke.md#lifting)), in step 5.
3. Open the window with [`port49 directory reset-second-factor`](../../reference/commands/port49.md#port49-directory-reset-second-factor):

    ```sh title="On your computer"
    port49 directory reset-second-factor user:alice@example.com
    ```

4. Tell them to sign in right away. They set up the new authenticator then. The window closes after
   [24 hours](../../reference/config/port49d.md#broker-identity-humans-enrollment-reopen_for).
5. If you took their access away in step 2, give it back when every certificate the other person may have has ended or is revoked:

    ```sh title="On your computer"
    port49 revoke --undo --principal user:alice@example.com
    ```

The reset for one person also ends any wait they are in after wrong tries. `--all` leaves those waits alone.

To see who set it up, look for the `enroll` record in the broker's [log](../../troubleshoot/index.md#read-the-log).

## They tried too often

The answer is `429 sign_in_throttled`: port49 makes a person wait after 5 wrong tries, 1 minute at first and up to 1 hour, and the wait ends by itself. Their directory may have locked the account too, and an unlock here does not clear that. To clear port49's wait now, run
[`port49 directory unlock`](../../reference/commands/port49.md#port49-directory-unlock):

```sh title="On your computer"
port49 directory unlock user:alice@example.com
```

## They lost a hardware key

[Take their access away](revoke.md) first, also when the YubiKey was only lent. Give it back when they have a new YubiKey and the old certificate is revoked.

## Everybody has to set up a new one

If the store with all second factors is lost, first [restore it from an export](../servers/restore.md#restore-the-enrollment-store). Without one, use
[`port49 directory reset-second-factor --all`](../../reference/commands/port49.md#port49-directory-reset-second-factor). It opens the window for everyone at once:
read [when not to use it](../../install/sign-in/directory-password.md#the-enrollment-store) first.
