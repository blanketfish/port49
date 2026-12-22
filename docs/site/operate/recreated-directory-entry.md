---
title: Someone's directory entry was re-created
description: Release port49's tie to a person's old directory entry after the entry is deleted and made again with a new id.
---

# Someone's directory entry was re-created

Use this page when a person's entry in your directory (LDAP or Active Directory) was deleted and made again, so it has a new
id. At the end the person can sign in against the new entry. Until then they are refused, because port49 ties a person to
the entry it first saw.

port49 follows a rename, because it matches on the entry's immutable id (`entryUUID` or `objectGUID`). A rebuilt entry has a
new id, so port49 sees a different entry that claims the same person and refuses it with `identity_ambiguous`.

## Steps

1. Check that the new entry is really the person's. Whoever can write the
   [`principal_attribute` and `username_attribute`](../reference/config/port49d.md#broker-directory-principal_attribute)
   chooses who a person is.
2. Release the tie. You need the `forget_principals` right and a press of your security key
   ([admin access](../admin/admin-access.md)).

    ```sh title="On your workstation"
    port49 directory forget user:alice@example.com
    ```

    Command reference: [`port49 directory forget`](../reference/commands.md#port49-directory-forget).

3. Ask the person to sign in. port49 ties them to the entry it finds now.

A workload with a SPIFFE ID works the same way: `port49 directory forget spiffe://example.com/host/backup-01`.
