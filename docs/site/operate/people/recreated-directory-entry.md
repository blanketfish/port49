---
title: A directory entry was re-created
description: Let a person sign in again after their entry in LDAP or Active Directory was deleted and made again.
---

# A directory entry was re-created

Use this page when someone's entry in LDAP or Active Directory was deleted and made again, and port49 now refuses them with `identity_ambiguous`. At the end
they can sign in.

port49 remembers which directory entry belongs to a person, by the entry's internal id. That stops someone else from taking over a name. A renamed entry keeps
its id, so a rename needs none of this. A new entry has a new id.

1. Check that the new entry really is this person's. The next sign-in ties the name to whatever entry the directory returns.
2. Make port49 forget the old entry. You need the `forget_principals` right and your security key ([admin access](../../install/admin-access.md)). The command is
   [`port49 directory forget`](../../reference/commands/port49.md#port49-directory-forget):

    ```sh title="On your workstation"
    port49 directory forget user:alice@example.com
    ```

3. Ask the person to sign in.

For a script or service, use its name, such as `spiffe://example.com/host/backup-01`.

With several regions, run the command where the directory store can be reached. Elsewhere it is refused (`store_unavailable`). A region that is cut off
goes on refusing the new entry until its link is back.

!!! warning "Run it again after a restore"
    A backup from before this change brings the old tie back, whether or not it was restored with `--bump-revision`.
    [Restore from a backup](../servers/restore.md) reminds you.
