---
title: Administer
description: The order to set up sign-in, the directory, the inventory and policy, with a link to each page.
---

# Administer

Administering port49 means deciding who can sign in, which devices exist, and who may do what on them. Set these up in
order. Each row links the page that does it.

| Step | Decide | Page |
|---|---|---|
| 1 | How people sign in | [OIDC](sign-in/oidc.md), [client certificates](sign-in/x509.md) or [directory password](sign-in/directory-password.md) |
| 2 | Where groups come from | [The directory](directory.md), if a policy names a `group:` |
| 3 | Which devices exist and their attributes | [Inventory](inventory.md): [NetBox or Nautobot](inventory-netbox.md), or [a file](inventory-file.md) |
| 4 | Who may do what | [Policy](policy.md), [roles and grants](roles-and-grants.md) |
| 5 | What each platform needs | [Devices](devices/index.md) |
| 6 | Who may run admin commands | [Admin access](admin-access.md), [revoking access](revocation.md) |

Workloads such as Oxidized or a CI job sign in with their own identity: see [Workloads](workloads.md). Rotating a key is
on [Key rotation](key-rotation.md).

## The parts you configure

| Part | Holds | Config |
|---|---|---|
| Broker | The sign-in backends, the directory, the issuing CA | `port49-broker.yaml`, [reference](../reference/config/port49d.md) |
| port49d | The policy and inventory sources, the device keys | `port49d.yaml`, [reference](../reference/config/port49d.md) |
| Policy file | Subjects, scopes, roles, grants, tests | [reference](../reference/config/policy.md) |
| Inventory | The devices and their attributes | [reference](../reference/config/inventory.md) |

## Before you start

- A working install of [port49](../operate/deploy/index.md), with a client that can [sign in](../use/index.md).
- A hardware security key for each admin who will revoke or reset
  ([Admin access](admin-access.md)).
- The policy and the inventory in a repository, so a change is reviewed before it ships.

## First commands

Run these on a workstation that has your policy and inventory files. They work offline, so no broker is needed.

1. Check that the policy loads and passes its tests. Look for a last line that counts tests and failures, such as
   `2 tests, 0 failed`:

    Command reference: [`port49 policy test`](../reference/commands.md#port49-policy-test).

    ```sh title="In your policy repository"
    port49 policy test --policy policy.yaml --inventory inventory.yaml --config port49d.yaml
    ```

    `port49d.yaml` is a copy of the file port49d reads (`/etc/port49/port49d.yaml` with systemd). Without it, a systemd policy reports a key fault ([why](../install/first-policy.md#3-test-it)).

2. Ask why one subject gets what it gets on one device. Look for the subject, the grants that matched, the roles, the
   level and the session age:

    Command reference: [`port49 explain`](../reference/commands.md#port49-explain).

    ```sh title="In your policy repository"
    port49 explain --policy policy.yaml --inventory inventory.yaml --subject netops --device leaf1
    ```
