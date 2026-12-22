---
title: A lost or leaked inventory key
description: What to do if port49-inventory's signing key or certificate is lost or leaks, or if the service doesn't start.
---

# A lost or leaked inventory key

port49-inventory has two private keys: the **signing key** (`signing.key`), and the **certificate's key** (`server-key.pem`, `port49-inventory-key.pem`
or `tls.key`). Logins go on with the devices that port49d and the broker have, so you have time to do the steps in order. Find your case in the table, and follow its link.

| What happened | Do this |
|---|---|
| The signing key is lost, and you have a copy | [Put it back](inventory-key-put-back.md#put-it-back) |
| The signing key is lost, and you have no copy | [Make a new signing key](inventory-key-new-signing.md#new-signing-key) |
| The signing key leaked | [Make a new signing key](inventory-key-new-signing.md#new-signing-key) |
| The certificate's key is lost | Issue a new certificate, and put it in place as in [First sync](../install/devices/netbox-nautobot.md#2-put-the-files-in-place). The service reads it without a restart. |
| The certificate's key leaked | [Give the inventory service a new name](inventory-key-new-name.md#new-name) |
| Both leaked, with systemd or containers | [Make a new signing key](inventory-key-new-signing.md#new-signing-key) first. Then [give the service a new name](inventory-key-new-name.md#new-name). |
| Both leaked, with Helm | [Give the inventory service a new name](inventory-key-new-name.md#new-name) first. Then [make a new signing key](inventory-key-new-signing.md#new-signing-key). |
| The token leaked too | Delete it in NetBox or Nautobot, and put a new one in its place, as in [First sync](../install/devices/netbox-nautobot.md#2-put-the-files-in-place). |
| port49-inventory doesn't start | [If port49-inventory doesn't start](inventory-key-put-back.md#service-does-not-start) |

With systemd and containers, don't restart port49d and the broker before you are done, unless a step says so.
