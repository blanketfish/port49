---
title: Keys and certificates
description: Which of port49's keys rotate, and which page to follow for each, so nobody is locked out.
---

# What you have and when it expires

Four keys rotate, each on its own schedule and each safe in only one order. Pick the one you are rotating. Each page
gives numbered steps and says what you should see.

| I want to rotate | When | Page |
|---|---|---|
| The secrets shared with devices (RFC 8907) | A policy edit, no restart | [Device keys](device-key.md) |
| The key that seals port49's stored records (`encryption:`) | Three steps, each a restart | [The encryption key](encryption-key.md) |
| The certificate authority the broker issues certificates from | `rotate-issuer`, twice | [The issuing CA](issuing-ca.md) |
| The key the inventory service signs bundles with | Only if you run the service | [The inventory signing key](inventory-signing-key.md) |

A device on TLS (RFC 9887) has no shared key to rotate. Its credential is its certificate ([TLS](../../install/tls.md)).
Where the secrets live and which files port49 will read is on [Secrets](../../install/secret-managers.md#how-port49-reads-secret-files).

!!! warning "The order matters"
    Every page has a step that can lock people out or make stored records unreadable if you do it early. Each marks it in
    a warning box. Finish one rotation before you start the next.
