---
title: Key rotation
description: Which of port49's keys rotate, and which page to follow for each, so nobody is locked out.
---

# Key rotation

Four keys rotate, each on its own schedule and each safe in only one order. Pick the one you are rotating. Each page
gives numbered steps and says what you should see.

| I want to rotate | When | Page |
|---|---|---|
| The secrets shared with devices (RFC 8907) | A policy edit, no restart | [Device keys](key-rotation-device-keys.md) |
| The key that seals port49's stored records (`encryption:`) | Three steps, each a restart | [The encryption key](key-rotation-encryption.md) |
| The certificate authority the broker issues certificates from | `rotate-issuer`, twice | [The issuing CA](key-rotation-issuing-ca.md) |
| The key the inventory service signs bundles with | Only if you run the service | [The inventory signing key](key-rotation-signing.md) |

A device on TLS (RFC 9887) has no shared key to rotate. Its credential is its certificate ([TLS](../operate/tls.md)).
Where the secrets live and which files port49 will read is on [Secrets](../how-it-works/secret-files.md).

!!! warning "The order matters"
    Every page has a step that can lock people out or make stored records unreadable if you do it early. Each marks it in
    a warning box. Finish one rotation before you start the next.
