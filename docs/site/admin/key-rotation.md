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
Where the secrets live and which files port49 will read is on [Secrets](../operate/secrets.md).

!!! warning "The order matters"
    Every page has a step that can lock people out or make stored records unreadable if you do it early. Each marks it in
    a warning box. Finish one rotation before you start the next.

## Moved sections

These headings used to be on this page. Links to them still work.

- <a id="device-keys"></a>Device keys: [Device keys](key-rotation-device-keys.md)
- <a id="add-a-version-with-a-new-file"></a>Add a version with a new file: [Device keys](key-rotation-device-keys.md#add-a-version-with-a-new-file)
- <a id="phase-out-the-old-version"></a>Phase out the old version: [Retire the old device key](key-rotation-retire.md)
- <a id="the-encryption-key"></a>The `encryption:` key: [The encryption key](key-rotation-encryption.md)
- <a id="before-step-3"></a>Before step 3: [Before you remove the old encryption key](key-rotation-encryption-waits.md)
- <a id="rotating-again"></a>Rotating again: [Before you remove the old encryption key](key-rotation-encryption-waits.md#rotating-again)
- <a id="backups-and-exports-need-every-key-that-sealed-their-records"></a>Backups need every key that sealed them: [Before you remove the old encryption key](key-rotation-encryption-waits.md#backups-and-exports-need-every-key-that-sealed-their-records)
- <a id="the-issuing-ca"></a><a id="rotate-issuer"></a>The issuing CA: [The issuing CA](key-rotation-issuing-ca.md)
- <a id="the-inventory-services-signing-key"></a>The inventory service's signing key: [The inventory signing key](key-rotation-signing.md)
