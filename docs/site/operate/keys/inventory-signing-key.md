---
title: Rotating the inventory signing key
description: Change the key the inventory service signs bundles with, while port49d accepts both until the switch is done.
---

# Rotating the inventory signing key {#the-inventory-services-signing-key}

This page applies only if you run the inventory service. At the end the service signs with a new key and port49d accepts
only that one.

The service signs each bundle with `signing_key_file`. port49d verifies every bundle against the public keys in
[`inventory.service.verify_key_files`](../../reference/config/port49d.md#inventory-service-verify_key_files). Keep two in that list while the key rotates, the old key's and the new key's. SIGHUP
re-reads the list. The fields are in the [service reference](../../reference/config/port49-inventory.md) and the
[port49d reference](../../reference/config/port49d.md).

1. [Make a new signing key](../../fix/inventory-key-new-signing.md#new-signing-key). That page has the steps for systemd, containers
   and Helm. For a planned change, take the way for a key that is only lost: port49d and the broker accept both until the
   service has signed with the new one.
2. If you use a [mirror](../../reference/config/port49-inventory.md#mirror_dir), wait until `port49_inventory_mirror_behind` on
   the service is 0 too.
3. Take the old key out of `verify_key_files`.

!!! warning "If you restored the service from a backup made before the key change"
    Don't add the old key to port49d again. port49d goes on with its own inventory until the service signs with the new key.

## If a bundle is refused

A bundle names its signing key by an id, the first 8 bytes of the SHA-256 of the public key. If two files in the list carry
the same id (one key listed under two paths), the last one listed is what a document is checked against. So list each public
key once.

A document that doesn't verify is refused with `the document's signature by <id> does not verify`. One signed by a key no
file holds is refused with `the document is signed by <id>, which no verify key holds`.
