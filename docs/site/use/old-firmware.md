---
title: Firmware older than 5.3
description: Make the port49 keys by hand on a YubiKey with firmware older than 5.3, which port49 can't check for you.
---

# Firmware older than 5.3

Make the two port49 keys by hand on a YubiKey with old firmware.

!!! warning "This destroys any key in the slot"
    Don't do this if someone gave you the YubiKey, if you have used it for anything with certificates, or if you are not sure. Use a YubiKey
    with firmware 5.3 or later instead: port49 checks the slot for you.

Below firmware 5.3 neither port49 nor `ykman` shows a key that has no certificate, so [`port49 hwkey setup`](../reference/commands/port49.md#port49-hwkey-setup)
prints no line that makes a key. Firmware older than 4.3 can't prove where a key was made (attestation), so port49 can't use it at all.

If this YubiKey has never held a smart card key, its slots are empty. Unplug every other YubiKey first: `ykman` acts on the one it finds.
Then, on **your computer**, make both keys, the sign-in key and the touch key:

```sh title="On your computer"
ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy NEVER 9a port49-9a.pub.pem
ykman piv certificates generate --subject "CN=port49 9a" 9a port49-9a.pub.pem
ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy ALWAYS 9c port49-9c.pub.pem
ykman piv certificates generate --subject "CN=port49 9c" 9c port49-9c.pub.pem
```

Touch the YubiKey each time it blinks. Run these lines once: running them again replaces the keys. Then run `port49 hwkey setup` again. Back to [Hardware keys](hardware-keys.md).
