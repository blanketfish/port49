---
title: Require a security key
description: Let only people who touch a real YubiKey sign in, with OIDC or a directory password.
---

# Require a security key

Ask for a security key at every sign-in, so that a stolen password or laptop alone isn't enough. port49 highly recommends it and never requires it: it is off until you turn it on.

## With OIDC: also at your sign-in page

If your provider supports passkeys, require them there, and allow only passkeys on a hardware key. That also protects your other company apps. We haven't tested this
with port49.

## A YubiKey touch at port49 {#touch}

port49 then gives a certificate only to someone who touches a real YubiKey that holds the certificate's private key. It works with OIDC and with a directory password.

1. On **your computer**, and everyone on theirs: [set up the YubiKey](../../use/hardware-keys.md). Without one, nobody can sign in once this is on.
2. On **every broker server**, turn on [`require_hardware_key_touch`](../../reference/config/port49d.md#broker-identity-issuance-require_hardware_key_touch). With Helm, the
   block goes under `config.broker` in `values.yaml`:

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        issuance: {require_hardware_key_touch: true}
    ```

3. Check the config with [`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config), and restart the broker:

--8<-- "docs/site/_snippets/restart-broker.md"

The broker also needs Yubico's certificates. The package and the image have them. To use a newer copy, set
[`attestation_roots_file`](../../reference/config/port49d.md#broker-identity-per_login_mfa-hardware_key_touch-attestation_roots_file).

## Good to know

- **The setting is for everyone** who signs in at that broker. Make sure that your own YubiKey works before you turn it on: `port49 hwkey status` prints `Ready.`
- **Keep a second factor at your identity provider.** port49 checks that the YubiKey is real, not whose it is. Someone who can fully sign in
  as you could use a YubiKey of their own.
- **Turn it on at every broker.** One without it still gives certificates that the others accept.
- **A stolen CA key is not limited by a touch.** The broker asks for the touch when it signs, and whoever holds the issuing CA's key signs without the broker.
  With Helm, that is whoever may read Secrets in port49's namespace: [who can read them](../secret-managers.md#who-can-read-these-secrets).
- **Certificates from your own CA aren't covered.** Your CA decides how those are made.
- **Certificates people already have** work until they expire, 12 hours at most unless you changed that.

Next: [Set up your own client](../your-client.md).
