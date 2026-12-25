---
title: Hardware keys
description: Keep your port49 sign-in key on a YubiKey, check it with port49 hwkey, and log in to devices that ask for a touch.
---

# Hardware keys

This page puts your port49 key on a YubiKey, so a stolen laptop isn't enough to log in as you. It also lets you log in to devices whose
policy asks for a touch. At the end [`port49 hwkey status`](../reference/commands/port49.md#port49-hwkey-status) prints `ready`.

We've tested one model, a YubiKey 5C Nano FIPS, on Linux. We haven't run `port49 hwkey` itself on a real key, and we haven't tested a
YubiKey on a Mac ([what we measured](../agents/client.md#hardware-keys)).

!!! warning "Some devices may accept only a touch"
    If a device's policy accepts only `hardware_key_touch`, you can't log in to it with a key kept in a file or in your computer's TPM.
    Set up the YubiKey before such a policy goes live.

## What you need

- the `port49` package or archive ([Install the client](install-client.md)). The one in `port49-server` can't read a YubiKey.
- a working `~/.port49/config.yaml` ([Log in to a device](log-in.md)) that signs you in with your company login or directory password
- `ykman`, Yubico's own tool, and the key's PIN and management key
- Yubico's PKCS#11 module, `libykcs11`, which lets programs use the key:

| System | Install | Then |
|---|---|---|
| Debian, Ubuntu | `ykcs11` | port49 finds it |
| Fedora, RHEL | `yubico-piv-tool` | port49 finds it |
| macOS | `yubico-piv-tool` from Homebrew | add `--module <path-to>/libykcs11.dylib` to the `port49 hwkey` commands |

If you sign in with a certificate of your own that is already on the key, skip the steps: set
[`key`](../reference/config/client.md#key) to its `pkcs11:` address.

## 1. Set the key up

port49 uses two keys on the YubiKey. The one in slot `9a` signs you in and asks for the PIN. The one in slot `9c` answers when a
device asks for a touch.

Plug the YubiKey in and run [`port49 hwkey setup`](../reference/commands/port49.md#port49-hwkey-setup). It changes nothing on the
YubiKey:

```sh title="On your workstation"
port49 hwkey setup
```

- **If both keys are there,** it writes them to your config file, as [`issued_key`](../reference/config/client.md#issued_key) and
  [`touch_key`](../reference/config/client.md#touch_key).
- **If one is missing,** it prints the `ykman` commands that add it. Run them, then run `port49 hwkey setup` again.

!!! warning "`ykman piv keys generate` replaces the key in the slot"
    The old key is gone for good, with everything that used it. port49 can't always tell an empty slot from one whose key has no
    certificate. Run `ykman piv info` first. If the slot holds a key, run only the `certificates generate` line. If you aren't sure
    what it holds, don't run `keys generate`.

## 2. Check it

```sh title="On your workstation"
port49 hwkey status
```

**You should see** one line for each check, `ok` or `FAIL` with the reason, and `ready` at the end.

To check that the keys were made on a real YubiKey, port49 gets Yubico's certificates from your broker. If it can't, the message
offers `--roots FILE`. Take that file only from whoever runs port49.

## 3. Log in

Run `port49 login` and type the PIN. When you connect to a device that asks for a touch, port49 says `touch your key now` and the key
blinks. You have about 15 seconds. If you miss it, run the command again.

!!! warning "Too many wrong PINs lock the key"
    port49 sends each PIN once and warns you when few tries are left. To unlock the key you need its PUK:
    `ykman piv access unblock-pin`. Never let a script try PINs.

## If your broker needs a touch to log in {#login-needs-touch}

Some brokers give a certificate only to someone who touches their key. `port49 login` checks your keys first, before it opens a browser or asks for a password. If they
aren't set up, it stops and tells you to run `port49 hwkey setup`. Otherwise you type the PIN, sign in as usual, and at the end port49 says `touch your key now`.
Touch it once. A first-time enrollment asks twice, at the end of each of its two steps. If you pull the key or miss the touch, run `port49 login` again.

## Good to know

- **A wrong PIN in one program can lock out another.** After a wrong PIN anywhere on the computer, port49 may say `your key needs its
  PIN`. Run `port49 login` to log in again.
- **Your key and its PIN are your login.** Never lend them. If the key is lost, tell whoever runs port49 right away. They
  [revoke it](../operate/people/revoke.md).
- **Before an Ansible play or a script** that reaches such devices, run `port49 ssh <device>` once and touch the key. Whether that
  touch also covers the play depends on the policy ([`reuse_for`](../reference/config/policy.md#roles-per_login_mfa-reuse_for)).
