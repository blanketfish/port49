---
title: Hardware keys
description: Keep your port49 sign-in key on a YubiKey, check it with port49 hwkey, and log in to devices that ask for a touch.
---

# Hardware keys

This page puts your port49 key on a YubiKey, so a stolen laptop isn't enough to log in as you. It also lets you log in to devices whose
policy asks for a touch. At the end [`port49 hwkey status`](../reference/commands/port49.md#port49-hwkey-status) prints `Ready.`

We've tested one model, a YubiKey 5C Nano FIPS, on Linux. We haven't run `port49 hwkey` itself on a real key, and we haven't tested a
YubiKey on a Mac ([what we measured](../agents/client.md#hardware-keys)).

!!! warning "Some devices may accept only a touch"
    If a device's policy accepts only `hardware_key_touch`, you can't log in to it with a key kept in a file or in your computer's TPM.
    Set up the YubiKey before such a policy goes live.

## What you need

- the `port49` package or archive ([Install the client](install-client.md)). The one in `port49-server` can't read a YubiKey.
- a working `~/.port49/config.yaml` ([Log in to a device](log-in.md)) that signs you in with your company login or directory password
- `ykman`, Yubico's own tool, and the key's PIN and management key
- Yubico's PKCS#11 module, `libykcs11` (port49 finds it, except on macOS):

| System | Install |
|---|---|
| Debian, Ubuntu | `ykcs11` |
| Fedora, RHEL | `yubico-piv-tool` |
| macOS | `yubico-piv-tool` from Homebrew, then add `--module <path-to>/libykcs11.dylib` to the `port49 hwkey` commands |

A certificate of your own that is already on the key needs no steps: set [`key`](../reference/config/client.md#key) to its `pkcs11:` address.

## 1. Set the key up

!!! warning "Change the factory PIN and PUK first"
    A new YubiKey has the PIN `123456` and the PUK `12345678`. Anyone who holds the key can use them. Change both before anything else:

    ```sh title="On your workstation"
    ykman piv access change-pin
    ykman piv access change-puk
    ```

    This is the PIN of the smart card (PIV). It is not the one for websites and passkeys.

port49 uses two keys on the YubiKey. The one in slot `9a` is who you are, and port49 uses it all day. The one in slot `9c` is that you are
there now, and it needs a touch each time. If `9c` holds another key, port49 uses a spare slot, `82` to `95`.

Plug the YubiKey in and run [`port49 hwkey setup`](../reference/commands/port49.md#port49-hwkey-setup). It changes nothing on the
YubiKey:

```sh title="On your workstation"
port49 hwkey setup
```

- **If both keys are there,** it writes them to your config file, as [`issued_key`](../reference/config/client.md#issued_key) and
  [`touch_key`](../reference/config/client.md#touch_key).
- **If a key is missing,** it prints the `ykman` commands that make it. The last one needs a touch. Run them once, then run
  `port49 hwkey setup` again. Plug in one YubiKey, with `ykman` 5.2.1 or later and firmware 5.3 or later.

!!! warning "port49 never replaces a key"
    `ykman piv keys generate` replaces the key in the slot for good, so the line port49 prints does nothing if the slot holds one. Leave a
    key you did not make for port49 alone: port49 uses another slot.

### Firmware older than 5.3 {#old-firmware}

Below firmware 5.3 port49 prints no make line: neither it nor `ykman` shows a key without a certificate. Use a newer YubiKey, or,
if this one has never held a smart card key, run these yourself. If you are wrong, the key in the slot is destroyed for good.

```sh title="On your workstation"
ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy NEVER 9a port49-9a.pub.pem
ykman piv certificates generate --subject "CN=port49 9a" 9a port49-9a.pub.pem
```

Run both again with `9c` and `ALWAYS`, then run `port49 hwkey setup`.

## 2. Check it

```sh title="On your workstation"
port49 hwkey status
```

**You should see** one line for each check with a green check mark or a red cross, what to do under a cross, and `Ready.` at the end.

To check that the keys were made on a real YubiKey, port49 gets Yubico's certificates from your broker. If it can't, the message
offers `--roots FILE`. Take that file only from whoever runs port49.

## 3. Log in {#log-in}

Run `port49 login`. If your key is on the YubiKey, port49 asks for the PIN last, right before the touch. When you connect to a device that asks for a touch, port49 says `touch your key now` and the key blinks. You have about 15
seconds. If you miss it, run the command again.

!!! warning "Too many wrong PINs lock the key"
    At a terminal, a wrong PIN says `Wrong PIN. Try again:` and asks once more, but not when the next wrong PIN would lock the key. Three wrong PINs in a row, in any programs, lock a YubiKey. Elsewhere port49 asks once. To unlock the key you need its PUK:
    `ykman piv access unblock-pin`. Never let a script try PINs.

## If your broker needs a touch to log in {#login-needs-touch}

Some brokers give a certificate only to someone who touches their key. `port49 login` checks your keys first, with no PIN, before it opens a
browser or asks for a password. If they aren't set up, it stops and tells you to run `port49 hwkey setup`. Otherwise it asks, in this order:

1. your name, password and code, or the browser
2. the PIN
3. `touch your key now`: touch the key once

A wrong PIN costs no password attempt and no code. If you miss the touch, at a terminal port49 says `No touch in time. Press Enter to try
again, or Ctrl-C to stop.` You can try three times with the same sign-in. If you pull the key or are not at a terminal, run
`port49 login` again.

## Good to know

- **A wrong PIN in one program can lock out another.** After a wrong PIN anywhere on the computer, port49 may say `your key needs its
  PIN`. Run `port49 login` to log in again.
- **Your key and its PIN are your login.** Never lend them. If the key is lost, tell whoever runs port49: they
  [revoke it](../operate/people/revoke.md).
- **To sign out,** run [`port49 logout`](../reference/commands/port49.md#port49-logout). It stops your agent and deletes the certificate port49
  issued you, never the key on the YubiKey.
- **Before an Ansible play or a script** that reaches such devices, run `port49 ssh <device>` once and touch the key. Whether that
  covers the play depends on [`reuse_for`](../reference/config/policy.md#roles-per_login_mfa-reuse_for).
