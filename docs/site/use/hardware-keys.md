---
title: Hardware keys
description: Keep your port49 sign-in key on a YubiKey, check it with port49 hwkey, and log in to devices that ask for a touch.
---

# Hardware keys

Keep your port49 key on a YubiKey, so a stolen laptop isn't enough to log in as you. You also need one for devices whose
policy asks for a touch, and for admin commands.

We've tested a YubiKey 5C Nano FIPS (firmware 5.4.3) and a YubiKey 5C NFC (firmware 5.8.0), on Linux, the second one in WSL. We haven't
tested a YubiKey on a Mac ([what we measured](../agents/client.md#hardware-keys)).

!!! warning "Some devices may accept only a touch"
    If a device's policy accepts only `hardware_key_touch`, you can't log in to it with a key kept in a file or in your computer's TPM.
    Set up the YubiKey before such a policy goes live.

Run the commands on **your computer**.

## What you need

- the `port49` package or archive ([Install the client](install-client.md)). The one in `port49-server` can't read a YubiKey.
- a working `~/.port49/config.yaml` ([Log in to a device](log-in.md)) that signs you in with your company login or directory password
- `ykman`, Yubico's own tool, version 5.2.1 or later
- firmware 5.3 or later, which `ykman info` shows ([older firmware](old-firmware.md))
- Yubico's PKCS#11 module, `libykcs11` (port49 finds it, except on macOS):

| System | Install |
|---|---|
| Debian, Ubuntu | `ykcs11` |
| Fedora, RHEL | `yubico-piv-tool` |
| macOS | `yubico-piv-tool` from Homebrew, then add `--module <path-to>/libykcs11.dylib` to the `port49 hwkey` commands |

A certificate of your own that is already on the YubiKey needs no steps: set [`key`](../reference/config/client.md#key) to its `pkcs11:` address.

## 1. Look at the YubiKey first

port49 uses the part of the YubiKey called PIV, the smart card. See whether it is on, and whether it already holds keys:

```sh title="On your computer"
ykman info
ykman piv info
```

- **`PIV` is `Disabled` for USB:** port49 can't find the YubiKey. Turn it on with `ykman config usb --enable PIV`. If someone else manages your
  YubiKey, ask them first.
- **Slot `9a` or `9c` already holds a key:** something else may use it. Leave it alone. Step 2 finds another slot for the touch key. For the sign-in key, add
  `--sign-in-slot 9e` to `port49 hwkey setup`.

!!! warning "Change the factory PIN, PUK and management key first"
    A new YubiKey has the PIN `123456` and the PUK `12345678`, and its management key is known too. Anyone who holds the YubiKey can use them:

    ```sh title="On your computer"
    ykman piv access change-pin
    ykman piv access change-puk
    ykman piv access change-management-key --generate --protect --touch
    ```

    This is the PIN of the smart card, not the one for websites and passkeys. Some FIPS models refuse a simple PIN.

## 2. Set the keys up

port49 uses two keys on the YubiKey. The **sign-in key**, in slot `9a`, says who you are, and port49 uses it all day. The **touch key**, in slot
`9c`, says that you are there now, and it needs a touch each time. If `9c` holds another key, port49 uses a spare slot, `82` to `95`.

Plug the YubiKey in and run [`port49 hwkey setup`](../reference/commands/port49.md#port49-hwkey-setup). It changes nothing on the
YubiKey:

```sh title="On your computer"
port49 hwkey setup
```

- **If both keys are there,** it writes them to your config file, as [`sign_in_key`](../reference/config/client.md#sign_in_key) and
  [`touch_key`](../reference/config/client.md#touch_key).
- **If a key is missing,** it prints the `ykman` commands that make it. Touch the YubiKey each time it blinks. Run them once, then run
  `port49 hwkey setup` again. Plug in one YubiKey only.

!!! warning "port49 never replaces a key"
    `ykman piv keys generate` replaces the key in the slot for good, so the line port49 prints does nothing if the slot holds one.

## 3. Check it

This is [`port49 hwkey status`](../reference/commands/port49.md#port49-hwkey-status):

```sh title="On your computer"
port49 hwkey status
```

**You should see** a green check mark on each line, and `Ready.` at the end. Under a red cross it says what to do.

To check that the keys were made on a real YubiKey, port49 gets Yubico's certificates from your broker. If it can't, the message
offers `--roots FILE`. Take that file only from whoever runs port49.

## 4. Log in {#log-in}

Run `port49 login`. port49 asks for the PIN last: after your name, password and code, and right before the
touch. When you connect to a device that asks for a touch, port49 says `touch your key now` and the key blinks. You have about 15
seconds. If you miss it, run the command again.

!!! warning "Too many wrong PINs lock the YubiKey"
    Three wrong PINs in a row do, in any programs together. After a wrong PIN at a terminal, port49 asks once more, but not when the next one would
    lock the YubiKey. To unlock it you need the PUK: `ykman piv access unblock-pin`. Never let a script try PINs.

## If your broker needs a touch to log in {#login-needs-touch}

Some brokers give a certificate only to someone who touches their key. `port49 login` checks your keys first, with no PIN, before it opens a
browser or asks for a password. If they aren't set up, it stops and tells you to run `port49 hwkey setup`. Otherwise it asks, in this order:

1. your name, password and code, or the browser
2. the PIN
3. `touch your key now`: touch the YubiKey once

The first time you sign in with a directory password, you touch twice. A wrong PIN costs no password attempt and no code. If you miss the touch at a terminal, port49 says
`No touch in time. Press Enter to try again, or Ctrl-C to stop.` You can try up to three times. If you pull the YubiKey, or aren't at a terminal, run `port49 login` again.

## On Windows, in WSL {#windows}

Run port49 in WSL2 with Ubuntu 24.04 or later. There is no native Windows version yet. Windows holds the YubiKey until you hand it to WSL:

1. Install [usbipd-win](https://github.com/dorssel/usbipd-win) on Windows. Find the YubiKey's `BUSID`, and share it once, in PowerShell as administrator:

    ```powershell title="On your computer"
    usbipd list
    usbipd bind --busid <BUSID>
    ```

2. Attach it to WSL. Do this again each time you unplug the YubiKey, swap it or restart WSL:

    ```powershell title="On your computer"
    usbipd attach --wsl --busid <BUSID>
    ```

3. In WSL, install the smart card service. By its own rules only someone at the computer's own screen may use it, and WSL doesn't count as that, so allow
   your user:

    ```sh title="On your computer"
    sudo apt install pcscd ykcs11 yubikey-manager
    sudo tee /etc/polkit-1/rules.d/50-pcscd.rules > /dev/null <<EOF
    polkit.addRule(function(action, subject) {
      if (action.id.indexOf("org.debian.pcsc-lite.") == 0 && subject.user == "$USER") { return polkit.Result.YES; }
    });
    EOF
    sudo service pcscd restart
    ```

While WSL has the YubiKey, Windows programs don't see it. `usbipd detach --busid <BUSID>` gives it back.

## Good to know

- **A wrong PIN in one program can lock out another.** After a wrong PIN anywhere on the computer, port49 may say `your key needs its
  PIN`. Run `port49 login` to log in again.
- **Your key and its PIN are your login.** Never lend them. If the YubiKey is lost, tell whoever runs port49 right away. They
  [revoke it](../operate/people/revoke.md).
- **To sign out,** run [`port49 logout`](../reference/commands/port49.md#port49-logout). It stops your agent and deletes the certificate port49
  issued you, never the key on the YubiKey. It doesn't end device sessions that are open.
- **Before an Ansible play or a script** that reaches such devices, run `port49 ssh <device>` once and touch the YubiKey. Whether that
  touch also covers the play depends on the policy ([`reuse_for`](../reference/config/policy.md#roles-per_login_mfa-reuse_for)).
