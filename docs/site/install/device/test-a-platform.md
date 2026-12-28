---
title: Test a new platform
description: Check with one spare device whether a platform works with port49, and report what you saw so others can use it.
---

# Test a new platform

Check a platform that isn't on [our list](index.md) with one real device that nobody depends on. You need no lab. It takes about an hour.

You need the device's console or a second session that stays open, a local account on it, and a person in the policy who may run `show` commands and nothing else.

## 1. Set the device up

1. On **the device**, make a local account that works without TACACS+, and test it.
2. On **the device**, configure TACACS+ as its maker describes. Use the closest [platform page](index.md) for the order: logins first, commands last. Use a
   [TACACS+ key of its own](../../operate/devices/protect.md#give-the-device-its-own-key).
3. In your **policy**, [describe the platform](other-platforms.md#make-it-known). Without that, port49 sends no privilege level.
4. In your **inventory**, add the device with its true platform name.

## 2. Run the tests

Write down what you see at each test.

| Test | How | It works if |
|---|---|---|
| Login | log in with [`port49 ssh`](../../reference/commands/port49.md#port49-ssh) | you get a prompt |
| Privilege | show your level on the device, for example `show privilege` | it's the level from your policy |
| Allowed command | run a `show` command | it runs |
| Denied command | run a harmless command that your policy denies | the device refuses it |
| Config mode, and `enable` if it has one | try to enter each | only someone whose policy allows it gets in |
| Local account while port49 runs | log in with it | most devices refuse it, and that is right |
| Local account while port49 is stopped | stop port49d on every server the device uses, then log in with it | it gets in |
| port49 again | start port49d, wait a minute, log in with `port49 ssh` | you get a prompt |

## 3. Look in the log

Find the device's records in [port49d's log](../../troubleshoot/one-login-fails.md#find-the-attempt). You should see:

- a record for each login, with your name
- a record for each command, if the device asks port49 about commands. If there are none, your policy's command rules do nothing on this platform.

**A login was refused?** The record's `reason` says why. Look at the device's own TACACS+ debug output too.

## 4. Tell us

Fill in the [New platform form](https://github.com/blanketfish/port49/issues/new?template=new-platform.yml). A platform that fails is as useful to know
about as one that works.

!!! danger "Take the secrets out first"
    The form is public. Remove TACACS+ keys, passwords, password hashes, names, and addresses from the config and the log lines.

We list it as "reported by a user" until we have tested it ourselves.
