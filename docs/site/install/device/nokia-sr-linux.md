---
title: Set up Nokia SR Linux
description: Set up a Nokia SR Linux device so people log in through port49, and what it does not send.
---

# Nokia SR Linux

## Before you start

This page sets up a Nokia SR Linux device so people log in through port49. port49 decides who gets in and at which privilege level, 1 or 15. It is the [Set up a device](index.md) step of the install and ends when the device works.

!!! warning "SR Linux sends no command authorization to port49"
    port49's command policy does not apply on SR Linux. A command the policy would deny still runs, and the roles on the device decide what a user may run. Accounting start and stop records still reach port49.

You need:

- SSH access to the device.
- One running port49d server, or two. Leave the device out of the inventory until the step that adds it ([why and how](../devices/index.md#set-up-later)).
- A `platforms:` block for SR Linux in your policy file ([`platforms`](../../reference/config/policy.md#platforms) in the policy reference). Without it every login is refused.
- The break-glass account's name in [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames) in `port49d.yaml`. Without it, port49's log leaves that name out.
- There is no TLS file for this platform. Use TACACS+ on port 49.

[Break-glass](index.md#break-glass) is the device's own local account. port49 refuses it while port49 is up and denies it, so that everyone logs in under their own name. [Get in with break-glass](../../fix/break-glass.md) has what to do when port49 is down.

## Load the configuration

Load [`nokia_srlinux.cli`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/nokia_srlinux.cli) and replace each placeholder. The [placeholders table](index.md#placeholders) says what each one is, and which lines to delete if you have one port49d server.

What the file does:

- **Who may log in:** port49 first, then local. `exit-on-reject true` makes a port49 deny final. It costs one thing: break-glass is refused while port49 is up.
- **What they may run:** two roles, `p49-read` (priv-lvl 1) and `p49-admin` (priv-lvl 15). The operator level maps to priv-lvl 1, so an operator is read-only here. List `services [ cli ]` on every role: a role with no service grants nothing, and the session closes.
- **Where the privilege level comes from:** `priv-lvl-authorization true`. The default is false, and then the device asks port49 nothing.
- **What port49 hears:** accounting start and stop records.

Add the [`policy-platforms.yaml`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/policy-platforms.yaml) block to your policy file (in your policy repository):

```yaml title="policy.yaml"
platforms:
  nokia_srlinux:
    privilege:
      readonly: ["priv-lvl=1"]
      operator: ["priv-lvl=1"]
      admin: ["priv-lvl=15"]
```

The [`platforms` entry](../../reference/config/policy.md#platforms) in the policy reference lists every key. [Move to a newer platform set](../../operate/policy/platform-sets.md) says how platform sets work.

## Paste it, step by step

1. Log in with the admin account you use today, and enter candidate mode.

    ```text title="On the device"
    enter candidate
    ```

2. Check `source-address`. It must be an address configured on an interface of the network instance, and the commit refuses one that DHCP gave the device. If yours came from DHCP, first configure it as a static address, with its prefix length and its route, from the console. A wrong change on the management interface can cut your session.

3. Load the file in the candidate, then create the break-glass account's password. No file holds one.

    ```text title="On the device"
    system {
        aaa {
            authentication {
                user <BREAKGLASS_USER> {
                    password <a password only you know>
                }
            }
        }
    }
    ```

4. Commit.

    ```text title="On the device"
    commit now
    ```

5. [Add the device to the inventory](index.md#add-to-the-inventory) on every port49d it uses.

We haven't tested pasting these lines. Our lab started the device with the whole file already in its config, and that worked. So keep your session open until the check below passes.

## Check that it works

1. Log in as a port49 user ([`port49 login`](../../reference/commands/port49.md#port49-login), then [`port49 ssh`](../../reference/commands/port49.md#port49-ssh)). You should get in at the level your policy gives.

    ```sh title="On your workstation"
    port49 login
    port49 ssh <DEVICE> -- show version
    ```

2. Check that port49d saw the login. Look for a `redeem` record with `"verdict":"permit"` (with containers or Helm, read the port49d container's log instead).

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep '"event":"redeem"'
    ```

3. Check that the device refuses break-glass over SSH while port49 is up and denies it. That is correct. Also test that it gets you in when port49d is stopped, before you need it: [how to test it](index.md#break-glass-password).

## Locked out partway

**Can you log in with a port49 account that may configure this device?**

**Yes.** Log in, type `enter candidate`, load the file again, and `commit now`.

**No.** Stop every port49d the device uses. Break-glass logs in then. Stopping port49d takes port49 away from every device it serves, so do it in a maintenance window.

Keep a session open until a port49 user has logged in.

## Turn it off again

We haven't tested taking port49 off an SR Linux device, and we haven't tested whether taking the device out of the inventory lets break-glass in on SR Linux. What we measured is break-glass with port49d stopped: it logs in, but port49 stops serving every device that port49d serves. Keep a session open.

## What we haven't tested

- A paste that stops partway, a lockout after the commit, and taking port49 off.
- The console, and a session that was already open when port49 stopped.
- TLS. A `tls-profile` with port 300 sent plain TACACS+ on 26.7.2, with no error logged. Stay on port 49 with the shared key.
- A port49d machine that gives no answer, a `timeout` line, other releases and hardware. We tested SR Linux 26.7.2-519 in a container.

[How Nokia SR Linux behaves, and how we tested it](../../agents/platforms/nokia-sr-linux.md) has every measurement behind this page.
