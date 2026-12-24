---
title: Cisco IOS XR
description: Set up a Cisco IOS XR router so people log in through port49, and what to do when you are locked out partway.
---

# Cisco IOS XR

## Before you start

This page sets up a Cisco IOS XR router so people log in through port49, and port49 decides what each may run. It is the [Set up a device](index.md) step of the install and ends when the router works.

You need:

- SSH access to the router.
- One running port49d server, or two. Leave the router out of the inventory until the step that adds it ([why and how](../devices/index.md#set-up-later)).
- A `platforms:` block for XR in your policy file ([`platforms`](../../reference/config/policy.md#platforms) in the policy reference). Without it the login works, but XR refuses every command locally with `% This command is not authorized`, and nothing works.
- The break-glass account's name in [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames) in `port49d.yaml`. Without it, port49's log leaves that name out.

!!! warning "The router refuses break-glass while port49d answers"
    [Break-glass](index.md#break-glass) is the router's own local account, and port49 refuses it on purpose, so that everyone logs in under their own name. On XR the console asks port49 as well. If port49 has a problem, you may have to stop port49d to get in. [Get in with break-glass](../../fix/break-glass.md) has the steps.

## Load the configuration

Load one file from `deploy/device-aaa/`:

- [`cisco_iosxr.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxr.cfg) uses TACACS+ on port 49.
- [`cisco_iosxr-tls.cfg`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/cisco_iosxr-tls.cfg) uses TLS.

Replace every placeholder first. The [placeholders table](index.md#placeholders) says what each one is, and which lines to delete if you have one port49d server. The group's `vrf` line is for a named management VRF only. If you manage in the default VRF, leave it out.

What the file does, in the order it does it:

- **Who may log in:** the router asks port49 for every login and exec session. It uses its own accounts only when no port49d answers.
- **What they may run:** every command is asked of port49 first. Keep `aaa authorization commands default group port49 local`: without it port49 never sees a command.
- **What port49 hears:** the router sends port49 a record of every login and command.

Add the [`policy-platforms.yaml`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/policy-platforms.yaml) block to your policy file (in your policy repository):

```yaml title="policy.yaml"
platforms:
  cisco_iosxr:
    privilege:
      readonly: ["priv-lvl=1"]
      operator: ["priv-lvl=1"]
      admin: ["priv-lvl=15"]
```

- The `privilege` list under `cisco_iosxr`: the attributes port49 sends the router at each level. The [`platforms` entry](../../reference/config/policy.md#platforms) in the policy reference lists every key.

We measured only `priv-lvl=15`. Level 1 for `readonly` and `operator` can only grant less than the role says.

### If you use TLS, do this first

The TLS file needs a device certificate, and a port.

1. Set a domain name on the router, under your own domain. XR enrols nothing without one.

    ```text title="On the device"
    configure
    domain name <YOUR_DOMAIN>
    commit
    ```

2. Make the key, authenticate your root and your intermediate, and enrol. Have your CA sign the request, then load the answer.

    ```text title="On the device"
    crypto key generate rsa <CERT_ID>
    crypto ca authenticate port49-root
    crypto ca authenticate <CERT_ID>
    crypto ca enroll <CERT_ID>
    crypto ca import <CERT_ID> certificate
    ```

3. Always set the TLS server's `port` in the file to port49d's TLS port: XR dials 49 without one. Each TLS option goes on a line of its own.

## Paste it, step by step

!!! warning "A wrong line doesn't stop the commit"
    XR can accept a `commit` with a refused line missing, and show nothing about it. Read the paste for `% Invalid input` before you `commit`. After the `commit`, the pasting session can do nothing more, and break-glass is refused. Don't use `commit confirmed`: the file was gone after the timer in all four runs.

!!! warning "Keep only break-glass accounts local"
    While XR answers locally after failures, it accepts the password of any local account, including one port49 denies. Create no local account except break-glass. After port49 logins work ([Check that it works](#check-that-it-works)), delete the other local accounts, such as the admin account you log in with in step 2 below.

On a router that doesn't use port49 yet:

1. If the router is already in the inventory, take it out on every port49d it uses, and wait for the change. Each port49d's log says `inventory reloaded`. Then wait a minute. The router must be out of the inventory, so that break-glass can paste the file.

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep 'inventory reloaded'
    ```

    The other way is to stop every port49d the router uses. That takes port49 away from every device they serve, so use it only if you can't change the inventory.

2. Log in over SSH with the admin account you use today, and enter configuration mode.

    ```text title="On the device"
    configure
    ```

3. Create the break-glass account. XR takes the group and the secret inside the account, one line each. It refuses the account on one line. `secret 0` takes the password as plain text, and the router stores a hash.

    ```text title="On the device"
    username <BREAKGLASS_USER>
    group root-lr
    group cisco-support
    secret 0 <a password only you know>
    exit
    commit
    end
    ```

4. Log in over SSH with break-glass, and enter configuration mode.

    ```sh title="On your workstation"
    ssh <BREAKGLASS_USER>@<ROUTER>
    ```

    ```text title="On the device"
    configure
    ```

5. Paste the whole file. Read the paste for `% Invalid input` before you go on.
6. Type `commit`. Nothing changes before it. A session that closed before it left none of the file's lines.
7. Read the configuration back, and check that every line of the file is there, including the `tacacs source-interface` line and the `vrf` lines under the group.

    ```text title="On the device"
    show running-config
    ```

8. [Put the router into the inventory](index.md#add-to-the-inventory) on every port49d it uses, or start port49d again if you stopped it.
9. Log in over SSH as a port49 user ([`port49 ssh`](../../reference/commands.md#port49-ssh)). XR has no save step: the `commit` put the file in.

    ```sh title="On your workstation"
    port49 login
    port49 ssh <ROUTER>
    ```

These steps were tested over plain TCP only. On a router that uses port49 already, a port49 user who may configure it pastes the file and commits.

## Check that it works

1. Log in as a port49 user ([`port49 login`](../../reference/commands.md#port49-login), then [`port49 ssh`](../../reference/commands.md#port49-ssh)), and run a command your policy allows. It should print its output.

    ```sh title="On your workstation"
    port49 login
    port49 ssh <ROUTER> -- show version
    ```

2. Check that port49d saw the login. Look for a `redeem` record with `"verdict":"permit"` (with containers or Helm, read the port49d container's log instead).

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep '"event":"redeem"'
    ```

3. Check that the router refuses break-glass, over SSH and on the console, while port49d answers. That is correct. Also test that it gets you in when port49d is stopped, before you need it: [how to test it](index.md#break-glass-password).

## Locked out partway

You are locked out when the router refuses your session after the `commit`. Break-glass is refused while port49d answers, over SSH and on the console.

**Can you log in with a port49 account that may configure this router?**

**Yes.** Log in over SSH, repair the configuration, and `commit`.

**No.** Take the router out of port49's hands, and use break-glass:

1. Take the router out of the inventory on every port49d it uses. If the inventory is synced from NetBox or Nautobot, change it there, or the next sync puts the router back. port49 users can't log in until you put it back.
2. Wait for `inventory reloaded` in each port49d's log (see step 1 of the paste), then wait a minute. With an inventory file, one removal always passes. With NetBox or Nautobot in a fleet of fewer than ten devices, the sync's 10% limit refuses it, so [raise the limits for this change](../../operate/devices/remove-many.md#a-deliberate-large-removal).
3. Log in as break-glass. Remove the line that locked you out, and commit.

    ```text title="On the device"
    configure
    no aaa authorization commands default group port49 local
    commit
    ```

4. Fix the file, paste it again, and put the router back in the inventory.

### If you can't leave port49d running

Stopping port49d takes port49 away from every device it serves. Break-glass logs in then (measured on XRd). Use it only if you can't change the inventory, and start port49d again when you are done.

## Turn it off again

We haven't tested taking port49 off an XR router. Before you try, take the router out of the inventory so break-glass can log in, and keep a session open.

## What we haven't tested

- Taking port49 off the router.
- A hardware router's console. We tested XRd 26.1.1, a container, over plain TCP and TLS.
- Commands in sessions that were already open when port49d stopped.
- A `timeout` or `holddown-time` line, and other releases. We don't know the oldest release with the TLS client.

[How Cisco IOS XR behaves, and how we tested it](../../reference/platforms/cisco-ios-xr.md) has every measurement behind this page, including [break-glass on the console at all times](../../reference/platforms/cisco-ios-xr.md#console-lines).
