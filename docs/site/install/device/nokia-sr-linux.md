---
title: Set up Nokia SR Linux
description: Set up a Nokia SR Linux device so people log in through port49, and what it does not send.
---

# Nokia SR Linux

Set up an SR Linux device to use port49 for logins. port49 decides who gets in, and whether they may only read or also change the
configuration. SR Linux checks the commands itself, with its own roles.

## Before you start

You need:

- An admin login over SSH, and a copy of the running configuration to go back to.
- port49d running, and a [policy](../first-policy.md) that lets you configure this device.
- The device [out of the inventory](../devices/index.md#set-up-later) until step 5 adds it.
- A name and password for [break-glass](index.md#break-glass), the device's own local account. Put the name in
  [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames), or port49's log leaves it out.
- The [SR Linux block in your policy](#policy-block). Without it every login is refused.

!!! warning "Your policy's command rules don't work here"
    SR Linux sends no command authorization to port49. A command your policy denies still runs, and the role on the device is the only
    limit.

!!! warning "While port49 answers, the device refuses break-glass"
    It does so [on purpose](index.md#break-glass). To use break-glass, stop every port49d the device uses:
    [Get in with break-glass](../../troubleshoot/break-glass.md). We haven't tested the console.

## Load the configuration

### Add SR Linux to your policy first {#policy-block}

Add this block to `policy.yaml` and [put the policy in place](../../operate/policy/put-in-place.md) before the paste.

```yaml title="policy.yaml"
platforms:
  nokia_srlinux:
    privilege:
      readonly: ["priv-lvl=1"]
      operator: ["priv-lvl=1"]
      admin: ["priv-lvl=15"]
```

[`platforms`](../../reference/config/policy.md#platforms) says which level each role gets. An operator is read-only here. The block is also
in [`policy-platforms.yaml`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/policy-platforms.yaml).

### Take the file

Take [`nokia_srlinux.cli`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/nokia_srlinux.cli), which uses TACACS+ on port
49, and replace every [placeholder](index.md#placeholders).

What the file does:

- **Who may log in:** port49 decides. Local accounts count only when no port49d answers. Keep `exit-on-reject true`: without it, someone
  port49 refuses can log in with a local account.
- **What they may run:** the device decides, from the level port49 sends. Level 1 gets the role `p49-read`, and 15 gets `p49-admin`. Keep
  `priv-lvl-authorization true`, or the device never asks port49 for the level. Keep `services [ cli ]` on both roles, or their sessions
  close at once.
- **What port49 records:** every login, and the start and stop of commands.
- **The console:** we haven't tested it. Try break-glass there before you count on it.

### If you use TLS, do this first

There is no TLS file for SR Linux. In our one try on 26.7.2, a device set up for TLS sent plain TACACS+ and logged no error. Stay on port
49.

## Paste it, step by step

!!! warning "We haven't tested pasting this file by hand"
    A script fed these lines to our lab device, and it took them. Keep your admin session open until the check below passes.

1. Check that `<SOURCE_ADDRESS>` is configured on an interface of the network instance. The commit refuses an address that came from DHCP.
   If yours did, first configure it as a static address, with its route, from the console: a mistake there cuts your SSH session.
2. From your admin login, enter candidate mode, and paste the whole file.

    ```text title="On the device"
    enter candidate
    ```

3. Set the break-glass password. The file creates the account without one.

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

4. Commit. Then try break-glass from a second window. It should work, because port49d doesn't answer this device yet, but we haven't tested
   that.

    ```text title="On the device"
    commit now
    ```

5. Add the device to the inventory on every port49d it uses ([how](index.md#add-to-the-inventory)).

## Check that it works

1. Log in with [`port49 login`](../../reference/commands/port49.md#port49-login) and
   [`port49 ssh`](../../reference/commands/port49.md#port49-ssh). It must print the output.

    ```sh title="On your computer"
    port49 login
    port49 ssh <DEVICE> -- show version
    ```

2. Find the login in port49's log: a line with `"verdict":"permit"` and your device's name.

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep '"event":"redeem"'
    ```

    Containers: `docker compose logs port49d` instead of `journalctl`. Helm:
    `kubectl -n port49 logs -l app.kubernetes.io/component=port49d --tail=-1`.

3. Log in with break-glass. The device must refuse it now. Also
   [test that it gets you in when port49d is stopped, before you need it](index.md#break-glass-password).

### When port49 can't answer

- **port49d is stopped:** break-glass logs in at once over SSH.
- **port49d can't reach its store:** break-glass logs in after 2 to 3 seconds.
- **No server answers at all,** as after a power cut: we haven't tested it.
- **Every local account works at those times.** Once port49 logins and break-glass both work, delete the others.

## Locked out partway

**Can you log in with a port49 account that may configure this device?**

**Yes.** Log in with it over SSH, type `enter candidate`, paste the file again, and `commit now`.

**No.** Use break-glass:

1. Stop every port49d the device uses ([the commands](../../troubleshoot/break-glass.md#no-token-way-in)). port49 then works for none of their
   devices, so do it in a maintenance window. We haven't tested on SR Linux whether taking the device out of the inventory is enough.
2. Log in over SSH with break-glass, type `enter candidate`, paste the file again, and `commit now`.
3. Start port49d again.

## Turn it off again

!!! warning "We haven't tested taking port49 off an SR Linux device"
    Keep your session open until break-glass has logged in again, over SSH and on the console.

1. Stop every port49d the device uses, as in [Locked out partway](#locked-out-partway), and log in over SSH with break-glass. We tested this
   part.
2. In candidate mode, put your old `system aaa` lines back from the copy you saved, and remove the file's. Keep the break-glass account and
   its role.
3. Read the change before you `commit now`.
4. Check that break-glass and your old login work over SSH and on the console. Then start port49d again.

## What we haven't tested

- Hardware. We ran SR Linux 26.7.2-519 in a container.
- Pasting by hand, a paste that stops partway, and a lockout after the commit.
- The console, and a session that is open when port49d stops.
- A server that gives no answer, and a `timeout` line.
- Turning port49 off.

[Every measurement for Nokia SR Linux](../../agents/platforms/nokia-sr-linux.md). The [lab register](../../agents/lab-register.md) says what each L-number tested.

Next: [Set up admin access](../admin-access.md).
