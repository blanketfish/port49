---
title: Set up Cisco IOS XR
description: Set up a Cisco IOS XR router so people log in through port49, and what to do when you are locked out partway.
---

# Cisco IOS XR

Set up an IOS XR router to use port49 for logins and to check every command.

## Before you start

You need:

- An admin login over SSH, and a copy of the running configuration to go back to.
- port49d running, and a [policy](../first-policy.md) that lets you configure this router.
- The router [out of the inventory](../devices/index.md#set-up-later) until step 6 adds it. If it is in there, take it out first and wait a
  minute, as in [Locked out partway](#locked-out-partway).
- A name and password for [break-glass](index.md#break-glass), the router's own local account. Put the name in
  [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames), or port49's log leaves it out.
- The [XR block in your policy](#policy-block). Without it people can log in, but the router refuses every command with
  `% This command is not authorized`.
- For TLS, a release with a TACACS+ TLS client. 26.1.1 has one, and we don't know the oldest.

!!! warning "While port49 answers, the router refuses break-glass"
    It does so [on purpose](index.md#break-glass), over SSH and on the console. To use it, take the router out of the inventory or stop
    port49d: [Get in with break-glass](../../troubleshoot/break-glass.md).

## Load the configuration

### Add XR to your policy first {#policy-block}

Add this block to `policy.yaml` and [put the policy in place](../../operate/policy/put-in-place.md) before the paste. We tested only level
15.

On **your computer**:

```yaml title="policy.yaml"
platforms:
  cisco_iosxr:
    privilege:
      readonly: ["priv-lvl=1"]
      operator: ["priv-lvl=1"]
      admin: ["priv-lvl=15"]
```

[`platforms`](../../reference/config/policy.md#platforms) says which level each role gets. 

### The configuration

Copy the configuration and replace every [placeholder](index.md#placeholders). If you manage the router in the default VRF, delete the `vrf` line
under the server group.

=== "TCP (port 49)"

    ```text title="On the device"
    --8<-- "deploy/device-aaa/cisco_iosxr.cfg"
    ```

=== "TLS"

    ```text title="On the device"
    --8<-- "deploy/device-aaa/cisco_iosxr-tls.cfg"
    ```

What it does:

- **Who may log in:** port49 decides. Local accounts count only when no port49d answers.
- **What they may run:** port49 is asked about every command. Without the line `aaa authorization commands` your policy's command rules do
  nothing.
- **What port49 records:** every login and command.
- **The console** asks port49 too, unless you add the [optional console lines](#console-lines).

### If you use TLS, do this first

1. Set each server's `port` in the configuration to port49d's TLS port. Without it XR dials 49. Keep each TLS option on a line of its own.
2. Set a domain name of your own, because XR asks for no certificate without one. Paste the two `crypto ca trustpoint` blocks after
   it, then commit.

    ```text title="On the device"
    configure
    domain name <YOUR_DOMAIN>
    ```

3. Type `end`. Make the router's private key, load your root and your intermediate, ask for the certificate, and load what your CA signed.

    ```text title="On the device"
    crypto key generate rsa <CERT_ID>
    crypto ca authenticate port49-root
    crypto ca authenticate <CERT_ID>
    crypto ca enroll <CERT_ID>
    crypto ca import <CERT_ID> certificate
    ```

### Optional: let break-glass in on the console {#console-lines}

Leave these lines out unless you need them. With them, the console doesn't ask port49: any local password works there, and port49 users can't log in there.

```text title="On the device"
aaa authentication login CONSOLE local
aaa authorization exec CONSOLE local
aaa authorization commands CONSOLE local
line console
 login authentication CONSOLE
 authorization exec CONSOLE
 authorization commands CONSOLE
```

Put them at the end of the configuration, and `commit` everything together. [All about these lines](../../agents/platforms/cisco-ios-xr.md#console-lines).

## Paste it, step by step

!!! warning "Read the paste before you commit"
    XR accepts a `commit` even if it refused one of the lines, and says nothing. After the `commit`, once port49 serves the router, the
    session you pasted in can do nothing more. Don't use `commit confirmed`: in all four of our runs the configuration was gone after the timer, even
    when we tried to confirm it.

1. Create the break-glass account. XR refuses it on one line.

    ```text title="On the device"
    configure
    username <BREAKGLASS_USER>
    group root-lr
    group cisco-support
    secret 0 <a password only you know>
    exit
    commit
    end
    ```

2. Log in over SSH with break-glass from a second window, and keep that session open until the end.
3. Type `configure` and paste the whole configuration.
4. Look for `% Invalid input`. If a line was refused, type `abort`, correct it and go back to step 3. Nothing has changed yet.
5. Commit, and check that every line of the configuration is there, also the `tacacs source-interface` line and the group's `vrf` line.

    ```text title="On the device"
    commit
    end
    show running-config
    ```

6. Add the router to the inventory on every port49d it uses ([how](index.md#add-to-the-inventory)).
7. Log in as a port49 user with [`port49 login`](../../reference/commands/port49.md#port49-login) and
   [`port49 ssh <ROUTER>`](../../reference/commands/port49.md#port49-ssh). If the router refuses you, wait a minute and try again. There is
   nothing to save: the `commit` did that.

We tested these steps over plain TCP only. On a router that uses port49 already, a port49 user who may configure it pastes the configuration and
commits.

## Check that it works

1. In the port49 session, type a command your policy allows, such as `show version`. It must print its output.
2. Find the login in port49's log: a line with `"verdict":"permit"` and your router's name.

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep '"event":"redeem"'
    ```

    Containers: `docker compose logs port49d` instead of `journalctl`. Helm:
    `kubectl -n port49 logs -l app.kubernetes.io/component=port49d --tail=-1`.

3. Log in with break-glass. The router must refuse it now. Also
   [test that it gets you in, before you need it](index.md#break-glass-password).

### When port49 can't answer

- **port49d is stopped:** break-glass logs in at once, over SSH and on the console.
- **port49d can't reach its store:** nobody gets in, break-glass included, until port49d stops listening. That takes about 6 seconds, at
  most 11. If break-glass is still refused after 15 seconds, stop port49d.
- **No server answers at all,** as after a power cut: break-glass logged in within a second, but the first login may take longer.
- **After port49d comes back,** the router refuses port49 logins for up to 51 seconds. Break-glass works meanwhile.
- **Every local account works at those times,** also one that port49 denies. Once port49 logins and break-glass both work, delete the
  others.

## Locked out partway

**Can you log in with a port49 account that may configure this router?**

**Yes.** Log in with it over SSH, repair the configuration, and `commit`.

**No.** Use break-glass:

1. Take the router out of the inventory on every port49d it uses. If it comes from NetBox or Nautobot, change it there, or the next sync
   puts the router back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. With fewer than ten devices from NetBox or Nautobot, [approve the removal](../../operate/devices/held-changes.md#allow-a-held-change)
   first. If port49d refuses the change, [raise the limit](../../operate/devices/remove-many.md#a-deliberate-large-removal). Then wait 1 minute over TCP, or 2
   minutes over TLS.
3. Log in over SSH with break-glass, and turn command authorization off.

    ```text title="On the device"
    configure
    no aaa authorization commands default group port49 local
    commit
    ```

4. Correct the configuration, and paste and commit it again. Put the router back in the inventory, and lower the limit again if you raised it.

### If you can't take it out of the inventory

Stop every port49d the router uses, and log in with break-glass. port49 then works for none of their devices, so do this only if port49d
can't reach its store, or if the router is the only device in the inventory: port49d refuses an empty one.

## Turn it off again

!!! warning "We haven't tested taking port49 off an XR router"
    Keep your session open until break-glass has logged in again, over SSH and on the console.

1. Do steps 1 to 3 of the "No" list in [Locked out partway](#locked-out-partway). We tested these: break-glass logs in, and command
   authorization is off.
2. Remove the other AAA and TACACS+ lines, and put your old ones back from the copy you saved. Read `show configuration` before you
   `commit`.
3. Check that break-glass and your old login work over SSH and on the console.

## What we haven't tested

- Hardware, its console included. We ran XRd 26.1.1, a container, over TCP and TLS.
- Pasting the TLS configuration step by step.
- What an open session may do once port49d has stopped.
- Turning port49 off, beyond the one line above.
- A `timeout` or `holddown-time` line.

[Every measurement for Cisco IOS XR](../../agents/platforms/cisco-ios-xr.md). [Lab register](../../agents/lab-register.md).

Next: [Set up admin access](../admin-access.md).
