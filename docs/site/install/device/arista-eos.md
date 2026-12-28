---
title: Set up Arista EOS
description: Set up an Arista EOS switch so people log in through port49, and what to do when you are locked out partway.
---

# Arista EOS

Set up an Arista switch to use port49 for logins and to check every command.

## Before you start

You need:

- An admin login over SSH, and a copy of the running configuration to go back to.
- port49d running, and a [policy](../first-policy.md) that lets you configure this switch.
- The switch [out of the inventory](../devices/index.md#set-up-later) until step 4 adds it.
- A name and password for [break-glass](index.md#break-glass), the switch's own local account. Put the name in
  [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames), or port49's log leaves it out.
- For TLS, EOS 4.36.1F or later.

!!! warning "While port49 answers, the switch refuses break-glass"
    It does so [on purpose](index.md#break-glass), over SSH and on the console. To use it, take the switch out of the inventory or stop
    port49d: [Get in with break-glass](../../troubleshoot/break-glass.md).

## Load the configuration

Copy the configuration and replace every [placeholder](index.md#placeholders).

=== "TCP (port 49)"

    ```text title="On the device"
    --8<-- "deploy/device-aaa/arista_eos.cfg"
    ```

=== "TLS"

    ```text title="On the device"
    --8<-- "deploy/device-aaa/arista_eos-tls.cfg"
    ```

What it does:

- **Who may log in:** port49 decides. Local accounts count only when no port49d answers.
- **What they may run:** port49 is asked about every command. `enable` asks port49 alone.
- **What port49 records:** every login and command.
- **The console** asks port49 too, unless you add the [optional console lines](#console-lines).

Keep the order. From its last line on, port49 refuses break-glass's commands, so nothing may come after it.

### If you use TLS, do this first

1. Make the switch's private key and a signing request.

    ```text title="On the device"
    security pki key generate rsa 2048 <CERT_ID>.key
    security pki certificate generate signing-request key <CERT_ID>.key parameters common-name <SERVER_NAME>
    ```

2. Have your CA sign the request. Copy the signed certificate, the intermediate and the root into `certificate:`, under the names in the
   file's ssl profile.
3. Set `port` in the configuration to port49d's TLS port. Without it EOS dials 300.
4. Use a server address that port49d's certificate names, or EOS refuses it.
5. Set [`tls_listener.intermediates_file`](../../reference/config/port49d.md#tls_listener-intermediates_file) in `port49d.yaml`, because EOS
   sends only its own certificate.

### Optional: let break-glass in on the console {#console-lines}

Leave these lines out unless you need them. With them, the console doesn't ask port49: any local password works there, and without an enable password `enable` asks for nothing.

Set the switch's own enable password first. Then paste the lines over SSH, in this order:

```text title="On the device"
aaa authentication login console local
aaa authentication enable console local
```

Check on the console that `enable` asks for the password. [All about these lines](../../agents/platforms/arista-eos.md#turn-on-the-console-lines).

## Paste it, step by step

1. Create the break-glass account and the switch's own enable password. Store both together.

    ```text title="On the device"
    enable
    configure
    username <BREAKGLASS_USER> privilege 15 role network-admin secret <a password only you know>
    enable password <a password only you know>
    end
    show running-config | include ^enable password
    ```

    The last command must print a line.

2. Log in over SSH with break-glass from a second window, and keep that session open until the end.
3. Type `enable`, then `configure`. Paste the whole configuration, in its order and without a pause. Then look for refused lines:
    - `port49: this session was not authenticated by port49`: go to [Locked out partway](#locked-out-partway).
    - `% Invalid input`: probably a placeholder wasn't replaced. Correct it and paste the whole configuration again.
4. If the switch isn't in the inventory yet, add it on every port49d it uses ([how](index.md#add-to-the-inventory)). Then wait 1 minute over
   TCP, or 2 minutes over TLS, because the switch may still answer by itself.
5. Log in as a port49 user, and save: run [`port49 login`](../../reference/commands/port49.md#port49-login) and
   [`port49 ssh <SWITCH>`](../../reference/commands/port49.md#port49-ssh), then type `write memory` on the switch. Break-glass can't save.
   Once port49 serves the switch, it refuses break-glass's commands, also in the session you pasted in.

We tested these steps over plain TCP only. On a switch that uses port49 already, paste with a port49 login that may configure it.

## Check that it works

1. In the port49 session, type `show privilege`. An admin sees `Current privilege level is 15`.
2. Find the login in port49's log: a line with `"verdict":"permit"` and your switch's name.

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep '"event":"redeem"'
    ```

    Containers: `docker compose logs port49d` instead of `journalctl`. Helm:
    `kubectl -n port49 logs -l app.kubernetes.io/component=port49d --tail=-1`.

3. Log in with break-glass. The switch must refuse it now. Also
   [test that it gets you in, before you need it](index.md#break-glass-password).

### When port49 can't answer

- **port49d is stopped:** break-glass logs in at once over SSH, with full control. On the console it stays at level 1.
- **port49d can't reach its store:** nobody can do anything over SSH, break-glass included, until port49d stops listening. That takes about
  5 seconds, at most 11.
- **No server answers at all,** as after a power cut: a login takes about 26 seconds and each command 10.
- **Sessions already open** run commands without asking port49.
- **Every local account works at those times.** Once port49 logins and break-glass both work, delete the others.

## Locked out partway

**Can you log in with a port49 account that may configure this switch?**

**Yes.** Log in with it over SSH. If the prompt ends in `>`, type `enable`. It asks for the switch's own enable password, until the enable line of the configuration is in. Then type `configure` and paste the whole configuration again.

**No.** Use break-glass:

1. Take the switch out of the inventory on every port49d it uses. If it comes from NetBox or Nautobot, change it there, or the next sync
   puts the switch back.
2. Check that each port49d has loaded the change: its log says `inventory reloaded`. With fewer than ten devices from NetBox or Nautobot, [approve the removal](../../operate/devices/held-changes.md#allow-a-held-change)
   first. If port49d refuses the change, [raise the limit](../../operate/devices/remove-many.md#a-deliberate-large-removal). Then wait 1 minute over TCP, or 2
   minutes over TLS.
3. Log in over SSH with break-glass. Type `enable`, then `configure`, and paste the whole configuration again.
4. Put the switch back in the inventory, and lower the limit again if you raised it. Go on with step 4 of the paste.

### If you can't take it out of the inventory

In two cases only, stop port49d on every server the switch uses, in place of steps 1 and 2. port49 then works for none of their devices.

- port49d can't reach its store.
- The switch is the only device in the inventory. port49d refuses an empty one.

After the paste, type `end` and save with `write memory` in that session before you start port49d again.

## Turn it off again

!!! warning "Keep your session open until break-glass has logged in again, over SSH and on the console"
    First check that the enable password is set. If you turned the two console lines on, take them off first, the enable line before the
    login line.

1. Take the switch out of the inventory and wait, as in steps 1 and 2 of [Locked out partway](#locked-out-partway).
2. Log in over SSH with break-glass, type `enable`, then `configure`, and enter these lines in this order:

    ```text title="On the device"
    no aaa authorization commands all default group port49 local
    no aaa accounting commands all default start-stop group port49
    no aaa accounting exec default start-stop group port49
    no aaa authentication enable default group port49
    no aaa authorization exec default group port49 local
    no aaa authentication login default group port49 local
    no aaa group server tacacs+ port49
    no tacacs-server host <PORT49_2> vrf <MGMT_VRF>
    no tacacs-server host <PORT49_1> vrf <MGMT_VRF>
    no ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>
    ```

3. Check that break-glass logs in over SSH and on the console, and reaches configuration mode in both.
4. Put your old AAA lines back from the copy you saved, and test your old login.
5. Save with `write memory`. `show startup-config | include tacacs|port49` should print only lines of your own.

## What we haven't tested

- Hardware. We ran vEOS-lab 4.31.2F over plain TCP, and cEOS-lab 4.36.3M over TCP and TLS.
- Pasting over a finished configuration, or over TLS. Saving while port49d is stopped.
- Your old AAA lines after turning port49 off, saving then, a reload, and turning off the TLS configuration.
- A `timeout` or dead-time line.

[Every measurement for Arista EOS](../../agents/platforms/arista-eos.md). The [lab register](../../agents/lab-register.md) says what each L-number tested.

Next: [Set up admin access](../admin-access.md).
