---
title: Set up Juniper Junos
description: Set up a Juniper Junos device so people log in through port49, and what to do when you are locked out partway.
---

# Juniper Junos

Set up a Junos device to use port49 for logins. At login, Junos also gets the person's command rules.

## Before you start

You need:

- An admin login over SSH, and a copy of the running configuration to go back to.
- port49d running, and a [policy](../first-policy.md) that lets you configure this device.
- The device [out of the inventory](../devices/index.md#set-up-later) until step 7 adds it.
- A name and password for [break-glass](index.md#break-glass), the device's own local account. Put the name in
  [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames), or port49's log leaves it out.

!!! warning "While port49 answers, the device refuses break-glass"
    It does so [on purpose](index.md#break-glass). To use break-glass, stop every port49d the device uses:
    [Get in with break-glass](../../troubleshoot/break-glass.md).

### A Junos reply over 255 bytes {#junos-reply-size}

!!! warning "Do this before the steps: a long reply may lock people out"
    At login port49 sends the user's rules in one reply. On hardware, an operator saw users locked out when it was over 255 bytes. Our
    virtual devices took 375, so a test on one proves nothing.

1. Run [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) with your Junos devices in the inventory.

    On **your computer**:

    ```sh title="On your computer, in your policy folder"
    port49 policy test --policy policy.yaml --inventory inventory.yaml --port49d-config port49d.yaml
    ```

2. Find each `the reply is ... bytes`. port49 warns over 255 but sends the reply anyway.
3. Shorten every role that is over: replace a deny with a short list of permits, and test again.
    - `permit: ["show **"]` with `deny: ["show configuration **"]` is 272 bytes.
    - `permit: ["show version", "show interfaces **", "show route **"]` is 118 bytes.

    Don't only remove the deny. That also permits what it denied.

- `the reply is at least` leaves out a name that the test can't know. Add the length of your longest user name.
- Someone who matches several subjects gets one longer reply. To see its size, give one made-up subject all those grants in a copy of the
  policy.

Still over 255? First try that login on spare hardware, with its own broker and store.

### If the device already logs in through port49 {#junos-classes-first}

A change of [`platform_set`](../../reference/config/policy.md#platform_set) or of the device's platform can change what port49 sends to Junos.

!!! warning "First the login classes on every device, then the policy"
    In the other order, people can be locked out or get more rights than before.

1. Print the login classes with the new policy, as in step 4 of [Paste it, step by step](#paste-it-step-by-step).
2. Load and commit them on every device. Until step 3, people may be refused every command.
3. Put the new policy in place on every port49d and broker.
4. Log in as someone with full access and as someone with a limited role.

To go back, do it in reverse: first the old policy, then the old classes. Keep the user `remote`: without it the device ends every new login.

## Load the configuration

Copy the configuration and replace every [placeholder](index.md#placeholders). Use TCP. The device must hold `<SOURCE_ADDRESS>`, or nothing reaches
port49.

=== "TCP (port 49)"

    ```text title="On the device"
    --8<-- "deploy/device-aaa/juniper_junos.set"
    ```

=== "TLS"

    ```text title="On the device"
    --8<-- "deploy/device-aaa/juniper_junos-tls.set"
    ```

What it does:

- **Who may log in:** port49 decides, with `authentication-order tacplus` alone. Never add `password`: someone port49 refuses could then use
  a local one.
- **What they may run:** the device decides, from the rules port49 sends at login. A read-only user can still write a file on the device
  with `| save`.
- **What port49 records:** every login, configuration change and command the device reports.
- **The console:** not tested. Try break-glass there before you count on it.

### If you use TLS, do this first

We have no tested way to put the device's certificate on Junos: our lab used a root shell, which isn't for production. Use TCP on port 49. To try TLS anyway, take Junos 26.2R1 or later on a routing or switching platform, and create the trusted CA group `port49` before you load it. Set
`port` to port49d's TLS port, or Junos dials 49. If you set
[`tls_listener.server_names`](../../reference/config/port49d.md#tls_listener-server_names), list every address the device may dial. port49d
refuses the others.

## Paste it, step by step

1. Create the break-glass account. Junos asks for its password.

    ```text title="On the device"
    configure
    set system login user <BREAKGLASS_USER> class super-user
    set system login user <BREAKGLASS_USER> authentication plain-text-password
    commit
    ```

2. Log in with break-glass from a second window, and keep both sessions open until the end.
3. In the first session, start the load, paste the configuration, and press Ctrl-D on an empty line.

    ```text title="On the device"
    load set terminal
    ```

    `unknown command: #` for every comment line is harmless. After any other error, type `rollback 0`, correct it and load it again.

4. The configuration has no login classes. Print them with
   [`port49 platform export --classes`](../../reference/commands/port49.md#port49-platform-export). `inventory.yaml` must list this device,
   or idle sessions stay open for 12 hours.

    === "systemd"

        On **your computer**:

        ```sh title="On your computer, in your policy folder"
        port49 platform export --classes --port49d-config port49d.yaml --policy policy.yaml --inventory inventory.yaml juniper_junos
        ```

    === "Containers"

        In **the Compose folder**:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose exec -T port49d port49 platform export --classes --port49d-config /etc/port49/port49d.yaml \
          --policy /etc/port49/policy.yaml --inventory /dev/stdin juniper_junos < inventory.yaml
        ```

    === "Helm"

        Changed the policy just now? First [check that the pod has it](../../operate/policy/put-in-place.md).

        **Where you run kubectl and helm**:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec -i port49-port49d-0 -- port49 platform export --classes --port49d-config /etc/port49/config/port49d.yaml \
          --policy /etc/port49/config/policy.yaml --inventory /dev/stdin juniper_junos < inventory.yaml
        ```

    Load the lines it prints the same way (`load set terminal`, Ctrl-D).

5. Read what the commit would change. Nothing has changed yet.

    ```text title="On the device"
    show | compare
    show configuration system tacplus-server | display set
    show configuration system accounting | display set
    ```

6. Commit.

    ```text title="On the device"
    commit
    ```

7. Add the device to the inventory on every port49d it uses ([how](index.md#add-to-the-inventory)).

We tested loading the TCP configuration and running with it, not all steps together.

## Check that it works

1. Log in with [`port49 login`](../../reference/commands/port49.md#port49-login) and
   [`port49 ssh`](../../reference/commands/port49.md#port49-ssh). It must print the output.

    On **your computer**:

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

3. Check that the login order is `tacplus` alone.

    ```text title="On the device"
    show configuration system authentication-order
    ```

4. Log in with break-glass. The device must refuse it now. Also
   [test that it gets you in when port49d is stopped, before you need it](index.md#break-glass-password).

### When port49 can't answer

- **port49d is stopped:** break-glass logs in at once over SSH.
- **port49d can't reach its store:** nobody gets in, break-glass included, until port49d stops listening. That takes about 7 seconds, at
  most 11.
- **No server answers at all,** as after a power cut: a login takes about 6 seconds. Commands don't wait.
- **Sessions already open** go on as before. Junos asks port49 at login, not for each command. If you revoke someone, close their session on
  the device.
- **Every local account works at those times.** Once port49 logins and break-glass both work, delete the others.

## Locked out partway

**Can you log in with a port49 account that may configure this device?**

**Yes,** or you still have a session open. Load the configuration again, read it as in step 5, and commit.

**No.** Use break-glass:

1. Stop every port49d the device uses ([the commands](../../troubleshoot/break-glass.md#no-token-way-in)). port49 then works for none of their
   devices, so do it in a maintenance window. We haven't tested on Junos whether taking the device out of the inventory is enough.
2. Log in over SSH with break-glass, load the configuration again, read it as in step 5, and commit.
3. Start port49d again.

## Turn it off again

!!! warning "We haven't tested taking port49 off a Junos device"
    Keep your session open until break-glass has logged in again, over SSH and on the console.

1. Stop every port49d the device uses, as in [Locked out partway](#locked-out-partway), and log in over SSH with break-glass.

2. Put your old `authentication-order`, `tacplus-server`, `accounting` and `login` lines back from the copy you saved, and remove the
   file's. Keep the break-glass account.
3. Read the change with `show | compare`, then `commit`.
4. Check that break-glass and your old login work over SSH and on the console. Then start port49d again.

## What we haven't tested

- Hardware. We ran vSRX3 21.4R3.15 and vJunos-router 23.4R2-S2.1 and 26.2R1.7, all virtual.
- Whether port49's denies also close NETCONF on SRX hardware, as they did on our virtual devices.
- TLS on SRX, and the certificate step on any device.
- The console, a load that stops partway, and a lockout after the commit.
- Turning port49 off.

[Every measurement for Juniper Junos](../../agents/platforms/juniper-junos.md). [Lab register](../../agents/lab-register.md).

Next: [Set up admin access](../admin-access.md).
