---
title: Set up Juniper Junos
description: Set up a Juniper Junos device so people log in through port49, and what to do when you are locked out partway.
---

# Juniper Junos

## Before you start

This page sets up a Juniper Junos device so people log in through port49, and port49 decides what each may do. It is the [Set up a device](index.md) step of the install and ends when the device works.

You need:

- SSH access to the device.
- One running port49d server, or two. Leave the device out of the inventory until the step that adds it ([why and how](../devices/index.md#set-up-later)).
- Junos 26.2R1 or later on a routing and switching platform, if you want TLS (but read the warning below first).
- The break-glass account's name in [`decision_log.local_usernames`](../../reference/config/port49d.md#decision_log-local_usernames) in `port49d.yaml`. Without it, port49's log leaves that name out.

!!! warning "Junos over TLS: we have no tested way to put the device's certificate on it"
    Use TACACS+ on port 49 (`juniper_junos.set`). The TLS file needs the CA files and the device's own certificate and key on the device. Our lab put them there through a root shell
    that you shouldn't use on a production device. We haven't tested the documented way, which goes through Junos's PKI store.

!!! warning "While port49 answers, the device refuses break-glass"
    [Break-glass](index.md#break-glass) is the device's own local account, and port49 refuses it on purpose, so that everyone logs in under their own name. If port49 answers with an error, the error is final: break-glass waits until port49d closes its listener, about 6 seconds. [Get in with break-glass](../../fix/break-glass.md) has what to do.

### A Junos reply over 255 bytes {#junos-reply-size}

On Junos hardware, a login reply over 255 bytes may lock the user out. This section shows how to find roles that are too long
and how to shorten them. At the end [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) reports no reply over 255 bytes.

`port49 policy test` prints the size of each reply to a device that gets its rules at login, such as `the reply is 272 bytes`.
It warns over 255. It takes very little: a role with `permit: ["show **"]` and `deny: ["show configuration **"]` is 272 bytes
on `1.3.0`. On `1.0.0` port49 sends nothing for it.

!!! warning "Unmeasured: a reply over 255 bytes on hardware"
    The limit comes from a production report on Junos hardware, and we don't know which total counts. port49 counts the whole
    body of the reply: 6 bytes, 1 for each attribute, and the attributes. We saw no lock-out on two virtual images
    ([every measurement](../../agents/platforms/juniper-junos.md)).

#### Shorten the role

Replace the deny with a short list of permits. `permit: ["show version", "show interfaces **", "show route **"]` is 118
bytes. Don't only remove the deny: that also permits what it denied.

If you can't shorten it, try it apart from the live system, with its own broker and store, and one hardware device. Log in as
that user with another session open and the console at hand. If the login fails, don't deploy that policy. A second port49d
on the live store proves nothing, because the live broker decides what is sent.

#### Reading the number

- `the reply is at least` means that a name is sent which `policy test` can't know, such as the user name of someone in a
  directory group. Add its length yourself.
- If your `port49d.yaml` lists `juniper_junos` or a Junos platform of your own under
  [`session.ceiling_warning_platforms`](../../reference/config/port49d.md#session-ceiling_warning_platforms), port49 adds a warning of up to 52 bytes in a login. It does that shortly before the session ends. Run `policy test` with `--config port49d.yaml`, and
  it counts the warning too. Junos didn't show that warning in our tests, so you lose nothing if you take Junos off that
  list.
- Someone who matches several subjects gets one reply made from all of them, and `policy test` can't add it up. To see its
  size, work on a scratch copy of the policy. Add one made-up subject with an `identity:` and a `username:` as long as that
  person's, copy every grant of those subjects to it, and run `policy test`. Don't deploy that copy.

## Load the configuration

Load one file from `deploy/device-aaa/` with `load set terminal`:

- [`juniper_junos.set`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/juniper_junos.set) uses TACACS+ on port 49.
- [`juniper_junos-tls.set`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/juniper_junos-tls.set) uses TLS.

Replace every placeholder first. The [placeholders table](index.md#placeholders) says what each one is, and which lines to delete if you have one port49d server. `source-address` must be an address the device holds on that routing instance.

What the file does, in the order it does it:

- **Who may log in:** `authentication-order tacplus` alone. Don't list `password` after it: a login that port49 denies would fall through to the local password.
- **Where port49 is:** one or two servers, each with a routing instance and a source address. Over TLS they also carry the port and the certificate lines.
- **What port49 hears:** an accounting destination for each server, so records leave the device. It needs the routing instance too.
- **The break-glass account** has `class super-user`. You set its password by hand.

!!! warning "A reply over 255 bytes may lock people out"
    On hardware, a longer reply locked users out. port49 does not cap the total reply: `port49 policy test` only warns when one is over 255 bytes. Fix every such warning, and test long policies on your own hardware before you rely on them. [A Junos reply over 255 bytes](#junos-reply-size) explains it.

The login classes and the remote template user are not in the files. Step 4 below prints them with [`port49 platform export --classes`](../../reference/commands/port49.md#port49-platform-export). It runs inside the port49d server or its container, where the command and `port49d.yaml` are. It prints `set` and `delete` lines on standard output, and no secret is read.

### If you use TLS, do this first

The TLS file needs trust files and a client key on the device, and we have no tested way to install them (see the warning at the top). If you try the PKI store anyway, the file's own comments say what to create first. Always set the port in the file to port49d's TLS port: without it the device dials 49.

If you set [`tls_listener.server_names`](../../reference/config/port49d.md#tls_listener-server_names) on port49d, list every address the device may dial, or leave it unset. The device sends the server's address as the name, and port49d refuses a name it wasn't given.

## Paste it, step by step

1. Log in with the admin account you use today, and enter configuration mode.

    ```text title="On the device"
    configure
    ```

2. Create the break-glass account. No file holds its password, and the account can't log in until you set one by hand.

    ```text title="On the device"
    set system login user <BREAKGLASS_USER> class super-user
    set system login user <BREAKGLASS_USER> authentication plain-text-password
    commit
    ```

3. Tell the device to take lines you paste. Junos answers `unknown command: #` to every comment line. That is harmless. After any other error, type `rollback 0` and find the cause before you commit.

    ```text title="On the device"
    load set terminal
    ```

    Then paste the file, and press Ctrl-D on an empty line to end the paste.

4. Print the login classes port49 needs. Give the command your policy and an inventory file that lists this device: without them, every class gets the
   default 12-hour idle time, longer than a policy with `max_session_age: 8h` allows. `inventory.yaml` is the file from
   [step 1 of Write your first policy](../first-policy.md), with this device in it. Then paste the classes the same way: `load set terminal`, the lines, and Ctrl-D.

    === "systemd"

        Run it in your policy repository, where `policy.yaml`, `inventory.yaml` and the copy of `port49d.yaml` are:

        ```sh title="In your policy repository"
        port49 platform export --classes --config port49d.yaml --policy policy.yaml --inventory inventory.yaml juniper_junos
        ```

    === "Containers"

        ```sh title="On the port49d server, in the Compose folder"
        docker compose exec -T port49d port49 platform export --classes --config /etc/port49/port49d.yaml \
          --policy /etc/port49/policy.yaml --inventory /dev/stdin juniper_junos < inventory.yaml
        ```

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 exec -i port49-port49d-0 -- port49 platform export --classes --config /etc/port49/config/port49d.yaml \
          --policy /etc/port49/config/policy.yaml --inventory /dev/stdin juniper_junos < inventory.yaml
        ```

5. Read the candidate. `show | compare` lists what the commit would change. Nothing has changed on the device yet.

    ```text title="On the device"
    show | compare
    show configuration system tacplus-server | display set
    show configuration system accounting | display set
    ```

6. Commit.

    ```text title="On the device"
    commit
    ```

7. [Add the device to the inventory](index.md#add-to-the-inventory) on every port49d it uses.

These steps were tested by loading the whole file and taking it back with `rollback 0`. Nothing changes before a `commit`, which is why the commit comes last.

## Check that it works

1. Check that the order is `tacplus` alone.

    ```text title="On the device"
    show configuration system authentication-order
    ```

2. Log in as a port49 user ([`port49 login`](../../reference/commands/port49.md#port49-login), then [`port49 ssh`](../../reference/commands/port49.md#port49-ssh)). You should get in, with what your policy allows.

    ```sh title="On your workstation"
    port49 login
    port49 ssh <DEVICE> -- show version
    ```

3. Check that port49d saw the login. Look for a `redeem` record with `"verdict":"permit"` (with containers or Helm, read the port49d container's log instead).

    ```sh title="On the port49d server"
    sudo journalctl -u port49d -b | grep '"event":"redeem"'
    ```

4. Check that the device refuses break-glass over SSH while port49d answers. That is correct. Also test that it gets you in when port49d is stopped, before you need it: [how to test it](index.md#break-glass-password).

An open shell keeps its access until logout. Junos asks port49 again only if `authorization-time-interval` is set, and then it asks once. If you revoke someone, close the session on the device.

## Locked out partway

**Can you log in with a port49 account that may configure this device?**

**Yes.** Log in, load the file again, read it with the commands in step 5 above, and commit.

**No.** Stop every port49d the device uses, so that break-glass can log in. Stopping port49d takes port49 away from every device it serves, so do it in a maintenance window. [The steps are in troubleshooting](../../fix/break-glass.md#no-token-way-in).

Keep a session open until a port49 user has logged in, and don't `commit` a candidate you haven't read with those commands.

## Turn it off again

We haven't tested taking port49 off a Junos device, and we haven't tested whether taking the device out of the inventory lets break-glass in on Junos. What we measured is stopping every port49d the device uses: break-glass logs in then, but port49 stops serving every device those servers serve. Keep a session open.

## What we haven't tested

- A load that stops partway, a lockout after the commit, and taking port49 off.
- The Junos console.
- Pasting on a device that already uses port49.
- The certificate enrolment through the PKI store, and whether SRX speaks TLS.
- A reply over 255 bytes on hardware: see the warning before [Paste it](#paste-it-step-by-step).
- A readonly user can write a file with `| save`. Keep that in mind when you grant readonly.
- Hardware and other releases. We tested vSRX3 21.4R3.15 and vJunos-router 23.4R2-S2.1 and 26.2R1.7, all virtual.

[How Juniper Junos behaves, and how we tested it](../../agents/platforms/juniper-junos.md) has every measurement behind this page.
