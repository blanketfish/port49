---
title: Nokia SR Linux
description: Set up a Nokia SR Linux device so people log in through port49, and what it does not send.
---

# Nokia SR Linux

## What you'll have and what you need

This page sets up a Nokia SR Linux device so people log in through port49. port49 decides who gets in and at which privilege level, 1 or 15. It takes about ten minutes.

!!! warning "SR Linux sends no command authorization to port49"
    port49's command policy does not apply on SR Linux. A command the policy would deny still runs, and the roles on the device decide what a user may run. Accounting start and stop records still reach port49.

You need:

- SSH access, and a local [break-glass](../../concepts/index.md#glossary) account: the device's own login for when port49 can't answer.
- Two running port49d servers, with the device in the inventory.
- A `platforms:` block for SR Linux in your policy file.
- We tested SR Linux 26.7.2-519 in a container, over TACACS+ on port 49 only. There is no TLS file for this platform. We haven't tested other releases or hardware.

## The configuration to load

Load [`nokia_srlinux.cli`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/nokia_srlinux.cli) and replace each placeholder. The [placeholders table](index.md#placeholders) says what each one is.

Then add the [`policy-platforms.yaml`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/policy-platforms.yaml) block to your policy file. Without it every login is refused, because platform set 1.4.0 has no `nokia_srlinux` adapter. [Platform sets](../platform-sets.md) says how platform sets work.

These lines do the work:

```text
authentication {
    exit-on-reject true
    authentication-method [
        port49
        local
    ]
}
authorization {
    role p49-read {
        services [ cli ]
        tacacs {
            priv-lvl 1
        }
    }
    role p49-admin {
        services [ cli ]
        tacacs {
            priv-lvl 15
        }
    }
}
server-group port49 {
    type tacacs
    tacacs {
        priv-lvl-authorization true
    }
}
```

Keep three settings. `priv-lvl-authorization true`: the default is false, and then the device asks port49 nothing, so every user gets what the device grants. `exit-on-reject true`: a port49 deny is then final, and costs one thing: the break-glass account is refused while port49 is up. `services [ cli ]` on every role you map: a role with no service grants nothing, and the session closes.

The operator level maps to priv-lvl 1, so an operator is read-only here. We measured only levels 1 and 15.

## Paste it, step by step

1. Set the break-glass account's password by hand. No file holds one.
2. Set `source-address` to an address configured on an interface of the network instance. The device's management address is learned by DHCP, and the commit refuses it. In the lab, one commit deleted the dhcp-client and set a static address.
3. Load the file and `commit`.
4. Add the device to the inventory on every port49d it uses.

We haven't tested a paste that stops partway, or a device that already has the file.

## Check that it works

1. Log in over SSH as a port49 user. You should get in at the level your policy gives.
2. Try break-glass over SSH. While port49 is up and denies it, the device refuses it. That is correct.

## Locked out partway

We haven't tested a lockout after the commit. Keep a session open until a port49 user has logged in. If you are locked out, stop every port49d the device uses: break-glass logs in then.

!!! warning "Stopping port49d takes port49 away from every device it serves"
    Do it in a maintenance window.

## What happens when port49 is down

Break-glass logs in in every case we measured, except one: it is refused while port49 is up and denies it.

| What you see | How long | What to do |
|---|---|---|
| port49d is stopped. Break-glass logs in in 50 ms. | Until port49d runs | Use break-glass. Start port49d. |
| port49d has closed its listeners. Break-glass logs in in 2.4 seconds, and a command runs. | Until the store is back | Use break-glass. |
| The store is hung. Break-glass logs in at once, in 2.9 seconds. | Until the store is back | Use break-glass. |
| No port49d answers at all (power cut, dead link). | Not measured | We haven't tested this on SR Linux. |

We haven't tested the console, or a session that was already open when port49 stopped. [Troubleshooting](../../operate/troubleshooting/index.md#break-glass-does-not-work) has the rest.

## Turning it off again

We haven't tested taking port49 off an SR Linux device. Take the device out of the inventory first, and keep a session open.

## Problems you may see

| What you see | Why | What to do |
|---|---|---|
| Every login is refused. | The policy has no `platforms:` block for SR Linux, or a role has no `services`. | Add the block, and `services [ cli ]` on each role. |
| A user gets more than the policy allows. | `priv-lvl-authorization` is false, so the device asks port49 nothing. We haven't measured what that grants, but the image's own YANG says full admin. | Set it to `true`. |
| A person port49 denies still gets in. | `exit-on-reject` is false and the device has a local account for them. | Set `exit-on-reject true`. |
| The commit refuses `source-address`. | The management address is learned by DHCP. | Set a static address in the same commit that deletes the dhcp-client. |
| A TLS profile sends plain TACACS+ to the TLS port. | We saw it on 26.7.2, with no error logged. | Stay on port 49 with the shared key. |

For the measurements behind this page, see [How Nokia SR Linux behaves, and how we tested it](nokia-sr-linux-details.md).
