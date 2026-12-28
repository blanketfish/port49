---
title: Get in with break-glass
description: How to log in to a device with its local account when port49 refuses it, cheapest way first.
---

# Get in with break-glass

[Break-glass](../reference/glossary.md) is the device's own local account. A device refuses it as long as a port49d
answers, so that everyone logs in under their own name. To use it, make port49d stop answering for that device.

You need the device's break-glass password, and access to your inventory or to the port49d servers.

**If port49d is already down,** log in with break-glass over SSH now. If its [store is failing](nobody-can-log-in.md#check-port49d),
port49d closes its TACACS+ port by itself: wait 15 seconds and try again. If that is refused for more than a minute, use way 3.

## Ways in, cheapest first {#no-token-way-in}

### 1. The console, if you turned it on

IOS XE, IOS XR and EOS have console lines that let break-glass in at any time. They are off unless you turned them on. If they
are on, log in on the console. It costs no other device anything.

### 2. Take the device out of the inventory

Only this device loses port49. We tested it on IOS XE, IOS XR, NX-OS and EOS. We haven't tested it on Junos or SR Linux: use
way 3 there.

1. [Remove the device](../operate/devices/change.md#remove-a-device). If your devices come from NetBox or Nautobot, remove it
   there, or the next sync brings it back.
2. **NetBox or Nautobot with fewer than ten devices:** [approve the removal](../operate/devices/held-changes.md#allow-a-held-change). Until
   then the device stays in.
3. Wait for `inventory reloaded` in the [log](index.md#read-the-log) of every port49d the device uses. If the log says `refused`,
   [raise the limit](../operate/devices/remove-many.md#a-deliberate-large-removal) for this change. port49 never accepts an empty list, so your only
   device needs way 3.
4. Wait one minute, or two if the device uses TLS. Then log in with break-glass.

!!! warning "Don't restart port49d while its log says a file `is NOT what is serving`"
    A restart loads the refused file without the limit, and can take most of your devices out of port49. Fix the file first.

If the list was reloaded and break-glass is still refused, restart port49d on those servers, one at a time:
`sudo systemctl restart port49d`, `docker compose restart port49d` or `kubectl -n port49 rollout restart statefulset/port49-port49d`. In the
lab we restarted it each time.

### 3. Stop every port49d the device uses

This works on every platform.

!!! warning "This reaches every device those port49d serve"
    Until you start them again, nobody can log in with a token on any of those devices. In sessions that are already open, IOS XE
    refuses every command. EOS and NX-OS run commands without asking port49, so its policy stops nobody there.

=== "systemd"

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo systemctl stop port49d
    ```

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose stop port49d
    ```

=== "Helm"

    Do this in every cluster the device uses. If Argo CD or Flux manages the release, pause its sync first, or it starts the
    pods again. We haven't tested these two commands: `argocd app set <app> --sync-policy none` (note the old policy), or
    `flux suspend helmrelease <name> -n <namespace>`.

    **Where you run kubectl and helm**, run these. Write down the number the first command prints:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 get statefulset/port49-port49d -o jsonpath='{.spec.replicas}{"\n"}'
    kubectl -n port49 scale statefulset/port49-port49d --replicas=0
    kubectl -n port49 wait --for=delete pod -l app.kubernetes.io/name=port49,app.kubernetes.io/instance=port49,app.kubernetes.io/component=port49d --timeout=3m
    ```

    Log in only when the third command has returned. Until then port49d still answers.

Then log in with break-glass over SSH.

## Put things back

- **Way 2:** add the device again, and lower the limit if you raised it.
- **Way 3:** start port49d with `sudo systemctl start port49d` or `docker compose start port49d`. With Helm, **where you run kubectl and helm**, scale back to the
  number you wrote down and turn the sync on again:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 scale statefulset/port49-port49d --replicas=<replicas>
    kubectl -n port49 rollout status statefulset/port49-port49d
    ```

For about a minute, a device may still refuse tokens and accept break-glass. Then log in with
[`port49 ssh`](../reference/commands/port49.md#port49-ssh) to check. [Change the break-glass
password](../install/device/index.md#break-glass-password) if people shared it.

## What differs per platform

| Platform | Good to know |
|---|---|
| IOS XE, NX-OS | The console works too once port49d is stopped. |
| IOS XR | The same. While port49d is down, XR accepts any local account's password, so keep no other local accounts. |
| EOS | Use SSH. The console stops at level 1 and refuses `enable`, unless you turned the console lines on. |
| Junos, SR Linux | SSH works. We haven't tested the console. |

While only the store is failing, NX-OS lets break-glass in and refuses its commands, and EOS throws it out again. Wait until
port49d has closed its port.

### If no port49d answers at all {#no-answer}

A stopped port49d refuses the connection, so the device moves on at once. A machine that is off, or a firewall that drops packets,
gives no answer, and the device waits. **Give an IOS XE login two minutes before you decide it doesn't work.**

| Platform | Break-glass login | Each command |
|---|---|---|
| IOS XE | 10 to 80 seconds | about 10 seconds |
| NX-OS | about 13 seconds | about 11 seconds |
| EOS | about 26 seconds | about 10 seconds |
| Junos (vSRX) | about 6 seconds | no wait |
| IOS XR | under 1 second, if it had already given up on the servers | no wait |

We measured this over plain TCP. SR Linux isn't tested.

All timings, and how we tested them, are in [Problems: every case](../agents/problems.md#break-glass-timings).
