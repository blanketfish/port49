---
title: Get in with break-glass
description: How to log in to a device with its local account when port49 refuses it, and what each platform does.
---

# Get in with break-glass

Use this page when a device refuses its local account (the [break-glass](../start/words-we-use.md) login) and
you need to get in. port49 refuses the local account while a port49d answers, so that everyone logs in under
their own name. To get in, make port49d stop answering for that device.

You need two things at hand: the break-glass password of the device, and a way to reach either the port49d
servers or your inventory. If you don't know whether port49d is healthy, run
[the check on the start page](index.md#check-port49d) first. Nobody can get a token?
That is [a different case](nobody-can-log-in.md#nobody-can-get-a-token).

## Ways in, cheapest first {#no-token-way-in}

Use the first one your platform allows.

1. **Use the console, where you turned the console lines on (IOS XE, IOS XR or EOS).** Break-glass works there
   while port49d runs, and no other device loses anything
   (the console sections of the [IOS XE](../reference/platforms/cisco-ios-xe.md#the-console),
   [IOS XR](../reference/platforms/cisco-ios-xr.md#console-lines) and [EOS](../reference/platforms/arista-eos.md#turn-on-the-console-lines) pages). As
   shipped, the lines are off: the IOS XE, IOS XR and NX-OS consoles refuse break-glass while port49d answers,
   and the EOS console can't log in at all. We measured the XR lines on XRd only, not on a hardware router.
2. **Take the device out of the inventory** on every port49d it uses. This costs only that device. We measured it
   on IOS XE, EOS, NX-OS and IOS XR. We haven't tested it on Junos or SR Linux.
    - How: [Remove a device](../operate/devices/change.md#remove-a-device). If the inventory comes from NetBox or
      Nautobot, change it there, or the next sync puts the device back.
    - Wait for `inventory reloaded` in each port49d's [log](index.md#read-the-log), then a minute (two over TLS). In the lab we waited a
      minute after restarting port49d with the device removed. We did not test a running port49d that reloads the
      list, and the devices' own waiting times are not measured.
    - A reload that removes more than 10% of the devices is refused, and so is the sync that comes before it.
      An inventory file lets one removal pass while another device stays. A synced inventory (NetBox or Nautobot) of
      fewer than ten devices refuses even one removal. Then raise the limits for
      this change, in the order that [the removals page](../operate/devices/remove-many.md#a-deliberate-large-removal)
      gives: the inventory service's `safety.max_removed_percent` first (if the devices come from NetBox or
      Nautobot), then port49d's `inventory.max_removed_percent`. Lower them again afterwards.
    - If `inventory reloaded` has appeared and break-glass is still refused, restart port49d on those servers,
      one at a time. It already has the new list, so the restart changes nothing about it. It takes a few
      seconds, until [the check](index.md#check-port49d) says `serving`. While it restarts, a device that has only
      that one server uses its local login. Restart it like this:

        === "systemd"

            ```sh title="On the port49d server"
            sudo systemctl restart port49d
            ```

        === "Containers"

            ```sh title="On the port49d server, in the Compose folder"
            docker compose restart port49d
            ```

        === "Helm"

            ```sh title="Where you run kubectl and helm"
            kubectl -n port49 rollout restart statefulset/port49-port49d
            kubectl -n port49 rollout status statefulset/port49-port49d
            ```

            With another release name, replace `port49-` at the start of each name.

    - **If port49d's log says the refused file "is NOT what is serving", do not restart it.** A restart loads that
      inventory without the 10% check, and it can take most of the fleet out of service. Fix or revert the
      inventory file first.
    - port49d never accepts an empty inventory, so a fleet of one device needs step 3.
3. **Stop every port49d in that device's server list**, then log in with break-glass. Run this on each port49d
   server (systemd, containers), or in every cluster the device uses (Helm). On Junos and SR Linux this is the
   only way we tested.

    !!! warning "What this step costs"
        This step reaches every device that uses those port49d, not only the one you want. While they are stopped,
        people with a valid token cannot log in on any of those devices.

        On IOS XE, a command typed in a session that is already open is refused (`% Authorization failed.`) while
        port49d is down. On EOS and NX-OS, commands in open sessions run without port49 being asked, so port49's
        policy doesn't stop anyone there until port49d is back. (We tested a permitted command, not a denied one.)
        Step 2 costs only that device. Don't stop every port49d of the fleet to reach one device if step 1 or 2 works.

    === "systemd"

        ```sh title="On the port49d server"
        sudo systemctl stop port49d
        ```

    === "Containers"

        Run this in the Compose folder.

        ```sh title="On the port49d server"
        docker compose stop port49d
        ```

    === "Helm"

        The commands use the release `port49` in the namespace `port49`. With another release name, replace `port49-` at
        the start of each name. Do this in every cluster the device's server list uses.

        **First, if Argo CD or Flux manages the release, pause its sync**, or it starts the pods again. Where you run
        kubectl and helm, run `argocd app set <app> --sync-policy none` or `flux suspend helmrelease <name> -n <namespace>`.
        Note the Argo CD sync policy first (`argocd app get <app> -o json`), because you put it back at the end. We haven't
        tested these commands. The [Velero restore steps](https://github.com/blanketfish/port49/blob/main/deploy/helm/port49/examples/velero/README.md)
        say what to do for a parent Application or an ApplicationSet.

        Then write down how many replicas run, so that you can put them back, and stop them:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 get statefulset/port49-port49d -o jsonpath='{.spec.replicas}{"\n"}'
        kubectl -n port49 scale statefulset/port49-port49d --replicas=0
        kubectl -n port49 wait --for=delete pod -l app.kubernetes.io/name=port49,app.kubernetes.io/instance=port49,app.kubernetes.io/component=port49d --timeout=3m
        ```

        port49d still answers for about 15 seconds after the scale and refuses break-glass meanwhile: log in only
        when the third command has returned.

        To start them again, with the number you wrote down in place of `<replicas>`:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 scale statefulset/port49-port49d --replicas=<replicas>
        kubectl -n port49 rollout status statefulset/port49-port49d --timeout=10m
        ```

        If your load balancer gives the device no answer instead of refusing the connection, the device waits:
        see [the waits](#no-answer).

When you are done, put things back:

- Start port49d again: `sudo systemctl start port49d`, `docker compose start port49d`, or the second block of
  the Helm tab. Then turn the GitOps sync on again: `argocd app patch <app> --type merge -p '{"spec":{"syncPolicy":{"automated":<noted JSON>}}}'`
  with the policy you noted, or `flux resume helmrelease <name> -n <namespace>`.
- Or put the device back in the inventory, and lower the 10% limit again if you raised it.

## What each platform does

While a port49d answers, every platform refuses break-glass. Once port49d no longer answers, find your platform.
A port49d whose store is failing closes its listeners after about 5 seconds (at most 11), and that is the wait
in the middle column.

| Platform | How you get in once port49d no longer answers | On the console |
|---|---|---|
| IOS XE | At once when port49d is stopped. After about 5 seconds when its store is failing. | Refused while port49d answers or its store is failing. Works at level 15 once port49d is stopped. |
| NX-OS | At once when port49d is stopped. After about a second when its store is failing. | Refused while port49d is healthy. Works when port49d is stopped or its store is failing. |
| EOS | At once when port49d is stopped. After about 5 seconds when its store is failing. Full control. | With the console lines off, it can't log in while port49d runs. Once port49d is stopped or its store is failing it logs in at level 1 only, and `enable` is refused. Turn the console lines on, and it gives full control at all times. |
| IOS XR | At once when port49d is stopped. After about 6 seconds when its store is failing. If it is still refused after 15 seconds, stop port49d. | Refused while port49d answers or its store is failing. Works once port49d is stopped. After the listeners close: not tested. |
| Junos | At once when port49d is stopped. After about 5 seconds when its store is failing (at most 11). | Not tested. Test it before you rely on it. |
| SR Linux | At once when port49d is stopped. After about 2 seconds when its store is failing. | Not tested. Test it before you rely on it. |

Notes:

- **NX-OS and EOS while port49d's store is failing:** NX-OS lets you log in over SSH and refuses every command.
  EOS lets you in, then throws you out.
- **Junos** with `authentication-order tacplus password` accepts the local password after port49d says no. The file as shipped doesn't do that, and must not: with `tacplus` alone, a refusal is final.
- **With the console lines on,** any local account's password works there. port49 is not asked, so it decides and records nothing,
  though the device's own accounting may still log the session
  (see [IOS XE](../reference/platforms/cisco-ios-xe.md#the-console), [IOS XR](../reference/platforms/cisco-ios-xr.md#console-lines) and [EOS](../reference/platforms/arista-eos.md#turn-on-the-console-lines)).

!!! warning "IOS XR accepts any local password during its window"
    While IOS XR answers locally after failures, it accepts the password of any local account, including one
    port49 denies. Keep only break-glass accounts local on XR.

### If no port49d answers at all {#no-answer}

A power cut, a dead link or a firewall that drops packets gives the device no answer. A stopped port49d
refuses the connection at once. Break-glass got in on every platform we measured, after the waits below. On IOS
XE give a login two minutes before you decide it does not work. We haven't tested SR Linux, the TLS files, or
the console this way, except on XRd.

| Platform | Login | Each command after it |
|---|---|---|
| IOS XE | 10 to 80 seconds | about 10 seconds |
| NX-OS | about 13 seconds | about 11 seconds |
| EOS | about 26 seconds | about 10 seconds |
| Junos (vSRX) | about 6 seconds | no wait |
| IOS XR | under 1 second, if the device had already marked both servers dead | no wait |

IOS XR skips servers it has marked dead. How long it keeps skipping them is not measured.

### If one port49d is silent and one is healthy {#one-silent}

Break-glass is refused, because a port49d answered. A person with a token gets in. The times are what you see
before the refusal:

| Platform | A token login | Each command | Break-glass is refused after |
|---|---|---|---|
| IOS XE | under 1 second | no wait | about 6 seconds |
| NX-OS | 6 to 10 seconds | about 6 seconds | about 13 seconds |
| EOS | under 1 second | no wait | at once |
| Junos (vSRX) | about 3 seconds | no wait | about 13 seconds |
| IOS XR | about 1 second | no wait | about 2 seconds |

### Just after port49d came back {#just-came-back}

For a while the device refuses token logins before it asks port49d again. Break-glass works meanwhile.
IOS XE: about 17 to 39 seconds over TCP, and 57 to 67 seconds over TLS (measured once). IOS XR: 24 to 51 seconds
after a stop ([L88](../reference/lab-register.md#l88)), about 26 seconds after a silent server ([L103](../reference/lab-register.md#l103)). EOS: a token login got in after about 6 seconds, NX-OS after about 8.

??? info "How we tested this"
    - Helm: in our kind test (a NodePort service with `externalTrafficPolicy: Local`) the device's connection was
      refused at once after the scale to 0, with and without `autoscaling.enabled`. With the autoscaler on, the
      HorizontalPodAutoscaler stops adjusting a target set to 0, so it does not start the pods again. The chart's
      PodDisruptionBudget limits evictions, and a scale to 0 is not one. Behind your own load balancer, and on
      SR Linux, we haven't tested it. Break-glass worked in both cases on IOS XE, NX-OS, EOS, Junos and IOS XR.
    - Break-glass once port49d stopped or closed its listeners: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-arista_eos.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_nxos.md), [Junos vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vsrx.md), [vJunos](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vjunos-router.md), [SR Linux](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux.md).
    - A refusal or a login while port49d reports a problem: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_iosxe.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-cisco_nxos.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-arista_eos.md), [vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-error-juniper_vsrx.md).
    - The consoles: [EOS, lines off](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md), [EOS, lines on](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L97-arista_eos.md), [EOS, device removed](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-arista_eos.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md), [IOS XR, lines on](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console-lines.md), [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md), [IOS XE, lines on](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-console-lists-cisco_iosxe.md).
    - Taking the device out of the inventory (each time by restarting port49d with the device removed): [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-cisco_iosxe.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L98-arista_eos.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd.md).
    - The waits when no port49d answers: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_iosxe.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_nxos.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-arista_eos.md), [vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-juniper_vsrx.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-both-silent-cisco_xrd.md). One silent, one healthy, and just after port49d came back: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_iosxe.md), [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_nxos.md), [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-arista_eos.md), [vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-juniper_vsrx.md), [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L103-first-silent-cisco_xrd.md). The 57 to 67 seconds over TLS is from [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L73-cisco_iosxe.md).
