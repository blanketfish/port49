---
title: Get in with break-glass
description: How to log in to a device with its local account when port49 refuses it, and what each platform does.
---

# Get in with break-glass

Use this page when a device refuses its local account (the [break-glass](../start/words-we-use.md) login) and
you need to get in. port49 refuses the local account while a port49d answers, so that everyone logs in under
their own name. To get in, make port49d stop answering for that device.

If you don't know whether port49d is healthy, run [the check on the start page](index.md#check-port49d) first.
Nobody can get a token? That is [a different case](nobody-can-log-in.md#nobody-can-get-a-token).

## Ways in, cheapest first {#no-token-way-in}

Use the first one your platform allows.

1. **Use the console, where you turned the console lines on (EOS, or IOS XE).** Break-glass works there while
   port49d runs, and no other device loses anything
   ([Enable and the console](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md)). As
   shipped, the IOS XE, XR and NX-OS consoles refuse it while port49d answers.
2. **Take the device out of the inventory** on every port49d it uses. We measured this on IOS XE, EOS, NX-OS
   and IOS XR, by restarting port49d with the device removed. We haven't tested it on Junos or SR Linux, and we
   haven't tested a running port49d that reloads the list.
    - If the inventory comes from NetBox or Nautobot, change it there, or the next sync puts the device back.
    - Wait for `inventory reloaded` in each port49d's log. Then break-glass logs in after 1 minute over TCP, or
      2 minutes over TLS.
    - In a fleet of fewer than ten devices, the 10% limit refuses the removal:
      [raise it for this change](../admin/inventory-removals.md#a-deliberate-large-removal).
    - port49d never accepts an empty inventory, so a fleet of one device needs step 3.
3. **Stop every port49d in that device's server list**, then log in with break-glass. Run this on each port49d
   server (systemd, containers), or in every cluster the device uses (Helm). On Junos, SR Linux and IOS XR this is
   the way we measured.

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

        `<release>` is your Helm release name and `port49` the namespace of the chart. Do this in every cluster
        the device's server list uses.

        **First, if Argo CD or Flux manages the release, pause its sync**, or it starts the pods again. The
        commands are in the [Velero restore steps](https://github.com/blanketfish/port49/blob/main/deploy/helm/port49/examples/velero/README.md)
        (the part on a GitOps controller). We haven't tested them here.

        Then write down how many replicas run, so that you can put them back, and stop them:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 get statefulset/<release>-port49d -o jsonpath='{.spec.replicas}{"\n"}'
        kubectl -n port49 scale statefulset/<release>-port49d --replicas=0
        kubectl -n port49 wait --for=delete pod -l app.kubernetes.io/name=port49,app.kubernetes.io/instance=<release>,app.kubernetes.io/component=port49d --timeout=3m
        ```

        port49d still answers for about 15 seconds after the scale (`port49d.preStopSeconds`) and refuses
        break-glass meanwhile: log in only when the third command has returned.

        To start them again, with the number you wrote down in place of `<replicas>`:

        ```sh title="Where you run kubectl and helm"
        kubectl -n port49 scale statefulset/<release>-port49d --replicas=<replicas>
        kubectl -n port49 rollout status statefulset/<release>-port49d --timeout=10m
        ```

        With `autoscaling.enabled`, the HorizontalPodAutoscaler `<release>-port49d` stops adjusting a
        target set to 0 until you set it above 0 again ([Kubernetes](https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/)),
        so it does not start the pods again. The chart's PodDisruptionBudget limits evictions. A scale to 0 is
        not one.

        Depending on your load balancer, the device's connection is refused or gets no answer. Break-glass works
        in both cases on IOS XE, NX-OS, EOS, Junos and IOS XR. We haven't tested SR Linux for this. With no
        answer, the device waits: see [the waits](#no-answer). In our kind test (a NodePort,
        `externalTrafficPolicy: Local`) the connection was refused at once, with and without the autoscaler.
        Behind your own load balancer we haven't tested it.

When you are done, put things back:

- Start port49d again: `sudo systemctl start port49d`, `docker compose start port49d`, or the second block of
  the Helm tab. Then turn the GitOps sync on again, as step 11 of the Velero steps says.
- Or put the device back in the inventory, and lower the 10% limit again if you raised it.

!!! warning "What step 3 costs"
    Step 3 reaches every device that uses those port49d, not only the one you want. While they are stopped,
    people with a valid token cannot log in on any of those devices.

    Commands in open sessions are decided as each platform does when port49 is gone. IOS XE refuses them. EOS
    and NX-OS decide them locally, so a command port49 would deny is then allowed. Step 2 costs only that
    device. Don't stop every port49d of the fleet to reach one device if step 1 or 2 works.

## What each platform does

Find the platform. The first column is what you see while port49d runs normally. The others are what happens
once you have made port49d stop answering.

| Platform | While port49d answers | After port49d is stopped | After port49d closed its listeners | On the console |
|---|---|---|---|---|
| IOS XE | Refuses break-glass. | Takes it in 20 to 30 ms. | Takes it in under a second. | Refuses it while port49d answers. Takes it, at level 15, once port49d is stopped. |
| NX-OS | Refuses it over SSH. | Takes it over SSH and on the console in under a second. | Takes it in about 1 second. | Refuses it while port49d is healthy. Takes it when port49d is stopped. |
| EOS | Refuses it over SSH. | Takes it in 60 ms (vEOS) to 2.4 s (cEOS), with full control. | Takes it in 150 ms to 2.5 s. | Takes it at level 1 only. `enable` is refused. |
| IOS XR | Refuses it over SSH and on the console. | Takes it in 120 ms, on SSH and on the console. | Takes it over SSH after about 5.6 s. | Refuses it while port49d answers. Not tested after the listeners closed. |
| Junos | Refuses it with `authentication-order tacplus` alone, as the shipped file sets. | Takes it in 20 to 40 ms. | Takes it in under 200 ms. | Not tested. Test it before you rely on it. |
| SR Linux | Refuses it with `exit-on-reject true`. | Takes it in 50 ms. | Takes it in about 2.4 s. | Not tested. Test it before you rely on it. |

Notes:

- **port49d has a problem and says so** (its store fails, `/readyz` says `waiting for the store`). IOS XE,
  Junos and IOS XR then refuse everyone, break-glass too, until port49d closes its listeners. That takes about
  5.5 seconds (at most 10.5 seconds) at the defaults. NX-OS lets you log in over SSH and refuses every
  command, and the NX-OS console works. EOS lets you in, then throws you out.
- **Junos** with `authentication-order tacplus password` accepts the local password after port49d says no.
- **Just after port49d came back,** IOS XE and IOS XR refuse token logins for a while with nothing sent to
  port49d (IOS XE 30 to 39 seconds over TCP, about a minute over TLS; IOS XR 24 to 46 seconds). Break-glass
  works then.
- **The console.** The IOS XE, EOS and IOS XR files ship with the console lines commented out. Turn them on
  and break-glass gets in at all times, but any local account's password then works, and port49 records no
  decision there ([Enable and the console](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md)).
- **Open sessions** when port49d is stopped: IOS XE refuses their commands (`% Authorization failed.`). EOS and
  NX-OS decide them locally, so a command port49 would deny is allowed.

!!! warning "IOS XR accepts any local password during its window"
    While IOS XR answers locally after failures, it accepts the password of any local account, including one
    port49 denies. Keep only break-glass accounts local on XR.

### If no port49d answers at all {#no-answer}

A power cut, a dead link or a firewall that drops packets gives the device no answer. A stopped port49d
refuses the connection at once. Break-glass got in on every platform we measured, after the waits below. On IOS
XE give a login two minutes before you decide it does not work.

| Platform | Login | Each command after it |
|---|---|---|
| IOS XE | 10 to 80 seconds | about 10 seconds |
| NX-OS | about 13 seconds | about 11 seconds |
| EOS | about 26 seconds | about 10 seconds |
| Junos (vSRX) | about 6 seconds | no wait |
| IOS XR | under 1 second | no wait |

With one port49d silent and one healthy, users notice little, except on NX-OS, where every command waits about 6
seconds. Break-glass is refused, because a port49d answered.

??? info "How we tested this"
    - Break-glass after port49d stopped or closed its listeners:
      [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md),
      [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md),
      [Junos](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-juniper_vjunos-router.md),
      [SR Linux](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-nokia_srlinux.md).
    - A refusal while port49d reports a problem:
      [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-cisco_iosxe.md),
      [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-cisco_nxos.md),
      [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-arista_eos.md),
      [vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-juniper_vsrx.md).
    - The consoles:
      [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md),
      [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md),
      [IOS XR](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md),
      [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L102-cisco_iosxe.md).
    - Taking the device out of the inventory, and the waits when no port49d answers: the notes for each
      platform are listed in
      [`deploy/device-aaa/README.md`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md).
