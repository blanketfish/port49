---
title: A device refuses its local login
description: Why a device refuses break-glass while port49d answers, and how to get in anyway.
---

# A device refuses its local login

Use this page when a device refuses its local account (the [break-glass](../../concepts/index.md#glossary)
login) and you need to get in. You will know which case you are in and which way in costs least.

Break-glass is for when port49 can't answer. A refusal while port49 works is
[what port49 intends](../../admin/devices/index.md#break-glass). The offline revoke is a different thing:
[Revoking access](../../admin/revocation.md).

??? info "Why a healthy port49d causes this"
    A healthy port49d answers a password it does not know with `FAIL`. Most platforms treat that as final,
    so break-glass stays refused until port49d stops listening or the device leaves the inventory.

## Find your case

1. Run `curl <port49d-host>:9049/readyz`.
    - `200`: port49d is healthy. Use the first table.
    - `503 waiting for the store`: port49d answers `ERROR`. Use the second table.
    - A line that says etcd is full, reports corruption or takes no writes: port49d has closed its
      listeners. Try break-glass again after about 10 seconds. Then see
      [when etcd takes no writes](../stores.md#etcd-takes-no-writes) and
      [make room](../stores.md#etcd-make-room).
2. Find the device's platform in the table.
3. Do what the last column says.

### While port49d is healthy

| Platform | What it does | To reach break-glass |
|---|---|---|
| IOS XE, NX-OS, EOS | A `FAIL` never falls through to the local account. | [Stop every port49d in its server list, or take the device out of the inventory](#no-token-way-in). On EOS, SSH break-glass works only that way. |
| IOS XE and EOS consoles | The EOS console takes break-glass. The IOS XE console does too, if you turned its own lists on ([Enable and the console](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md)). | As shipped, the IOS XE console refuses it while port49d answers ([The console](../../admin/devices/cisco-ios-xe.md#the-console)). |
| NX-OS console | It refuses break-glass while port49d is healthy. | [Stop every port49d in its server list](#no-token-way-in). |
| IOS XR | It refuses break-glass over SSH and [on its console](../../admin/devices/cisco-ios-xr.md#break-glass-while-port49d-answers) while port49d answers. | [Stop every port49d in its server list](#no-token-way-in). |
| SR Linux | With `exit-on-reject true` it refuses break-glass while port49 is up. | [Stop every port49d in its server list](#no-token-way-in). |
| Junos | With `authentication-order tacplus` alone, which is what the shipped file sets, a `FAIL` is final. With `[ tacplus password ]` the device accepts the local password after the `FAIL`. | With `tacplus` alone, [stop every port49d in its server list](#no-token-way-in). |

### When port49d answers `ERROR`, or just came back

| Platform | What it does | To reach break-glass |
|---|---|---|
| IOS XE, Junos with `authentication-order tacplus` alone | An `ERROR` is final: the device refuses the local account. | Stop port49d. The device then finds TCP 49 refused and uses its local login. Or wait about 5.5 seconds for port49d to close its listener. |
| IOS XR | It refuses break-glass over SSH and [on its console](../../admin/devices/cisco-ios-xr.md#break-glass-while-port49d-answers) until port49d stops listening. | Stop every port49d in its server list. If the store is down, port49d usually stops listening by itself after about 5.5 seconds. |
| NX-OS | With port49d healthy, break-glass is refused over SSH and [on the console](../../admin/devices/cisco-nx-os.md#break-glass-on-the-console). On an `ERROR` the console works. Over SSH the login works but every command is refused. | Store down: use the console. Otherwise stop every port49d the switch uses. |
| IOS XE and IOS XR, just after port49d came back or failed over | The device answers locally for a while and sends port49 nothing. Break-glass works. A token login is refused. | Wait about a minute or less. |
| Others | See the [failure matrix](failure-matrix.md) and the [device page](../../admin/devices/index.md). | |

!!! warning "IOS XR accepts any local password during its window"
    While IOS XR answers locally, it accepts the password of any local account, including one port49 denies.
    Keep only break-glass accounts local on XR.

Test break-glass on each platform before you need it. Know how to stop every port49d in each device's server
list.

**Don't:**

- Try to shorten the IOS XE wait with `deadtime`. It does not accept the command.
- Leave local accounts on XR beyond break-glass ones.

## Nobody can get a token {#nobody-can-get-a-token}

This is the case where the broker, the directory or the identity provider is down and nobody holds a valid
token. port49d is healthy. A typed break-glass password is no token, so port49d answers `FAIL` and the
device refuses the local account too.

1. Bring the broker, the directory or the provider back. Held tokens keep working meanwhile.
2. If that takes too long, use [a way in below](#no-token-way-in).

Open sessions run on. Once the broker has not re-checked a session for `session.staleness_ceiling` (4 hours by
default), port49d denies its commands with `context_stale`. The time counts from each session's last re-check,
so some sessions stop sooner than others.

## Ways in {#no-token-way-in}

Use the first of these that your platform allows. They are in order of what they cost.

1. **Use the console, only where you turned the console lines on (EOS, or IOS XE).** Break-glass works there
   while port49d runs, and no other device loses anything
   ([Enable and the console](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md)).
   As their files ship, IOS XE, XR and NX-OS consoles refuse break-glass while port49d is healthy.
2. **Take the device out of the inventory** on every port49d it uses. This works on IOS XE, EOS and NX-OS. On
   other platforms we haven't tested it, so try it.
    - If the inventory comes from NetBox or Nautobot, change it there, or the next sync puts the device back.
    - Wait for `inventory reloaded` in each port49d's log. Then log in with break-glass after 1 minute over TCP
      or 2 minutes over TLS.
    - In a fleet of fewer than ten devices, the 10% limit refuses the removal:
      [raise it for this change](../../admin/inventory.md#a-deliberate-large-removal).
    - port49d never accepts an empty inventory, so a fleet of one device needs step 3.
3. **Stop every port49d in that device's server list**, and log in with break-glass. Run this on each port49d
   host (systemd, containers), or in every cluster the device uses (Helm):

    === "systemd"

        ```sh
        sudo systemctl stop port49d
        ```

    === "Containers"

        ```sh
        docker compose stop port49d
        ```

    === "Helm"

        `<release>` is your Helm release name and `port49` the namespace of the chart. Do this in every cluster
        the device's server list uses.

        **First, if Argo CD or Flux manages the release, pause its sync**, or it starts the pods again. The
        commands are in the [Velero restore steps](https://github.com/blanketfish/port49/blob/main/deploy/helm/port49/examples/velero/README.md)
        (the part on a GitOps controller). They are the controllers' documented ones, and we haven't tested them here.

        Then write down how many replicas run, so that you can put them back, and stop them:

        ```sh
        kubectl -n port49 get statefulset/<release>-port49d -o jsonpath='{.spec.replicas}{"\n"}'
        kubectl -n port49 scale statefulset/<release>-port49d --replicas=0
        kubectl -n port49 wait --for=delete pod -l app.kubernetes.io/name=port49,app.kubernetes.io/instance=<release>,app.kubernetes.io/component=port49d --timeout=3m
        ```

        port49d still answers for about 15 seconds after the scale (`port49d.preStopSeconds`) and refuses
        break-glass meanwhile: log in only when the third command has returned.

        To start them again, with the number you wrote down in place of `<replicas>`:

        ```sh
        kubectl -n port49 scale statefulset/<release>-port49d --replicas=<replicas>
        kubectl -n port49 rollout status statefulset/<release>-port49d --timeout=10m
        ```

        With `autoscaling.enabled`, the HorizontalPodAutoscaler `<release>-port49d` stops adjusting a
        target set to 0 until you set it above 0 again ([Kubernetes](https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/)),
        so it does not start the pods again. The chart's PodDisruptionBudget limits evictions. A scale to 0 is
        not one.

        Depending on your load balancer, the device's connection is refused or gets no answer. Break-glass works
        in both cases on IOS XE, NX-OS, EOS, Junos and IOS XR. With no answer,
        [each login and command waits](../../admin/devices/index.md#no-answer), up to 80 seconds for a login on IOS XE.
        We haven't tested SR Linux for this. In our kind test (a NodePort, `externalTrafficPolicy: Local`) the
        connection was refused at once, with and without the autoscaler. Behind your own load balancer we haven't
        tested it.

    If every port49d host in the list is down and gives no answer at all, break-glass works too, but
    [each login and command waits](../../admin/devices/index.md#no-answer). On IOS XE give a login two minutes.

Then do what you came for, and put things back:

- Start port49d again: `sudo systemctl start port49d`, `docker compose start port49d`, or the second block of
  the Helm tab. Then turn the GitOps sync on again, as step 11 of the Velero steps says.
- Or put the device back in the inventory, and lower the 10% limit again if you raised it.

After port49d starts again, IOS XE and XR refuse token logins for up to about a minute with nothing sent to
port49. That is the device's window, not a new fault.

!!! warning "What step 3 costs"
    Step 3 reaches every device that uses those port49d, not only the one you want. While they are stopped,
    people with a valid token cannot log in on any of those devices. Commands in open sessions are decided as
    each platform does when port49 is gone. IOS XE refuses them. EOS and NX-OS decide them locally, so a command
    port49 would deny is then allowed. Step 2 costs only that device.

**Don't:** stop every port49d of the fleet to reach one device if step 1 or 2 works.

??? info "How we tested this"
    - Healthy port49d, `FAIL` is final: [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-cisco_iosxe.md),
      [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-cisco_nxos.md),
      [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-arista_eos.md),
      [vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-juniper_vsrx.md),
      [vJunos-router](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L4-juniper_vjunos-router.md).
    - EOS SSH break-glass only while port49d is stopped: [L96](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L96-arista_eos.md).
    - NX-OS console: [L100](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_nxos-nxos106.md).
      IOS XR console: [L100](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L100-cisco_xrd-console.md).
    - SR Linux: [L76](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L76-nokia_srlinux.md).
    - IOS XR over plain TCP, after an `ERROR`, SSH break-glass is refused until port49d stops listening:
      [L93](../../reference/lab-register.md#l93).
    - Windows after port49d returns: 30 to 39 seconds on IOS XE over TCP
      ([note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md)), about a
      minute over TLS on one release (measured once), and 24 to 46 seconds on IOS XR
      ([note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_xrd.md)).
    - Taking the device out of the inventory: [IOS XE and EOS](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md),
      [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L31-cisco_nxos.md).
    - Commands in open sessions when port49 is gone:
      [IOS XE](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-cisco_iosxe.md),
      [EOS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-arista_eos.md),
      [NX-OS](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L41-cisco_nxos.md).
    - IOS XE refuses token logins after port49d starts:
      [L88](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L88-cisco_iosxe.md).
    - Every cell is in
      [`deploy/device-aaa/README.md`](https://github.com/blanketfish/port49/blob/main/deploy/device-aaa/README.md).
