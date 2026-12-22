---
title: Install
description: The three ways to deploy port49, the parts of a deployment and what to check before the first command.
---

# Install

This page helps you pick an install method and check what to have ready. After the guide for your method you have `port49d`
and the broker running, and one person logging in to one device.

Each deployment runs the same two processes, `port49d` and `port49-broker`, on the same etcd. Choose the one your team
already operates.

| Deployment | You get | Guide |
|---|---|---|
| systemd | the `port49-server` package (`.deb` or `.rpm`) with a unit for each, and one for the optional `port49-inventory` | [Install with systemd](../systemd/install.md) |
| Containers | `port49d`, `port49-broker` and a three-member etcd under Compose, and a second Compose file for the optional `port49-inventory` | [Install with containers](../containers/install.md) |
| Helm | two StatefulSets and a PVC per replica, and a third StatefulSet for the optional `port49-inventory` | [Install with Helm](../helm/install.md) |

## The parts

| Part | What it is |
|---|---|
| Client | `port49` and its agent, on the person's machine |
| Broker | `port49-broker`, HTTPS on 8443 |
| `port49d` | the TACACS+ server, on 49 and optionally TLS on 300 |
| etcd | three members, port49's own |
| `port49-inventory` | optional: [reads your devices from NetBox or Nautobot](../first-sync.md) |
| Device | unmodified |

## The steps, in every method

The three guides do the same things. Their numbers differ a little, because each method starts the services at a different point.

| What you do | systemd | Containers | Helm |
|---|---|---|---|
| Get the software | 1 | 1 | 4 (the chart) |
| Set up etcd | 2 | in the stack | 2 |
| Make the secrets | 3 | 2 | 1 |
| Write the config | 4 | 3 | 4 |
| Apply port49's etcd roles | 5 | 4 (done at start) | 3 |
| Start | 8 | 4 | 4 |
| Make the issuing CA, if the broker issues certificates | 6 | 5 | 5 |
| Create the enrollment store, for directory password sign-in | 7 | 6 | 6 |
| Set up admin access | 9 | 7 | 7 |
| Set up the backups | 10 | 8 | 9 |
| First device and first login | 11 | 9 | 10 |

## Before you start

- The device's source address reaches `port49d` unrewritten. With containers, a published port can change
  it for a device on the same Docker host. On Kubernetes it means
  `externalTrafficPolicy: Local` on the `LoadBalancer` Service
  ([requirements](../../reference/requirements.md#device-source-address)).
- etcd has three members, at or above the version floor, on a disk that keeps up
  ([requirements](../../reference/requirements.md#etcd)).
- `broker.state_dir` is on a volume that survives a restart
  ([requirements](../../reference/requirements.md#broker-state-dir)).
- Every broker host and every `port49d` host keeps its clock on NTP
  ([requirements](../../reference/requirements.md#clocks)).

## First install

Run these once per etcd cluster, in this order. The Install guide for your deployment has each as a step.

1. Create port49's two etcd roles. Run `port49d store-roles` on the server. It reads your config and prints
   the `etcdctl` commands to run as etcd's root. It changes nothing itself. Look for the two roles and two
   users in the output:

    ```text title="You should see"
    etcdctl role add port49_daemon
    etcdctl role grant-permission port49_daemon readwrite --prefix=true /port49/v1/t/
    ...
    etcdctl role grant-permission port49_daemon read --prefix=true /port49/v1/rv/
    ...
    etcdctl role add port49_broker
    etcdctl role grant-permission port49_broker readwrite --prefix=true /port49/v1/
    etcdctl user add port49d --no-password
    etcdctl user grant-role port49d port49_daemon
    etcdctl user add port49-broker --no-password
    etcdctl user grant-role port49-broker port49_broker
    # then, if auth is not enabled yet: etcdctl user add root --no-password && ...
    ```

    1. The broker's role can read and write every port49 key. The daemon's role can write only what a
       login needs. It can read the revocation marks (`rv/`) but not write them, so a stolen daemon
       credential cannot lift a revocation.
    2. Each user is named after the common name of that component's etcd client certificate. `--no-password`
       means the user logs in with its certificate.
    3. The last comment matters: until etcd authentication is enabled, the roles do nothing.

    With a separate session store the command prints one section per etcd cluster, and you run each as that
    cluster's root. It prints an error and no commands, and exits 1, when the two components share a
    certificate name, their configs name different prefixes, or a name holds a character that is unsafe in a shell.
2. `port49-broker init-issuer`, on one broker only, when the broker issues certificates. It is for a new install:
   if the CA was lost, restore it from another broker or a backup.
3. `port49-broker init-enrollments`, only for directory password sign-in, before the broker's first start.

The people who sign in install the [client](../../use/install-client.md).
