---
title: etcd is down, full or damaged
description: What to do when a store does not answer, is full, is corrupt or takes no writes, and what port49 does meanwhile.
---

# etcd is down, full or damaged

etcd is port49's database. When it fails, port49d closes its TACACS+ port, so devices use [break-glass](break-glass.md). It opens again by
itself. **Fix etcd and don't restart port49d.**

On **the port49d server**, [`port49d store-status`](../reference/commands/port49d.md#port49d-store-status) shows which store is down
([containers and Helm](../operate/check-health.md#store-status)):

```sh title="On the port49d server"
port49d store-status
```

| You see | Go to |
|---|---|
| The session store is `unreachable`, `not opened yet`, or port49d says `waiting for the store` | [etcd doesn't answer](#when-the-session-store-is-the-one-that-is-down) |
| `is full`, or the alarm `NOSPACE` | [Make room](#etcd-make-room) |
| `reports corruption`, or a line about port49d's role or its writes | [etcd takes no writes](#etcd-takes-no-writes) |
| Only the directory store is `unreachable` | [A region can't reach the directory](#a-region-loses-the-directory) |
| `a logout record cannot be read` | [A record cannot be read](../operate/servers/etcd.md#a-record-cannot-be-read) |

## etcd doesn't answer {#when-the-session-store-is-the-one-that-is-down}

1. Look at the etcd servers. Two of three must run and reach each other.
2. Start what is down, and check its disk and its log. With systemd, `sudo systemctl start etcd@etcd-1`. With containers,
   `docker compose up -d`. With the chart's example etcd, `kubectl -n port49-etcd get pods` shows what is wrong.
3. Check with `port49d store-status`. port49d opens a few seconds after etcd answers.

port49d closes its port about 5 seconds after etcd stops answering. In those seconds it answers with an error, and IOS XE, IOS XR
and Junos refuse break-glass. The broker's `/readyz` stays 200 through all of this, so
[alert on port49d](../reference/alerts.md#port49_store_health_failures_close).

## Make room in a full etcd {#etcd-make-room}

First get [an etcdctl with root's rights](#make-room-containers-helm). Then, on **an etcd server**, run these lines in this order:

```sh title="On an etcd server"
etcdctl alarm list                          # NOSPACE is the one to fix; for CORRUPT, stop and see below
rev=$(etcdctl endpoint status -w json | grep -o '"revision":[0-9]*' | head -1 | cut -d: -f2)
etcdctl --command-timeout=10m compact --physical "$rev"  # drops old history, waits until it is gone; run once
etcdctl --command-timeout=10m defrag --cluster            # gives the space back, one member after the other
etcdctl endpoint status --cluster -w table  # DB SIZE must now be well under the quota
etcdctl alarm disarm                        # last, and only when the size is down; run once
```

- **Disarm last.** A disarm alone changes nothing: etcd raises the alarm again at the next write.
- **Let the defrag finish.** It took 44 seconds on a full 2 GB etcd.
- **DB SIZE is still near the quota?** Run the `defrag` line once more. If that doesn't help, real data fills it. Raise the quota
  (`quota-backend-bytes`, or `ETCD_QUOTA_BACKEND_BYTES` in the Compose and Helm examples) on every member, restart them one at
  a time, then disarm.

port49d opens by itself about a minute later. Then [keep etcd from filling up again](../operate/servers/etcd.md).

### Get an etcdctl with root's rights {#make-room-containers-helm}

=== "systemd"

    On **an etcd server**, become root, and use the certificate from [the install](../install/systemd.md#2-set-up-etcd):

    ```sh title="On an etcd server"
    export ETCDCTL_ENDPOINTS=https://etcd-1.example.com:2379 ETCDCTL_CACERT=/etc/etcd/pki/ca.pem \
           ETCDCTL_CERT=/root/port49-etcd/root.pem ETCDCTL_KEY=/root/port49-etcd/root-key.pem
    ```

=== "Containers"

    This opens a shell with everything set. We tested it on a small etcd, with port49d and the broker stopped.

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose run --rm --no-deps \
      -e ETCDCTL_ENDPOINTS=https://etcd-1:2379,https://etcd-2:2379,https://etcd-3:2379 \
      -e ETCDCTL_CACERT=/etcd-root/ca.pem -e ETCDCTL_CERT=/etcd-root/root.pem -e ETCDCTL_KEY=/etcd-root/root-key.pem \
      --entrypoint sh etcd-init
    ```

=== "Helm"

    This starts a pod with a shell, for the chart's example etcd. **We haven't tested it.** It downloads etcdctl, so it needs
    access to the Alpine mirror.

    **Where you run kubectl and helm**:

    ```sh title="Where you run kubectl and helm"
    kubectl -n port49-etcd delete pod etcd-root-shell --ignore-not-found
    kubectl -n port49-etcd apply -f - <<'YAML'
    apiVersion: v1
    kind: Pod
    metadata: {name: etcd-root-shell}
    spec:
      automountServiceAccountToken: false
      restartPolicy: Never
      containers:
        - name: shell
          image: alpine:3.22
          command: [sh, -c, "apk add --no-cache etcd-ctl >/dev/null && sleep 3600"]
          env:
            - {name: ETCDCTL_ENDPOINTS, value: "https://etcd-0.etcd.port49-etcd.svc:2379,https://etcd-1.etcd.port49-etcd.svc:2379,https://etcd-2.etcd.port49-etcd.svc:2379"}
            - {name: ETCDCTL_CACERT, value: /etcd-root/ca.crt}
            - {name: ETCDCTL_CERT, value: /etcd-root/tls.crt}
            - {name: ETCDCTL_KEY, value: /etcd-root/tls.key}
          volumeMounts:
            - {name: etcd-root, mountPath: /etcd-root, readOnly: true}
      volumes:
        - name: etcd-root
          secret: {secretName: port49-etcd-root, defaultMode: 0400}
    YAML
    kubectl -n port49-etcd wait --for=condition=Ready pod/etcd-root-shell --timeout=2m
    kubectl -n port49-etcd exec -it etcd-root-shell -- sh
    ```

    If it says `etcdctl: not found`, wait a few seconds: the pod is still installing it.

    Delete the pod afterwards, because it can change everything in etcd: `kubectl -n port49-etcd delete pod etcd-root-shell`.

## etcd takes no writes {#etcd-takes-no-writes}

etcd answers reads and refuses writes, so no token works. port49d notices within about 10 seconds when etcd is full or corrupt, and
within a minute otherwise. Then it closes its port. Its [log](index.md#read-the-log) and `/readyz` name the cause:

| Cause | What to do |
|---|---|
| etcd is full | [Make room](#etcd-make-room). |
| etcd reports corruption | [Repair the member](#etcd-corrupt). |
| port49d's role may not read or write a key | Run the `etcdctl` line the log prints, or apply what [`port49d store-roles`](../reference/commands/port49d.md#port49d-store-roles) prints. |
| Writes don't finish | Check that every etcd member is healthy and its disk keeps up. |

If the log says the role lacks a read but port49d stays open, some logins or commands fail. Add the grant before port49d restarts: without it, port49d
won't start.

### etcd reports corruption {#etcd-corrupt}

A member's data differs from the others' (alarm `CORRUPT`). Compacting doesn't help. Follow etcd's own guide for a corrupt member:
we have no tested repair. If you restore a snapshot, follow [Restore from a backup](../operate/servers/restore.md), or
revoked people get back in.

## A region can't reach the directory {#a-region-loses-the-directory}

This is only for [several regions](../install/several-regions.md). Logins go on, from port49's last copy of the directory.

1. Restore the link. Revocations made meanwhile arrive when it is back.
2. Run `port49 revoke` and `port49 directory` from a region that reaches the directory.
3. Don't restart port49 there. A restarted process serves logins only while its copy is younger than
   [`session.stale_after`](../reference/config/port49d.md#session-stale_after) (4 hours).

!!! warning "A person revoked elsewhere still gets in here"
    To stop them now, take their grants out of the policy file of this region, or stop its port49d.

Password sign-in doesn't work in this region until then. The metric `port49_store_directory_reachable` is 0 meanwhile.

## port49d stays open and break-glass is refused {#port49d-stays-open}

If etcd fails on and off, port49d may never close its port. Then devices go on refusing break-glass.
[Stop port49d](break-glass.md#no-token-way-in) to get in.

## One login was refused `store_unavailable` {#a-login-was-refused-with-store_unavailable}

Try again after a minute. If it keeps happening, look at the etcd members and their disk speed.
[What each `store_outcome` means](../agents/problems.md#store-outcome) says more.
