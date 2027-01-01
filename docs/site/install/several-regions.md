---
title: Several regions
description: Run port49 in more than one region, with one directory etcd stretched across them and a session etcd in each region.
---

# Several regions

Give each region its own port49d and broker, so that a region that is cut off from the others keeps logging people in. You
need a working [install](index.md) in one region, and servers for etcd in each. We tested this with three simulated regions, never with real ones.

There are two kinds of etcd here:

- **The directory etcd** is the one you have. All regions share it. It holds revocations and second factors.
- **A session etcd** is new, one for each region. It holds that region's tokens and open logins.

=== "systemd"

    Follow the steps as they are.

=== "Containers"

    The Compose stack can't be one of several regions, because it always runs its own etcd. Use systemd or Helm.

=== "Helm"

    Install one release for each region. For step 2, start from `deploy/helm/port49/examples/values-multi-region.yaml`. We haven't tested it on a
    real cluster.

## 1. Set up the etcd clusters

1. Spread the directory etcd's three members over the regions, one in each. Move one at a time, as
   [etcd's guide](https://etcd.io/docs/v3.6/op-guide/runtime-configuration/) says.

    !!! warning "With two regions, put the third member in a third place"
        etcd needs two of its three members. If two are in the region you lose, nobody can revoke access until it is back.
2. In each region, set up a session etcd of three members ([step 2 of the install](systemd.md#2-set-up-etcd)), with certificates from the same CA. The name in each
   certificate must be the member's name in `endpoints` below. Give each cluster's members common names of their own, such as `eu-etcd-1`, and list only those
   in that cluster's [`allowed-cn`](../operate/servers/etcd.md#members-port). Otherwise one region's members can use another's port.
3. If people sign in with OIDC or a directory password, give the brokers of every region the same issuing CA. The directory etcd records one, and a broker with another
   doesn't start. With Helm, put the same Secret `port49-issuing-ca` in every cluster, from one secrets manager. [Rotate it](../operate/keys/issuing-ca.md)
   once, in that manager, and then restart the brokers of each region.

## 2. Point each region at its etcd clusters

In every region, the config of port49d and the broker names both. Only the session etcd's servers differ between regions. Start from the files in
`/usr/share/doc/port49-server/examples/stores/multi-region/`. This is port49d's part, for **every port49d server**:

```yaml title="/etc/port49/port49d.yaml"
stores:
  directory:
    backend: etcd
    etcd:
      endpoints: [https://etcd-us.example.com:2379, https://etcd-eu.example.com:2379, https://etcd-ap.example.com:2379]
      ca_file: /etc/port49/etcd/ca.pem
      port49d: {cert_file: /etc/port49/etcd/port49d.pem, key_file: /etc/port49/etcd/port49d-key.pem}
      call_timeout: 500ms
      start_timeout: 0
  session:
    backend: etcd
    etcd:
      endpoints: [https://etcd-session-us-1.example.com:2379, https://etcd-session-us-2.example.com:2379, https://etcd-session-us-3.example.com:2379]
      ca_file: /etc/port49/etcd/ca.pem
      port49d: {cert_file: /etc/port49/etcd/port49d.pem, key_file: /etc/port49/etcd/port49d-key.pem}
```

- [`endpoints`](../reference/config/port49d.md#stores-directory-etcd-endpoints): every member, because port49 doesn't find members by itself
- [`call_timeout`](../reference/config/port49d.md#stores-directory-etcd-call_timeout): at least four times the round trip between your regions
- [`encryption`](../reference/config/port49d.md#encryption): the same encryption key in every region. port49 doesn't start with another one.

## 3. Switch over

This ends every open session, and people log in again. Revocations stay in force.

1. Stop port49d and the broker everywhere. Until step 4 below, only [break-glass](device/index.md#break-glass) works.
2. With the new config in place, on **the port49d server**, print the roles with [`port49d store-roles`](../reference/commands/port49d.md#port49d-store-roles), and split
   them into one file for each kind of etcd:

    ```sh title="On the port49d server"
    port49d store-roles > roles.sh
    sed '/for the session store/,$d' roles.sh > roles-directory.sh
    sed -n '/for the session store/,$p' roles.sh > roles-session.sh
    ```
3. On the directory etcd, delete port49d's old role, `port49_daemon`, first. It allows more than the new one, and port49d refuses to start with it:

    ```sh title="On an etcd server, of the directory etcd"
    etcdctl role delete port49_daemon
    sh roles-directory.sh
    ```

    Lines that say `already exists` are fine here. Then on each session etcd, run `roles-session.sh` and turn on the login check, as in [step 5 of the install](systemd.md#5-give-port49-its-etcd-roles).
4. Start the brokers, then port49d. For about five minutes a new token may be refused (`token_spent`), and the alert
   [`port49_store_restore_detected`](../reference/alerts.md#port49_store_restore_detected) fires, because the session etcd is new. Both pass.

To check, run [`port49d store-status`](../reference/commands/port49d.md#port49d-store-status) in each region:

```sh title="On the port49d server"
port49d store-status
```

**You should see:** a `directory` and a `session` line, both `reachable`.

## 4. Give each device one region

On each device, list only the port49d servers of its own region.

!!! warning "Never list two regions on one device"
    A token works only in the region that made it. Another region refuses it, and most devices don't try the emergency account after a refusal.

To end someone's access, [revoke](../operate/people/revoke.md#one-certificate) them by name or certificate. `port49 revoke --mine` and `--device` reach only the
region of the broker you are logged in to.

**Next:** [Check that everything is healthy](../operate/check-health.md).

When you need it: [what each etcd holds and what fails with it](../agents/stores.md).
