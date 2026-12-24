---
title: Before you start
description: What to have ready before you install port49 on systemd, containers or Helm, so that no step stops you halfway.
---

# Before you start

This page lists everything you need before the first install step: servers, certificates, an identity source and a
way to run it. Check it against your own list first. At the end you know your install method and have nothing left to find
or request.

## The parts

port49 is two programs and an etcd. Each install method runs the same ones.

| Part | What it does | Listens on |
|---|---|---|
| `port49d` | answers your devices' TACACS+ logins | 49, and optionally TLS on 300 |
| `port49-broker` | signs people in and hands out the one-time tokens | HTTPS on 8443 |
| etcd | port49's own database, three members | 2379 and 2380 |
| `port49-inventory` | optional: [reads your devices from NetBox or Nautobot](devices/netbox-nautobot.md) | 8445 |
| `port49` | the client, on each person's computer: [install it later](../use/install-client.md) | none |

Your devices stay as they are. They don't need new software.

## Choose how to run it

Pick the one your team already runs. With systemd and Helm you can run two copies of port49d, so logins go on while one restarts. The
containers guide runs one: while it restarts, nobody can log in through port49, only with the device's local account.

| Method | You need | Guide |
|---|---|---|
| systemd | Linux hosts with root, and the `.deb` or `.rpm` | [Install with systemd](systemd.md) |
| Containers | one Docker host with Compose | [Install with containers](containers.md) |
| Helm | a Kubernetes cluster, `kubectl`, `helm` 3.14 or later and `yq` 4 | [Install with Helm](helm.md) |

The three guides have the same eight steps in the same order, so you can read one and know the others.

## The servers

| Method | Servers |
|---|---|
| systemd | three hosts for etcd, and two for `port49d` and the broker. They can share a host. Each device reaches `port49d` on port 49, each person the broker on port 8443. |
| Containers | one Docker host. It runs one `port49d`, the broker and a three-member etcd. |
| Helm | a cluster with room for the two StatefulSets and a three-member etcd. `port49d` runs two replicas behind one address. |

Optional: a host for [`port49-inventory`](devices/netbox-nautobot.md), which reads NetBox or Nautobot. It may be a `port49d` host, and it needs
the `port49-server` package.

**What one `port49d` costs.** While it is stopped or restarted, devices can't log anyone in, and only
[break-glass](device/index.md#break-glass) works. Two servers avoid that. The device pages say which lines to leave out when you have one. We
haven't tested what each platform does while its only server restarts.

Whatever the method, these must hold:

- **The device's source address reaches `port49d` unchanged.** port49d admits a device by the address it sees.
  NAT or a proxy that rewrites it makes every login fail. On Kubernetes this means
  `externalTrafficPolicy: Local` on the `LoadBalancer` Service. With containers, a published port can rewrite the
  address for a device on the same Docker host ([why](../reference/requirements.md#device-source-address)).
- **etcd has three members, at or above the version floor, on a fast disk.** A slow disk makes logins fail in bursts.
  See [etcd](../reference/requirements.md#etcd) and [the disk](../reference/requirements.md#etcd-disk).
- **`broker.state_dir` is on a volume that survives a restart.** The broker keeps its revocations and its
  certificate authority there ([why](../reference/requirements.md#broker-state-dir)).
- **Every `port49d` and broker host keeps its clock on NTP.** A token can live as little as 30 seconds, so clocks must agree by far less
  ([why](../reference/requirements.md#clocks)).

## The certificates

You need these before step 3. Someone must issue them, so ask now. A trial with containers makes them all for you.

| Certificate | Who issues it | Names it must carry | Used for |
|---|---|---|---|
| etcd's CA | your own CA (a new one for port49 is fine) | none | trust between etcd, `port49d`, the broker and `port49-inventory` |
| Each etcd member's certificate, 3 of them | etcd's CA, for both server and client use | the member's host name, as written in the config (with containers `etcd-1`, `etcd-2`, `etcd-3`), as a `DNS:` entry | etcd's own traffic |
| `port49d`'s etcd client certificate | etcd's CA, client use only | common name `port49d` | `port49d` signs in to etcd |
| The broker's etcd client certificate | etcd's CA, client use only | common name `port49-broker` | the broker signs in to etcd. It must not share a name with `port49d`'s. |
| etcd's `root` client certificate | etcd's CA, client use only | common name `root` | you, to apply roles and take backups |
| The broker's TLS certificate | a CA your people's computers trust, or one you hand them | the name people type to reach the broker. A name needs a `DNS:` entry, an address needs an `IP:` entry: a certificate with only `DNS:` is refused for an address | people's `port49` checks the broker |
| Your people's client CA | you already have it, if people sign in with certificates | none | the broker checks each person's certificate. Skip it for OIDC or directory password. |

Optional certificates: one for the [TLS listener](tls.md) (port 300), and one for
[`port49-inventory`](devices/netbox-nautobot.md#2-put-the-files-in-place), issued by etcd's CA for server use only.

??? example "Make the etcd certificates with openssl"
    This example makes etcd's CA, one member's certificate and `port49d`'s login certificate. Run it on your CA's machine, in `~/port49-pki`, a directory only you can read, outside any repository. It prints no key. Repeat the member step for each member (`etcd-2`, `etcd-3`; with Helm's example etcd the members are `etcd-0`, `etcd-1` and `etcd-2`) with its own name. Make the broker's and etcd's `root` login the same way as `port49d`'s, with the common name `port49-broker` and `root`.

    The broker's TLS certificate doesn't come from etcd's CA. People's computers and your identity provider would have to trust that CA to reach the broker. Have your usual server CA issue it, for the name people type to reach the broker. With two brokers, one name goes in both certificates ([step 3 of the install guide](systemd.md#3-make-the-secrets)). If you have no such CA, make a second one, only for the broker's certificate, and give people its certificate.

    ```sh title="On your CA"
    umask 077
    mkdir -p ~/port49-pki
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
      -subj "/CN=port49 etcd CA" -keyout ~/port49-pki/etcd-ca-key.pem -out ~/port49-pki/etcd-ca.pem

    # a member: server and client use, with its name. 127.0.0.1 is for a restore, which serves the store on loopback only
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:etcd-1.example.com,IP:127.0.0.1\n' > ~/port49-pki/member.ext
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -subj "/CN=etcd-1.example.com" -keyout ~/port49-pki/etcd-1-key.pem -out ~/port49-pki/etcd-1.csr
    openssl x509 -req -in ~/port49-pki/etcd-1.csr -CA ~/port49-pki/etcd-ca.pem -CAkey ~/port49-pki/etcd-ca-key.pem -CAcreateserial \
      -days 365 -extfile ~/port49-pki/member.ext -out ~/port49-pki/etcd-1.pem

    # port49d's login to etcd: client use only, common name port49d
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n' > ~/port49-pki/client.ext
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -subj "/CN=port49d" -keyout ~/port49-pki/port49d-key.pem -out ~/port49-pki/port49d.csr
    openssl x509 -req -in ~/port49-pki/port49d.csr -CA ~/port49-pki/etcd-ca.pem -CAkey ~/port49-pki/etcd-ca-key.pem -CAcreateserial \
      -days 365 -extfile ~/port49-pki/client.ext -out ~/port49-pki/port49d.pem
    ```

    A server certificate, for port49-inventory from etcd's CA, or for the broker from a CA of its own, is made the same way with this extension file.
    Use the name that others reach it by, and `IP:` in place of `DNS:` for an address:

    ```sh title="On your CA"
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:inventory.example.com\n' > ~/port49-pki/server.ext
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -subj "/CN=inventory.example.com" -keyout ~/port49-pki/inventory-key.pem -out ~/port49-pki/inventory.csr
    openssl x509 -req -in ~/port49-pki/inventory.csr -CA ~/port49-pki/etcd-ca.pem -CAkey ~/port49-pki/etcd-ca-key.pem -CAcreateserial \
      -days 365 -extfile ~/port49-pki/server.ext -out ~/port49-pki/inventory.pem
    ```

    To check, ask openssl whether both certificates chain to the CA and look at their uses:

    ```sh title="On your CA"
    openssl verify -CAfile ~/port49-pki/etcd-ca.pem ~/port49-pki/etcd-1.pem ~/port49-pki/port49d.pem
    openssl x509 -in ~/port49-pki/port49d.pem -noout -subject -ext extendedKeyUsage
    ```

    **You should see:** each of the two files followed by `OK`, then `subject=CN=port49d` and `TLS Web Client Authentication`.

    **Note the dates.** The example certificates last 365 days and the CA lasts 3650. When a certificate expires, the processes that use it can no longer reach etcd. Write down the date of each, and read it later with:

    ```sh title="On your CA"
    openssl x509 -in ~/port49-pki/etcd-1.pem -noout -enddate
    ```

    To replace one, make a new certificate with the same name and the same commands, copy it over the old file on its server, and restart the process that uses it, one server at a time.

    port49 warns you about two of them. The ticket [port49_store_client_cert_expiring](../reference/alerts.md#port49_store_client_cert_expiring) fires 30 days before the `port49d` or broker login certificate expires. [port49_issuing_ca_expiring](../reference/alerts.md#port49_issuing_ca_expiring) does the same for the broker's issuing CA. Nothing in port49 warns about etcd's member certificates, etcd's CA or the `root` certificate: check those dates yourself.

## How people sign in

Decide this now: step 4 of your install guide has you set it up in the broker config, and steps 7 and 8 of that guide depend on it. The provider's side is in the Install step after the guide:

| If people sign in with | You need |
|---|---|
| [OIDC](sign-in/oidc.md) (your identity provider) | the provider's issuer address, and a client you register there for port49 |
| [Client certificates](sign-in/client-certificates.md) | the CA that issued their certificates, and its revocation list or OCSP responder |
| A [directory password](sign-in/directory-password.md) | the directory's address and a service account to bind with |

OIDC and directory password need the broker to issue certificates, so you make an issuing CA in step 7 of your install guide with
`port49-broker init-issuer`. Directory password sign-in also needs the enrollment store of step 8. With client certificates only, you skip both.

## Admin access

Every admin needs a hardware security key (a YubiKey). Order them now. You use them in
[Set up admin access](admin-access.md), after the install.

## Your devices

Have these ready for the step after the install:

- the list of devices, and the address each connects from, or your NetBox 4.x or Nautobot 2.x or 3.x with a read-only token
- the platform of each device (for example `arista_eos`)

## What next

Open the guide for your method:

The numbers are the ones in the menu. This page is step 1.

2. Install the servers: [with systemd](systemd.md), [with containers](containers.md) or [with Helm](helm.md).
3. Choose how people sign in: [OIDC](sign-in/oidc.md), [client certificates](sign-in/client-certificates.md) or [directory password](sign-in/directory-password.md).
4. [Set up your own client](your-client.md).
5. [Tell port49 about your devices](devices/netbox-nautobot.md) from NetBox or Nautobot, or from a file.
6. [Write your first policy](first-policy.md).
7. [Set up a device](device/index.md).
8. [Set up admin access](admin-access.md).
9. [Turn on backups and monitoring](backups-and-monitoring.md).

Optional: [TACACS+ over TLS](tls.md) and [several regions](several-regions.md).
