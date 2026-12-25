---
title: Before you start
description: What to have ready before you install port49 on systemd, containers or Helm, so that no step stops you halfway.
---

# Before you start

At the end of this page you know how you will run port49, and you have the servers and certificates for it. Your devices need no new
software.

## Choose how to run it

port49d answers your devices' TACACS+ logins. The broker, `port49-broker`, signs people in. Both keep their records in etcd, a database that
port49 needs three members of. Pick the way your team already runs things. The three guides have the same steps.

| Method | Servers | You also need |
|---|---|---|
| [systemd](systemd.md) | three Linux servers for etcd, and one for port49d and the broker. [Add a second](second-server.md) later. | root |
| [Containers](containers.md) | one Docker host for everything | Docker Compose |
| [Helm](helm.md) | a Kubernetes cluster. It runs two port49d and two brokers. | `kubectl` and `helm` 3.14 or later |

**With one port49d, nobody can log in while it restarts**, except with [break-glass](device/index.md#break-glass), the device's local
emergency account. Two of them avoid that, so containers suit a trial or a small site.

## Check your network

- Devices reach port49d on port 49, and people reach the broker on port 8443.
- **port49d must see each device's own address.** That is how it knows the device. Behind NAT or a proxy every login fails. On Kubernetes the
  Service needs `externalTrafficPolicy: Local`, the chart's default ([more](../reference/requirements.md#device-source-address)).
- port49d and the broker keep their clocks on NTP. A token can live as little as 30 seconds
  ([more](../reference/requirements.md#clocks)).
- etcd is on [a fast disk](../reference/requirements.md#etcd-disk), and the broker's
  [state folder](../reference/requirements.md#broker-state-dir) on one that survives a restart.

## The certificates

You need these files before step 3 of the guide. The script below makes the first four rows.

| Files | What it is | Names in it |
|---|---|---|
| `etcd-ca.pem` | a CA of its own for etcd | |
| `etcd-1.pem`, `etcd-2.pem`, `etcd-3.pem` | one for each etcd member | its host name, and `127.0.0.1` for a restore |
| `port49d.pem`, `port49-broker.pem` | how each program logs in to etcd | common names `port49d` and `port49-broker` |
| `root.pem` | how you log in to etcd, to set it up and back it up | common name `root` |
| `broker.pem` | the broker's HTTPS certificate, from any CA but etcd's. You give people that CA's file, so their computers needn't trust it already | the name people type, as `DNS:`, or an address, as `IP:` |
| `client-ca.pem` | the CA of your people's certificates, only if they sign in with one | |

Every certificate except the two CAs has its key beside it, such as `root-key.pem`.

In the `for` line, put your etcd servers' names after `DNS:`. For containers write `DNS:etcd-$n`. For Helm's example etcd write
`for n in 0 1 2` and `DNS:etcd-$n.etcd.port49-etcd.svc`.

```sh title="On your CA"
umask 077
mkdir -p ~/port49-pki
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -subj "/CN=port49 etcd CA" -keyout ~/port49-pki/etcd-ca-key.pem -out ~/port49-pki/etcd-ca.pem

cert() {   # file name, common name, use, names in it
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=%s\n%s\n' \
    "$3" "${4:+subjectAltName=$4}" > ~/port49-pki/"$1".ext
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$2" -keyout ~/port49-pki/"$1"-key.pem -out ~/port49-pki/"$1".csr
  openssl x509 -req -in ~/port49-pki/"$1".csr -CA ~/port49-pki/etcd-ca.pem -CAkey ~/port49-pki/etcd-ca-key.pem \
    -CAcreateserial -days 365 -extfile ~/port49-pki/"$1".ext -out ~/port49-pki/"$1".pem
}

for n in 1 2 3; do cert etcd-$n etcd-$n serverAuth,clientAuth DNS:etcd-$n.example.com,IP:127.0.0.1; done
cert port49d port49d clientAuth
cert port49-broker port49-broker clientAuth
cert root root clientAuth
openssl verify -CAfile ~/port49-pki/etcd-ca.pem ~/port49-pki/{etcd-?,port49d,port49-broker,root}.pem
```

**You should see:** six lines that end in `OK`.

!!! warning "Write down the expiry date"
    These certificates last 365 days. When they expire, port49 can't reach etcd and logins stop. [port49 warns you](../reference/alerts.md#port49_store_client_cert_expiring)
    30 days before for its own two, and for the etcd members' certificates ([port49_store_member_cert_expiring](../reference/alerts.md#port49_store_member_cert_expiring)) and the CA ([port49_store_ca_cert_expiring](../reference/alerts.md#port49_store_ca_cert_expiring), 90 days). `root`'s end can't be seen: put it in your calendar.

Before they end, [renew them](../operate/keys/etcd-certificates.md#renew).

If you will run port49-inventory, the optional program that reads NetBox or Nautobot, make its certificate in the same shell:
`cert inventory inventory.example.com serverAuth DNS:inventory.example.com`.

## Decide and order now

- [How people sign in](sign-in/which-one-is-yours.md): your identity provider, client certificates or a directory password. You set it in step 4.
- A YubiKey for each port49 admin.
- Your list of devices with the address each connects from, or a read-only token for NetBox 4.x or Nautobot 2.x or 3.x.

**Next:** install with [systemd](systemd.md), [containers](containers.md) or [Helm](helm.md).
