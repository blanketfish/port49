---
title: Before you start
description: What to have ready before you install port49 on systemd, containers or Helm, so that no step stops you halfway.
---

# Before you start

Choose how you will run port49, and get the servers and certificates for it. Your devices need no new software.

## Choose how to run it

port49d answers your devices' TACACS+ logins. The broker, `port49-broker`, signs people in. Both keep their records in etcd, a database that
port49 needs three members of. Pick the way your team already runs things. The three guides have the same steps.

| Method | Servers | Logins go on when a server fails | You also need |
|---|---|---|---|
| [systemd](systemd.md) | three Linux servers for etcd, and one for port49d and the broker | yes, after you [add another one](scaling.md) | root |
| [Containers](containers.md) | one Docker host for everything | no: this runs on one machine | Docker Compose |
| [Helm](helm.md) | a Kubernetes cluster. It runs two port49d and two brokers. | yes | `kubectl` and `helm` 3.14 or later |

**With one port49d, nobody can log in while it restarts**, except with [break-glass](device/index.md#break-glass), the device's local
emergency account. So containers suit a trial or a small site.

## Where things run {#places}

Each step says where to run its command, or whose file to change. These names are always the same:

| Name | What runs there |
|---|---|
| **port49d server** | port49d, which answers the devices. Often the broker too |
| **broker server** | the broker, `port49-broker`, where people sign in |
| **inventory server** | `port49-inventory`, only if your devices come from NetBox or Nautobot. It can be a port49d server |
| **etcd server** | one of the three members of the database |
| **your computer** | the `port49` client. Your copy of the policy is here too |
| **your CA** | the computer where you make certificates |
| **the device** | the switch, router or firewall itself |
| **the Compose folder** | with containers, `deploy/compose` on the Docker host. All of port49 runs on that host |
| **where you run kubectl and helm** | with Helm, in place of the port49d, broker and inventory servers |

## Check your network

- Devices reach port49d on port 49, and people reach the broker on port 8443.
- **port49d must see each device's own address.** That is how it knows the device. Behind NAT or a proxy every login fails. On Kubernetes the
  Service needs `externalTrafficPolicy: Local`, the chart's default ([more](../reference/requirements.md#device-source-address)).
- port49d and the broker keep their clocks on NTP. A token can live as little as 30 seconds
  ([more](../reference/requirements.md#clocks)).
- etcd is on [a fast disk](../reference/requirements.md#etcd-disk), and the broker's
  [state folder](../reference/requirements.md#broker-state-dir) on one that survives a restart.

## The certificates

You need these files before step 3 of the guide. port49 ships no CA. You make a small one for etcd here, and the broker's certificate comes from your company's CA or
from a second small one.

| Connection | What protects it |
|---|---|
| your computer to the broker | `broker.pem`, the broker's HTTPS certificate |
| the broker to etcd | `port49-broker.pem` |
| port49d to etcd | `port49d.pem` |
| etcd's members to each other and to port49 | `etcd-1.pem`, `etcd-2.pem`, `etcd-3.pem` |
| you to etcd, to set it up and back it up | `root.pem` |
| a device to port49d | the TACACS+ key, or [a TLS certificate](tls.md) |

Every certificate has its private key beside it, such as `root-key.pem`. If your people sign in with certificates, you also need the CA of those, as `client-ca.pem`.
With OIDC or a directory password, the broker makes a CA of its own in step 7 (Helm: step 3), its **issuing CA**, and signs people's 12-hour certificates with it.

### etcd's certificates

This script makes a CA for etcd and every certificate that connects to it. Run it on **your CA**.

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

!!! warning "Keep `etcd-ca-key.pem` and `root-key.pem` offline"
    Whoever has one of them can change everything in etcd, and let themselves into your devices. Only the setup and the backups need a copy of `root-key.pem`.

!!! warning "Write down the expiry date"
    These certificates last 365 days. When they expire, port49 can't reach etcd and logins stop. [port49 warns you](../reference/alerts.md#port49_store_client_cert_expiring)
    30 days before for its own two, and for the etcd members' certificates ([port49_store_member_cert_expiring](../reference/alerts.md#port49_store_member_cert_expiring)) and the CA ([port49_store_ca_cert_expiring](../reference/alerts.md#port49_store_ca_cert_expiring), 90 days). `root`'s end can't be seen: put it in your calendar.

Before they end, [renew them](../operate/keys/etcd-certificates.md#renew).

If you will run port49-inventory, the optional program that reads NetBox or Nautobot, make its certificate in the same shell. Its name must be the one port49d and the broker connect to:

```sh title="On your CA"
cert port49-inventory port49-inventory.example.com serverAuth DNS:port49-inventory.example.com   # systemd: the name of your inventory server
```

With containers, write `DNS:port49-inventory`. With Helm, write `DNS:port49-inventory.port49.svc`.

### The broker's certificate {#the-brokers-certificate}

People's computers check the broker with it, so it must hold the name they will use, such as `broker.example.com`.

**Your company has a CA:** ask for a server certificate for that name. Save it as `broker.pem` and its private key as `broker-key.pem`. Save the CA's certificate as
`broker-ca.pem`.

**You have none:** make a small CA for this one certificate. It must not be etcd's CA:

```sh title="On your CA"
umask 077
N=broker.example.com   # the name people type. For an address, write IP: in place of DNS: below
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -addext keyUsage=critical,keyCertSign,cRLSign \
  -subj "/CN=port49 broker CA" -keyout ~/port49-pki/broker-ca-key.pem -out ~/port49-pki/broker-ca.pem
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$N" > ~/port49-pki/broker.ext
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=$N" -keyout ~/port49-pki/broker-key.pem -out ~/port49-pki/broker.csr
openssl x509 -req -in ~/port49-pki/broker.csr -CA ~/port49-pki/broker-ca.pem -CAkey ~/port49-pki/broker-ca-key.pem \
  -CAcreateserial -days 365 -extfile ~/port49-pki/broker.ext -out ~/port49-pki/broker.pem
openssl verify -CAfile ~/port49-pki/broker-ca.pem -purpose sslserver ~/port49-pki/broker.pem
```

**You should see:** a line that ends in `broker.pem: OK`. Everyone who signs in needs `broker-ca.pem`, which isn't secret.

!!! warning "Keep `broker-ca-key.pem` offline"
    Whoever has it can make a false broker that people's computers trust. You need it once a year, to renew `broker.pem`.
    [An alert](../reference/alerts.md#port49_broker_tls_certificate_expiring) warns 30 days before.

## Decide and order now

- [How people sign in](sign-in/which-one-is-yours.md): your identity provider, client certificates or a directory password, and where port49 finds their groups. You
  set it in step 4.
- A YubiKey for each port49 admin.
- Your list of devices with the address each connects from, or a read-only token for NetBox 4.x or Nautobot 2.x or 3.x.

**Next:** install with [systemd](systemd.md), [containers](containers.md) or [Helm](helm.md).
