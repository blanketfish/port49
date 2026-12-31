---
title: TACACS+ over TLS
description: Let devices reach port49d over TLS with a certificate in place of a TACACS+ key, beside the port they use today.
---

# TACACS+ over TLS

Let port49d also listen on port 300 for devices that connect over TLS (RFC 9887). Such a device proves who it is with
a certificate, so it has no TACACS+ key to leak or rotate. Port 49 stays as it is, and you move devices one by one afterwards.

You need:

- port49d running, and devices that support TACACS+ over TLS. Their [setup page](device/index.md) says so.
- A CA that gives **each device** a certificate. Its CRL or OCSP server must be reachable from port49d.
- A server certificate for port49d, from a CA your devices trust for nothing else.

!!! warning "Put every name in port49d's certificate"
    Give it every name and address that a device might use for port49d. On Junos, NX-OS and IOS XR some of our logins failed with a
    certificate that had only a DNS name, or another address. We don't know why yet.

## 1. Put the files in place {#turn-the-listener-on}

=== "systemd"

    Put the server certificate, its private key and the devices' CA in `/etc/port49/tls/`. The private key has mode 0400 and belongs to `port49d`.

=== "Containers"

    The stack opens port 49 only, so you mount the files yourself, in **the Compose folder**. The certificates belong to root, and the private key to uid 65532, which
    port49d runs as:

    ```sh title="On the port49d server, in the Compose folder"
    sudo install -d -o root -g root -m 0755 local/tls
    sudo install -o root -g root -m 0644 server.pem device-ca.pem local/tls/
    sudo install -o 65532 -g 65532 -m 0400 server-key.pem local/tls/
    ```

    In `compose.yaml`, under the service `port49d`, add `- ./local/tls:/run/port49/tls:ro` to `volumes:` and
    `- <host address>:300:300` to `ports:`.

=== "Helm"

    Put `tls.crt`, `tls.key` and `ca.crt` (the devices' CA) in a Secret. Set `tlsListener.existingSecret` to its name and
    `tlsListener.enabled: true` in `values.yaml`.

Open TCP port 300 from your devices to port49d.

## 2. Turn the listener on

With systemd, the file already has this block as a comment, with OCSP in place of the list. With containers, use `/run/port49/tls/` in the three paths. Helm writes the block
itself, with OCSP, so skip this step.

On **every port49d server**:

```yaml title="port49d.yaml"
tls_listener:
  listen: ":300"
  cert_file: /etc/port49/tls/server.pem
  key_file: /etc/port49/tls/server-key.pem
  client_ca_file: /etc/port49/tls/device-ca.pem
  state_dir: /var/spool/port49d/tls
  certificate_status:
    crls:
      - name: device_ca
        url: http://pki.example.net/device-ca.crl
        issuer_file: /etc/port49/tls/device-ca.pem
```

- [`cert_file`](../reference/config/port49d.md#tls_listener-cert_file): the server certificate, with any intermediate CA after it.
- [`client_ca_file`](../reference/config/port49d.md#tls_listener-client_ca_file): the CA that signs your devices' certificates. If an intermediate CA
  signs them, name it in [`intermediates_file`](../reference/config/port49d.md#tls_listener-intermediates_file) too.
- [`certificate_status`](../reference/config/port49d.md#tls_listener-certificate_status-crls-url): how port49d learns that a device's certificate
  was revoked. Use `{ocsp: {use_aia: true}}` if your CA has an OCSP server. If port49d can't tell, it refuses the device.

## 3. Restart and check

Restart one port49d at a time ([`port49d check-config`](../reference/commands/port49d.md#port49d-check-config) reads the file first):

=== "systemd"

    On **the port49d server**:

    ```sh title="On the port49d server"
    sudo -u port49d port49d check-config
    sudo systemctl restart port49d
    ```

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose run --rm setup
    docker compose run --rm --no-deps port49d check-config
    docker compose up -d --force-recreate --no-deps port49d
    ```

=== "Helm"

    **Where you run kubectl and helm**:

    ```sh title="Where you run kubectl and helm"
    helm upgrade port49 deploy/helm/port49 -n port49 -f values.yaml
    ```

Then, on **the port49d server**, ask port49d how much of its server certificate's life is left:

```sh title="On the port49d server"
curl -s 127.0.0.1:9049/metrics | grep '^port49_tls_server_certificate_lifetime_left_ratio'
```

You should see a number between 0 and 1, such as `0.98`. Exactly `1` means that the listener isn't on. With Helm, read the same port with
`kubectl get --raw "/api/v1/namespaces/port49/pods/port49-port49d-0:9049/proxy/metrics"`. A test from your own computer fails even when all is well,
because port49d answers only devices in its inventory.

## Replace the certificate or a CA {#replace}

port49d reads these files again within a minute. It needs no restart. With Helm, Kubernetes first needs up to two minutes to hand them to the pods.

- **Its own certificate:** put the new `server.pem` and its private key in place together. If another CA signed it, first load that CA on the devices. Two
  alerts watch it: [late](../reference/alerts.md#port49_tls_server_certificate_renewal_late) and
  [expired](../reference/alerts.md#port49_tls_server_certificate_expired).
- **The CA of the devices' certificates:** put the old and the new CA in `device-ca.pem`, give each device its new certificate, then take the old CA out. If you
  use `crls`, add the new CA's list first. The alert [`port49_trusted_ca_expiring`](../reference/alerts.md#port49_trusted_ca_expiring)
  opens a ticket 90 days before this CA ends.

<a id="leaked"></a>**If port49d's private key leaked,** a new certificate from the same CA doesn't shut the old one out: we don't know whether devices check for a revoked one. Get the new
certificate from another CA, and take the old CA off the devices.

With containers, change the files in `local/tls/` and run `docker compose run --rm setup`. We ran only the change of port49d's own certificate, with containers and
no device on TLS.

Next: [Move devices to TLS](../operate/devices/move-to-tls.md).

## How a device is identified

port49d finds the device in the inventory by the address it connects from. Its certificate must then name the same device: a DNS name equal to
the `name` in the inventory, or an address from its `addresses`. port49d doesn't read the common name. With another name
the login is refused with `identity_mismatch`.

On Junos you must also name the certificate on the device (`tls mutual-authentication certificate-id`), or every login is refused with
`no_client_certificate` ([Juniper Junos](device/juniper-junos.md)).

## Close port 49 {#tls-only}

!!! warning "Devices that still use port 49 lose their logins"
    They find nothing on port 49 and use their local account at once. Do this only when every device has `transport: tls` and you have
    tested a login on each.

Add [`listen: none`](../reference/config/port49d.md#listen) at the top level of `port49d.yaml`, and restart port49d. Helm always keeps port 49 open.

When you need it: [TLS problems](../troubleshoot/tls.md) and [every case](../agents/sign-in.md#tls).
