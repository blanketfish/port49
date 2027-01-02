---
title: Sign in with a client certificate
description: Let people sign in with a certificate from your company's CA, and make port49 refuse the ones the CA has revoked.
---

# Client certificate

Let people sign in with a certificate that your company's CA already gave them. The broker trusts that CA, and refuses a
certificate the CA has revoked.

You need the CA's certificate, and certificates that hold **exactly one email address** as a subject alternative name.
`alice@example.com` there becomes `user:alice@example.com` in your policy. port49 doesn't read the common name.
The CA must publish which certificates it has revoked.

## 1. Name the CA

On **every broker server**:

```yaml title="port49-broker.yaml"
broker:
  identity:
    humans:
      - {type: certificate, client_ca_file: /etc/port49/broker/client-ca.pem}
```

[`client_ca_file`](../../reference/config/port49d.md#broker-identity-humans-client_ca_file) holds one CA certificate. This is how port49
ships, so with systemd and containers you only need the file in place. With Helm it is the key `people-ca.pem` of the Secret
`port49-sign-in-ca`, named by `broker.signInCASecret`, and the path is `/etc/port49/sign-in-ca/people-ca.pem`.

## 2. Say how port49 learns that a certificate was revoked

A CA tells the world in one of two ways: a server that answers for one certificate (OCSP), or a list it publishes (a CRL).
On **your computer**, look in one person's certificate:

```sh title="On your computer"
openssl x509 -in alice.pem -noout -ext authorityInfoAccess,crlDistributionPoints
```

!!! warning "The wrong choice refuses everyone"
    Linux packages ship set to OCSP. Containers ship with the check off, for a trial. If you see no `OCSP - URI:` line, which is common with AD CS and step-ca, use the CRL.

=== "OCSP"

    On **every broker server**:

    ```yaml title="port49-broker.yaml"
    broker:
      certificate_status: {ocsp: {use_aia: true}}
    ```

=== "CRL"

    On **every broker server**:

    ```yaml title="port49-broker.yaml"
    broker:
      certificate_status:
        crls:
          - name: corp_ca
            url: http://crl.example.com/corp-ca.crl
            issuer_file: /etc/port49/broker/client-ca.pem
    ```

    - [`url`](../../reference/config/port49d.md#broker-certificate_status-crls-url) is the `URI:` you saw. A list kept as a
      [`file`](../../reference/config/port49d.md#broker-certificate_status-crls-file) works too, except with Helm.
    - [`issuer_file`](../../reference/config/port49d.md#broker-certificate_status-crls-issuer_file) is the CA that signs the list.
    - If an intermediate CA issues people's certificates, name the root's list too. Without it, everyone is refused.

!!! warning "Never use `disabled: true` outside a trial"
    With `certificate_status: {disabled: true}`, a stolen certificate keeps working after your CA has revoked it.

If you connect a [directory](groups.md), a person's certificate must match exactly one entry there. If none or several match, port49 refuses it and never picks
one.

## 3. Restart the broker

[`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config) reads the config first. With Helm, put the block
under `config.broker` in `values.yaml`.

--8<-- "docs/site/_snippets/restart-broker.md"

Read the broker's log. If a line says that certificates `will be refused`, it names the CA that no list covers.

## Keep the list fresh

!!! warning "A list that runs out locks everyone out"
    Every CRL has a date for its next update. If your CA hasn't published a new one by then, port49 refuses every certificate with
    `certificate_status_unavailable`. The alert [`port49_broker_crl_next_update_passed`](../../reference/alerts.md#port49_broker_crl_next_update_passed) warns
    you, if you [turned on monitoring](../monitoring.md).

To let people in while the CA is broken, set [`on_unavailable: allow`](../../reference/config/port49d.md#broker-certificate_status-on_unavailable). Revoked certificates
then get in too, so set it back afterwards.

When someone leaves your company, revoke their certificate at the CA. port49 reads a list, and asks an OCSP responder about each certificate with an open session, every 10 minutes
([`refresh_interval`](../../reference/config/port49d.md#broker-certificate_status-refresh_interval)). Their open sessions end within about 10 minutes
after your CA's responder knows, and a new token may still be issued for up to an hour. A certificate that your CA only puts on hold stops new tokens but ends no session: run
[`port49 revoke`](../../reference/commands/port49.md#port49-revoke) for it ([how](../../operate/people/revoke.md)). To end access at once, run it for any certificate.

## Replace the CA {#replace-the-ca}

The broker trusts one CA at a time. At the restart, everyone with a certificate from the old CA is signed out and can't come back with it.

1. Give everyone a certificate from the new CA first.
2. On **every broker server**, put the new CA in place of the old one. If you use them, change
   [`certificate_mapping.issuers`](../../reference/config/port49d.md#broker-directory-certificate_mapping-issuers), and `issuer_file` and `url` under `certificate_status`, in
   the same edit.
3. Run [`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config), and restart every broker as in step 3 above.
4. People run [`port49 login`](../../reference/commands/port49.md#port49-login) with their new certificate.

When this CA ends, everyone with a certificate is refused. The alert [`port49_trusted_ca_expiring`](../../reference/alerts.md#port49_trusted_ca_expiring)
opens a ticket 90 days before.

We ran this with containers. We haven't tested it with systemd or Helm.

Next: [Set up your own client](../your-client.md), and sign in.

When you need it: [every case](../../agents/sign-in.md#certificates).
