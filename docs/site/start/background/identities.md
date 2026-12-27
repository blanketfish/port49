---
title: Identities
description: How port49 knows who is logging in, for people and for scripts, and which device they are logging in to.
---

# Identities

port49 has no accounts or passwords of its own. It checks a credential you already have, and turns it into one name. The
policy and the log use that name.

| Who | What port49 checks | The name in the policy and the log |
|---|---|---|
| A person | their sign-in at your identity provider (OIDC), their client certificate, or their directory password and a code | `user:alice@example.com` |
| A script on a server | a certificate with a SPIFFE ID, which is a name written as an address | `spiffe://example.com/host/backup-01` |
| A pod in Kubernetes | its service account token | `system:serviceaccount:netops:backup` |
| A script with a client at your identity provider | the token it gets there | `app:backup-job` |

To choose for people, see [Which one is yours?](../../install/sign-in/which-one-is-yours.md). For everything else, see
[Scripts and services](../../install/scripts-and-services.md).

## Groups come from your directory

If the policy gives access to a group, the broker looks up the person's groups in your LDAP directory or Active Directory when
they ask for a token. It ignores a group in a certificate or in the identity provider's token. Without a directory, the policy lists
each person by name.

A person's certificate must match exactly one entry in the directory. If none or several match, port49 refuses it and never picks
one. Without a directory, the name is the one email address in the certificate.

## After a sign-in

After an OIDC or directory sign-in, the broker gives the person's computer a certificate, for 12 hours by default. The broker signs it with a
small CA of its own. No device ever sees it.

- **On the broker:** protect [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir) like a private key, because that
  CA's key is in it. Don't trust this CA anywhere else.
- **On the person's computer:** a key kept in a file can be copied, and the copy works until the certificate ends. A key in
  a TPM or a [hardware key](../../use/hardware-keys.md) can't be copied.
  [`issued_key_store`](../../reference/config/client.md#issued_key_store) says where it is kept.

**Wrong passwords.** Your directory's own lockout rules apply: a wrong password at `port49 login` counts there, as it does anywhere else. port49 also makes you wait after 5 wrong tries, for 1 minute at first and up to 1 hour. An admin can clear that with [`port49 directory unlock`](../../reference/commands/port49.md#port49-directory-unlock). Logging in to a device never uses your directory password.

## People and scripts stay apart {#trust-domains}

A leaked script credential must never open a person's access. So port49 doesn't decide by a name or a group who is a person. It
decides by the list in the broker's config that accepted the credential:

```yaml title="port49-broker.yaml"
broker:
  identity:
    humans:
      - {type: x509, trust_anchor_file: /etc/port49/broker/client-ca.pem}
    machines:
      - type: x509
        trust_anchor_file: /etc/port49/broker/workload-ca.pem
        spiffe_trust_domains: [example.com]
```

A credential that neither list accepts is refused with `trust_domain_unresolved`. To keep the two apart:

- Use two CAs that have nothing to do with each other. The broker won't start if one signed the other, and it refuses a certificate
  that leads to both.
- For OIDC, set [`principal_claim`](../../reference/config/port49d.md#broker-identity-humans-principal_claim) to something only your
  provider's administrators can change. A person who can edit it can become someone else.
- In Kubernetes, list only the [namespaces](../../reference/config/port49d.md#broker-identity-machines-namespaces) whose jobs log in to
  devices.

## A device is known by its address {#how-port49-uses-the-inventory}

port49d finds a device in your inventory by the address its connection comes from. It believes nothing the device says about
itself, and doesn't answer an address it doesn't know.

!!! warning "Whoever can edit the inventory can change who gets in"
    The policy picks devices by what the inventory says about them, such as `site` or `role`. Let only the people edit it who
    may also change the policy ([more](../../install/devices/index.md#who-may-write-the-inventory)).

### Quarantine {#quarantine}

Sometimes the policy doesn't fit one device, for example because its platform has no such privilege level. port49 then
puts that device in quarantine: it stops answering it, and the device uses its local account. All others go on as before.
[What to do](../../troubleshoot/devices-left-out.md#quarantine).
