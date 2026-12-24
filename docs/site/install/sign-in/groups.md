---
title: Groups from your directory
description: Connect port49 to an LDAP directory for groups, certificate mapping and password sign-in, and set the bind, the site and group nesting.
---

# Groups from your directory

This page connects port49 to a directory (LDAP or Active Directory). At the end the broker can find the people behind your
`group:` subjects and the [`username_attribute`](../../reference/config/port49d.md#broker-directory-username_attribute) a device login uses. The directory is also where
[directory password sign-in](directory-password.md) checks passwords. It is off until you configure
`broker.directory`. Every key is in the [port49d reference](../../reference/config/port49d.md).

A [principal](../../reference/words-we-use.md) is the name port49 gives a person after checking their credential.

## Connect it

1. Describe the directory in the broker config. `deploy/compose/config/port49-broker.yaml`
   has a commented `broker.directory:` block to start from. A minimal Active Directory block with a Kerberos bind looks like this:

    ```yaml title="port49-broker.yaml"
    broker:
      directory:
        servers:
          - {uri: "ldaps://dc1.example.com", site: hq, priority: 10}
        ca_file: /etc/port49/directory/ca.pem
        bind:
          mechanism: gssapi
          principal: svc-port49@EXAMPLE.COM
          keytab_file: /etc/port49/directory/svc-port49.keytab
          krb5_conf: /etc/port49/directory/krb5.conf
        base_dn: dc=example,dc=com
        nested_groups: in_chain
    ```

    The keys that matter:

    - [`servers.uri`](../../reference/config/port49d.md#broker-directory-servers-uri): the directory server to ask
    - [`servers.site`](../../reference/config/port49d.md#broker-directory-servers-site): which site the server is in; the broker prefers its own
    - [`servers.priority`](../../reference/config/port49d.md#broker-directory-servers-priority): which server first, within a site
    - [`ca_file`](../../reference/config/port49d.md#broker-directory-ca_file): the CA that signs the directory's certificate
    - [`bind.mechanism`](../../reference/config/port49d.md#broker-directory-bind-mechanism): how the broker proves itself to the directory
    - [`bind.keytab_file`](../../reference/config/port49d.md#broker-directory-bind-keytab_file): the Kerberos key for the bind
    - [`base_dn`](../../reference/config/port49d.md#broker-directory-base_dn): where in the directory to search
    - [`nested_groups`](../../reference/config/port49d.md#broker-directory-nested_groups): how groups inside groups count

    The broker prefers servers in its own site, then the highest `priority`, then file order. A plain `ldap://` server
    needs `start_tls: true`.

2. Give the broker its site, and place the bind's files if it needs any.

    === "systemd"

        Put the keytab at `/etc/port49/directory/svc-port49.keytab` (0600, owned by `port49-broker`) with the `krb5.conf`
        beside it. Set the site with `sudo systemctl edit port49-broker`:

        ```ini title="/etc/systemd/system/port49-broker.service.d/override.conf"
        [Service]
        Environment=PORT49_SITE=hq
        ```

        It is not a secret, and brokers in different sites set different values.

    === "Containers"

        Put `ca.pem`, and for a Kerberos bind the keytab and `krb5.conf`, in `local/directory/`, beside `compose.yaml`. `setup` copies them to
        `/etc/port49/directory/` in the broker's volume at every `docker compose run --rm setup` and `up`, the keytab for the broker's user alone. Set `PORT49_SITE` in the broker service's `environment:`. It is not a
        secret, and replicas in different sites set different values.

    === "Helm"

        Set `broker.site` (the same for every replica of a release) and, for a Kerberos bind, `broker.directory.keytabSecret`:
        a Secret holding the keytab and `krb5.conf`, mounted at `/etc/port49/directory`.

3. Restart the broker, then read `port49_directory_server_up` on the broker's metrics port. Look for 1 on each server:
   port49 is still sending that server queries. A keytab that cannot be read, or holds no key for the principal, stops
   the start, and the log names the key.

### When the directory is unreachable

A directory outage never makes `/readyz` fail. What keeps working depends on how long it lasts:

1. For `grace` (4h by default), a session on a stored membership goes on.
2. Past `grace`, a [mint](../../reference/words-we-use.md) (a new token) or refresh is refused `directory_unavailable`.
3. Past [`session.staleness_ceiling`](../../reference/config/port49d.md#session-staleness_ceiling) (4h by default), a command is denied `context_stale`.

[Troubleshooting](../../fix/index.md) shows what a stale copy looks like.

### A server that stops answering {#a-server-that-stops-answering}

A firewall that dropped its state can leave a directory server open but silent. Each query then waits
[`broker.directory.query_timeout`](../../reference/config/port49d.md#broker-directory-query_timeout), and the broker dials a new connection. You see a brief burst of slow mints, with
`port49_directory_server_up` still 1, counted by `port49_directory_queries_total{outcome="fault"}`.

If a server keeps timing out, port49 stops sending it queries until a probe, every `circuit_breaker.probe_interval` (1m), finds it answering. That happens after
`circuit_breaker.failure_threshold` faults in a row, and `port49_directory_server_up` then drops to 0.

## Bind

`bind.mechanism` is one of three:

- `gssapi` uses a Kerberos keytab (`principal`, `keytab_file`, `krb5_conf`). It is only a way to bind to the
  directory. port49 has no Kerberos sign-in for people.
- `external` binds with a TLS client certificate (`tls_cert_file`, `tls_key_file`).
- `simple` binds with `bind_dn` and `password_secret_ref`. It is the weakest. Name the password as `file:/path`, read
  when the directory opens and never printed. Use a file, not `env:NAME`, which a container's `docker inspect` shows.

| Directory | Use | Notes |
|---|---|---|
| OpenLDAP | `external`, mapped by `olcAuthzRegexp`, with `nested_groups: recursive` | `in_chain` answers empty there, so nobody matches a group and access is refused |
| Samba AD | `simple` or `gssapi` | SASL EXTERNAL is refused (LDAP result 1), which port49 counts as a server fault: it stops sending queries to every server and `port49_directory_server_up` drops to 0. `gssapi` needs `ldap server require strong auth = allow_sasl_over_tls`. `in_chain` works |
| Windows AD | `external` over `ldap://` with `start_tls: true` | `ldaps://` gets result 7. Result 49 means the certificate is unmapped or that DC's KDC is down. `gssapi` is refused under `LdapEnforceChannelBinding = 2` |

We tested the Windows row on Windows Server 2025 only. We haven't tested older Windows Server releases.

??? info "How we tested this"
    Windows AD: [L44](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L44-windows_ad.md). OpenLDAP:
    [L42](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L42-openldap.md). Samba:
    [L43](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L43-samba_ad.md).

## Who a person is

[`principal_attribute`](../../reference/config/port49d.md#broker-directory-principal_attribute) and [`username_attribute`](../../reference/config/port49d.md#broker-directory-username_attribute) must be writable only by directory administrators, and need a
case-insensitive matching rule. Whoever can write them chooses who a person is.

port49 ties a principal to the directory entry it first saw, by the entry's immutable id (`entryUUID` or `objectGUID`), so a
rename is followed. Two entries claiming one principal are refused `identity_ambiguous`. A username that two entries claim is
refused `username_collision`.

When a person's entry is rebuilt with a new id, run [`port49 directory forget <principal>`](../../reference/commands/port49.md#port49-directory-forget) on your workstation, through your
agent. It releases the tie, and needs the `forget_principals` right and a touch.

[`nested_groups`](../../reference/config/port49d.md#broker-directory-nested_groups) is `in_chain` (Active Directory's chain matching), `recursive` or `direct`. `prewarm` looks up group
members ahead of a person's first login. [`broker.refresh_interval`](../../reference/config/port49d.md#broker-refresh_interval) (5m by default) re-verifies every live principal.

## Certificate mapping

[`certificate_mapping`](../../reference/config/port49d.md#broker-directory-certificate_mapping-kind) says how a client certificate finds its directory entry:

1. The certificate must match exactly one entry. No match is refused `identity_unmapped`, and more than one is refused
   `identity_ambiguous`. port49 never picks one.
2. `kind` says which field is compared: `issuer_serial`, `sid`, `san_upn`, `san_email`, `subject_dn` or `cn`.
3. `issuer_serial` and `sid` are strong. Only your PKI can produce a certificate that matches: `issuer_serial` is the
   exact certificate stored in the entry, and `sid` is the Windows SID in the certificate, which must equal the entry's `objectSid`.
4. The other kinds match a name, and any CA the broker trusts could issue a certificate with that name. So they need
   `allow_weak: true` and `issuers` (the CAs you accept).

### Windows AD with `external` bind

The directory finds a person's entry from the certificate through `altSecurityIdentities`, so each entry holds the string
for its certificate. port49 computes the same string Windows does:

```text title="altSecurityIdentities value"
X509:<I>DC=com,DC=corp,CN="corp, ""east"" CA"<SR>11AC0000000012
```

That is the value for an issuer `DC=com, DC=corp, CN=corp, "east" CA`. `<I>` is the issuer's RDNs, most significant
first, and `<SR>` is the serial's bytes reversed in upper-case hex.

??? info "How a value is quoted, and what is unmeasured"
    A value is quoted as Windows' CertNameToStr quotes it: if it is empty, contains any of `,+="<>#;` or a newline, or
    has leading or trailing white space, with an inner `"` doubled. A backslash and a slash are not quoted.

    We tested a comma, a plus, an inner quote and a leading space. We haven't tested an empty value, trailing white space,
    `=`, `<`, `>`, `#`, `;`, a newline and white space other than a plain space. If a certificate's issuer holds one,
    test it first.

A multi-valued relative distinguished name in the issuer has no one string, so port49 does not guess one. The mapping is
empty and the certificate is refused `identity_unmapped`.

### When a certificate is refused `identity_unmapped`

Read the broker's detail line. It names the cause:

| The line says | Cause and fix |
|---|---|
| `directory: identity_unmapped: no entry under <BaseDN>` | No entry holds the string. Compute it as above from the certificate's issuer and serial, or read it from the entry that should hold it. The line does not print the value it searched for. |
| `the certificate's issuer "<issuer>" is not one broker.directory.certificate_mapping.issuers pins` | The CA is not in `issuers`. Add it, or the certificate is not one you accept. |
| `the certificate carries <n> UPN SANs; exactly one maps` | The certificate has several UPN SANs. Reissue it with one. |
