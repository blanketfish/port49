---
title: Groups from your directory
description: Connect port49 to Active Directory or LDAP, so that your policy can give access to a group.
---

# Groups from your directory

Connect the broker to Active Directory or LDAP, so your policy can give access to a group. You need this
to name groups in the policy, however people sign in, and always with a [directory password](directory-password.md).

You need:

- **The CA's certificate** that signs your directory servers' certificates.
- **An account that port49 can search with.**
- **The same name in both places.** A person signs in as `alice@example.com`, and exactly one directory entry must hold that name. port49 looks in
  `userPrincipalName`, and in another field if you set [`principal_attribute`](../../reference/config/port49d.md#broker-directory-principal_attribute).

## 1. Choose how the broker signs in to the directory

| Directory | [`mechanism`](../../reference/config/port49d.md#broker-directory-bind-mechanism) | Know this first |
|---|---|---|
| Windows AD | `gssapi` (a keytab) | Refused if your servers enforce channel binding (`LdapEnforceChannelBinding = 2`). Then use `external`, a client certificate, over `ldap://` with `start_tls: true`. We tested Windows Server 2025 only. |
| Samba AD | `gssapi` | Needs `ldap server require strong auth = allow_sasl_over_tls` in Samba. `external` doesn't work. |
| OpenLDAP | `external`, mapped by `olcAuthzRegexp` | Set `nested_groups: recursive`. With `in_chain`, nobody is in any group. |

`simple`, a name and a password, works too. It is the weakest; the password is in a file on the broker.

## 2. Describe the directory

On **every broker server**, add your directory to the config, here Active Directory with a keytab:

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
    user_filter: "(&(objectClass=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
    nested_groups: in_chain
```

- [`servers`](../../reference/config/port49d.md#broker-directory-servers-uri): list more than one. The broker prefers its own
  [`site`](../../reference/config/port49d.md#broker-directory-servers-site), then the highest `priority`.
- [`user_filter`](../../reference/config/port49d.md#broker-directory-user_filter): this one leaves out accounts disabled in Active Directory, so
  disabling an account ends its port49 access within about 5 minutes. Without it, a disabled account keeps its access. An expired account keeps its access with or without this line: disable the account of someone who leaves. Untested: try it on one account. With OpenLDAP, leave the line out.
- [`nested_groups`](../../reference/config/port49d.md#broker-directory-nested_groups): `in_chain` for Active Directory, `recursive`
  elsewhere, `direct` if no group holds another group.

If people sign in with client certificates, the broker also needs
[`certificate_mapping`](../../reference/config/port49d.md#broker-directory-certificate_mapping-kind), which says how a certificate finds its entry
([how to choose](../../agents/sign-in.md#certificate-mapping)).

## 3. Put the files in place

=== "systemd"

    Put the files in `/etc/port49/directory/`, the keytab with mode 0600 and owned by `port49-broker`. Name the server's site with
    `sudo systemctl edit port49-broker`:

    ```ini title="/etc/systemd/system/port49-broker.service.d/override.conf"
    [Service]
    Environment=PORT49_SITE=hq
    ```

=== "Containers"

    Put the files in `local/directory/`, beside `compose.yaml`. Set `PORT49_SITE: hq` in the broker service's `environment:`.

=== "Helm"

    Put the keytab, `krb5.conf` and `ca.pem` in one Secret, and name it with `broker.directory.keytabSecret`. Set `broker.site: hq`. Put the block of step 2 under
    `config.broker` in `values.yaml`.

## 4. Take the usernames out of the policy

!!! warning "Do this before the restart"
    With a directory, a person's username comes from their entry
    ([`username_attribute`](../../reference/config/port49d.md#broker-directory-username_attribute)). The broker refuses to start with a policy that
    still has `username:` on a person. Leave it on scripts and services.

[Put the changed policy in place](../../operate/policy/put-in-place.md). port49d takes it at once. **The broker's log says `refused` and `username is required` until its
restart below. Go on, and don't put the names back.** With Helm, one `helm upgrade` changes both.

Then check the config
([`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config)) and restart the broker:

--8<-- "docs/site/_snippets/restart-broker.md"

## 5. Check it

=== "systemd"

    On **the broker server**:

    ```sh title="On the broker server"
    curl -s 127.0.0.1:9050/metrics | grep -e '^port49_directory_server_up' -e '^port49_directory_queries_total'
    ```

=== "Containers"

    On **the broker server**:

    ```sh title="On the broker server"
    curl -s 127.0.0.1:9050/metrics | grep -e '^port49_directory_server_up' -e '^port49_directory_queries_total'
    ```

=== "Helm"

    **Where you run kubectl and helm**:

    ```sh title="Where you run kubectl and helm"
    kubectl get --raw "/api/v1/namespaces/port49/pods/port49-broker-0:9050/proxy/metrics" | grep -e '^port49_directory_server_up' -e '^port49_directory_queries_total'
    ```

You should see `port49_directory_server_up` at `1` for each server. A `port49_directory_queries_total` line with `outcome="refused"` above 0 means that the directory refused the broker's own sign-in, or a new password that someone put in the file: the broker's log says which. After a wrong new password it stays above 0 until a restart. [Give someone access](../../operate/people/give-access.md) shows a group in the policy.

## Change the password or keytab {#change-the-password}

1. Change it in the directory, and put the new file in place of the old one, with the same owner and mode. With containers, put it in
   `local/directory/` and run `docker compose up -d`. With Helm, make the Secret again. The same goes for a client certificate and its key.
2. Wait up to two minutes (with Helm, three). Each broker tries the new file with one bind, and uses the old one until the directory accepts it. Put the right file in place before any restart. Each broker binds on its own, so a wrong password costs one refused bind per broker.
3. Check that the [log](../../troubleshoot/index.md#read-the-log) says `is in use`, and that someone can sign in.

If the directory refuses the new file, the log says `refused the new`, and `port49_changed_file_not_in_use{file="directory_login"}` is 1.

**The directory's CA:** put the old and the new CA in [`ca_file`](../../reference/config/port49d.md#broker-directory-ca_file). The broker reads it at each new
connection, with no restart. We tested the password change against a simulated directory in code, and haven't run it against a real one.

## Who can change an entry

!!! warning "Whoever can write these fields can become someone else"
    Only directory administrators may write `principal_attribute` and `username_attribute`. If people can edit their own `mail`, for example, don't use it.

port49 remembers which entry a name belongs to. If you delete someone's entry and make it again, port49 refuses them until you
[confirm the new one](../../operate/people/recreated-directory-entry.md).

## If the directory goes down {#a-server-that-stops-answering}

port49 works on for 4 hours with what it knows. After that it refuses new logins and then commands. If a firewall drops the connection
silently, logins are slow for a moment until the broker connects again.

Next: go back to the page of your sign-in way ([OIDC](oidc.md), [client certificate](client-certificate.md), [directory password](directory-password.md)),
or [set up your own client](../your-client.md).

When you need it: [every case](../../agents/sign-in.md#directory).
