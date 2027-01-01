---
title: "Sign-in and TLS: every case"
description: Every rule, limit, log line and measurement behind the pages on how people, scripts and devices prove who they are.
---

# Sign-in and TLS: every case

This page is for AI agents and for anyone who needs every case. For a task, use the menu. The setup steps are under
[Which one is yours?](../install/sign-in/which-one-is-yours.md), [TACACS+ over TLS](../install/tls.md) and
[Script and service identities](../install/script-identities.md).

## OIDC {#oidc}

### What a provider must send

port49 refuses a person's ID token unless all of this is true (`internal/oidc/verify.go`):

- `iss` equals [`issuer`](../reference/config/port49d.md#broker-identity-humans-issuer), and `aud` names
  [`client_id`](../reference/config/port49d.md#broker-identity-humans-client_id).
- `exp`, `iat` and `auth_time` are numbers. A token without `auth_time` is refused with `the provider did not send the auth_time claim` and the fix. In Entra ID an admin adds `auth_time` as an optional claim on the ID token.
- `sub` is 1 to 255 printable ASCII characters.
- The claim in [`principal_claim`](../reference/config/port49d.md#broker-identity-humans-principal_claim) (`email`, `preferred_username` or
  `upn`) is a string in printable ASCII with an `@`, at most 255 characters. port49 lower-cases it into `user:<value>`.
- With `principal_claim: email`, `email_verified` is `true`. Without it: `its email is not verified (email_verified is not true)`.
- The domain is in [`principal_domains`](../reference/config/port49d.md#broker-identity-humans-principal_domains), matched exactly. No subdomain
  is implied. Two verifiers at different issuers may not share a domain.
- The signature uses one of [`algorithms`](../reference/config/port49d.md#broker-identity-humans-algorithms), `RS256` by default.

The client asks for the scope `openid` and whatever [`scopes`](../reference/config/port49d.md#broker-identity-humans-scopes) adds. It uses the
authorization code flow with PKCE (`S256`) and `prompt=login`, and listens on `http://127.0.0.1:<port>/callback`. With
[`oidc_redirect_port`](../reference/config/client.md#oidc_redirect_port) unset it takes port 18749, and stops with an error if that port is in use. `0` takes a free port.

The config refuses an `oidc` entry under `humans` with no `issuance`, unless a `certificate` entry and `per_login_mfa.idp_mfa` are both there.

A refused token is one line in the broker's log an hour at most for each kind, such as
`identity: a bearer token was refused (identity_unmapped): ...`.

A workload client's `sub` comes from the provider: in Keycloak the user id under the client's "Service account roles", in Entra ID the service principal's object id.

### What we know about each provider

| | Keycloak 26.4.7 | Microsoft Entra ID | Okta |
|---|---|---|---|
| Measured with port49 | yes | not measured | not measured |
| `auth_time` | sent | an [optional claim](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference), to be added for the ID token | always, says [Okta's reference](https://developer.okta.com/docs/api/openapi/okta-oauth/guides/overview/) |
| `email_verified` | sent with the scope `email` | not in its [list of claims](https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration), so `principal_claim: email` refuses everyone | with the code flow, Okta's reference lists only `email` in the ID token for the scope `email` |
| `preferred_username` | a bare name, refused. With **Email as username** in the realm it is the address (we haven't tested that) | needs the scope `profile`. Microsoft warns that the value can change and be reused | needs the scope `profile`. By default it is the Okta username |
| Back-channel logout | yes, if **Front channel logout** is off for the client | none in its discovery document, only front-channel | unknown |
| Redirect address | exact match for a registered port. Registered without a port, any port is accepted | the portal's form refuses `http://127.0.0.1`, the manifest takes it | register the exact address |

Keycloak's redirect rules are in [the L55 note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L55-keycloak.md). A client made in Keycloak's
admin console starts with **Front channel logout** on, and Keycloak then skips the back-channel logout (read in its source, release 26.4.7).

### How long access lasts

- The issued certificate lasts [`certificate_lifetime`](../reference/config/port49d.md#broker-identity-issuance-certificate_lifetime): 12 hours by default, 1 to 24.
- port49 doesn't ask the provider again in that time. Disabling the person there changes nothing until the certificate ends.
- A device session ends at its role's [`max_session_age`](../reference/config/policy.md#roles-max_session_age), counted from the moment the agent's
  connection to the broker was made. If the agent reconnected late in the certificate's life, a device session can outlast the certificate.

### When the provider is unreachable

The broker keeps the provider's signing keys in [`broker.state_dir`](../reference/config/port49d.md#broker-state_dir) (`oidc-<hash>.json`) and fetches them
again every [`jwks_refresh_interval`](../reference/config/port49d.md#broker-identity-jwks_refresh_interval) (1h). A failed fetch never changes `/readyz`.

1. Tokens signed by the keys it holds keep verifying, up to [`jwks_max_age`](../reference/config/port49d.md#broker-identity-jwks_max_age) (24h by default, up to 720h).
2. After that, every token from that provider is refused with `identity_provider_unavailable`.
3. Certificate logins and live device sessions are unaffected throughout.
4. To accept the held keys longer, raise `jwks_max_age` and restart the broker. With etcd, check that the store is reachable first,
   because a start waits for it. With the memory store, a restart ends every session.

```text title="You should see"
identity: <issuer>: no key refreshed within broker.identity.jwks_max_age (<jwks_max_age>; the last at <time>); every token from it is refused identity_provider_unavailable until a fetch succeeds; certificate logins and live device sessions are unaffected; to accept the held keys meanwhile, raise broker.identity.jwks_max_age (up to 720h) and restart <process> after checking that the store is reachable, because a start waits for it
```

Behind a proxy, set `HTTPS_PROXY` and `NO_PROXY` on the broker. The start line says how each issuer is fetched.

### Where a person's ID token is accepted

- `POST /v1/certificate`, to exchange a fresh sign-in for a certificate. The sign-in must be at most 5 minutes old and bound to the
  request. Otherwise the answer is `sign_in_not_fresh`, `sign_in_not_bound` or `sign_in_not_certifiable`.
- `POST /v1/mfa`, as the proof of an `idp_mfa` check at a device login.

Anywhere else, including `/v1/refresh`, it is refused with 401 `trust_domain_unresolved`, so a stolen ID token can't be used to act as the person.

At `POST /v1/certificate` the token's nonce must name the public key of the certificate request, and that key must sign the
request, or the answer is `sign_in_not_bound`. A sign-in is exchanged once; a second exchange gets `sign_in_spent`.
[`max_token_age`](../reference/config/port49d.md#broker-identity-max_token_age) is 2h by default and [`clock_skew`](../reference/config/port49d.md#broker-identity-clock_skew) is 1m.

### Back-channel logout

The provider posts a form-encoded `logout_token`, at most 16 KiB, to `https://<broker>:<port>/v1/logout`. It must be able to reach the
broker there. With two brokers, `<broker>` is the name both brokers' certificates carry.

- A logout token that carries both `sid` and `sub` is handled as two logouts, so every session of that `sub` ends, not only the one that
  signed out. Both sessions were refused with `credential_revoked`.
- A logout leaves no standing mark, so the person can sign in again after `clock_skew`. In the decision log the revoke has the origin
  `backchannel_logout <issuer>`.
- The broker keeps the logout record for `max_token_age` plus twice `clock_skew`. On a broker that issues certificates it is
  `max(max_token_age, 24h)` plus twice `clock_skew`.
- If the broker can't write the record, it answers 503 so that the provider may retry. Keycloak doesn't retry.
  [A logout did not land](../reference/log-lines.md#a-logout-did-not-land) has the two forms of the log line. Recover with
  [`port49 revoke --principal <principal>`](../reference/commands/port49.md#port49-revoke) and then `port49 revoke --undo --principal <principal>`:
    - If the decision log shows the `backchannel_logout` record, undo at once.
    - If the logout wrote nothing, undo only after the time the line prints. Undoing early lets the held token mint again.

Measured: cells 6a to 6e of the [Arista EOS end-to-end run](https://github.com/blanketfish/port49/blob/main/tests/lab/results/oidc-e2e-arista_eos.md),
and the token forms and the missing retry in [the L45 note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L45-keycloak.md).

## Client certificates {#certificates}

- The name is the one `rfc822Name` in the subject alternative names, in lower case. No address, or two, is refused. A certificate that lists extended key
  usages must list client authentication.
- With [`broker.directory`](#directory) on, the directory entry gives the name, through [the mapping](#certificate-mapping).
- [`client_ca_file`](../reference/config/port49d.md#broker-identity-humans-client_ca_file) holds one certificate, and it must be a CA's. An old version 1
  certificate can't say whether it is a CA, so it is refused.
- `certificate_status` is required wherever a client certificate verifier is configured, in the broker block and in the `tls_listener` block. Without one, it is refused.
- `disabled: true` takes no other key, and port49d says at every start
  ``certificate status checking is disabled (broker.certificate_status.disabled): a certificate revoked at its CA keeps minting until `port49 revoke --cert` ``.

### Status sources

A CRL entry has a unique `name` (lowercase letters, digits and `_`), exactly one of `file` and `url` (`http` or `https`), and a required `issuer_file`. Lists are
fetched or re-read every [`refresh_interval`](../reference/config/port49d.md#broker-certificate_status-refresh_interval) (10 minutes, 1 minute to 24 hours).

OCSP takes a fixed `responder` or `use_aia: true`, and `hash: sha1` for a responder that knows no SHA-256 CertID. With both, the CRL is asked
first and OCSP decides only what the CRL left open. The chart's own `ocsp: {use_aia: true}` stays beside a `crls:` you add in the values.

A CRL served over https from a private CA needs that CA's root in the broker's trust store: the system's, or a file named by
`SSL_CERT_FILE` in the broker's environment. On systemd, set it with `systemctl edit port49-broker`. With containers, set it in the broker
service's `environment:` and mount the file too. The Helm chart has no value for it.

Each verified list is kept as `crl-<name>.der` in [`broker.state_dir`](../reference/config/port49d.md#broker-state_dir) (beside
[`broker.revocations_file`](../reference/config/port49d.md#broker-revocations_file) for a single-process port49d), so a restart during a
publisher outage keeps serving it.

`issuer_file` is the CA certificate that signs the list. port49d refuses to start, naming the source, unless the file holds exactly one PEM
block, and that is the trust anchor or a CA the anchor signed. Otherwise a list for an issuer the broker doesn't trust would vouch for certificates.

A list is used only if it verifies against that certificate: signed by it, a matching issuer name and authority key identifier, not
dated in the future, no weak algorithm. A delta CRL, a list with a critical extension port49 doesn't understand, or one scoped in a way its
certificates don't name is refused and counted at `port49_crl_loads_total{outcome="refused"}`.

An intermediate CA needs the root's list too, with the root as `issuer_file`, or OCSP for it. Otherwise nothing says whether the intermediate itself was revoked,
and every certificate under it is refused.

At start port49d says which CA nothing covers, and never refuses to start over it:

- Under `on_unavailable: refuse`: `certificates issued by <CA> will be refused (503; final at port49 workload): nothing covers that CA's own certificate; name the root CA's CRL`.
- Under `allow`: `certificates issued by <CA> will be admitted with their revocation status unchecked (on_unavailable: allow): nothing covers that CA's own
  certificate; name the root CA's CRL`.

### A list kept as a file, with containers

Put it in `local/broker/` as `<name>.crl`, PEM or DER. `setup` copies every `*.crl` there into the broker's folder at every
`docker compose run --rm setup` and `up`. Name it with `file: /etc/port49/broker/<name>.crl` in place of `url:`. To replace the list, put the new file over
the old one and run `setup` again. The broker reads it within `refresh_interval`, with no restart. With Helm there is no way to mount a file for it.

For a test CA that has no list yet, make an empty one where the CA's certificate and key are:

```sh title="On your CA"
printf '[ca]\ndefault_ca = c\n[c]\ndatabase = index.txt\ncrlnumber = crlnumber\ndefault_md = sha256\ndefault_crl_days = 30\ncertificate = client-ca.pem\nprivate_key = client-ca-key.pem\n' > crl.cnf
touch index.txt && echo 01 > crlnumber
openssl ca -config crl.cnf -gencrl -out corp_ca.crl
```

It is good for `default_crl_days` days. Make the next one before then, or the broker refuses every certificate.

### When the status is unknown

[`on_unavailable`](../reference/config/port49d.md#broker-certificate_status-on_unavailable) decides, when a CRL is past its next update, an OCSP responder is
down, or an issuer has no source at all:

- `refuse` (the default) answers `503 certificate_status_unavailable` with `Retry-After: 60`, reason `trust_domain_unresolved`. Nothing is minted.
  For an issuer with no source, retrying doesn't help.
- `allow` admits the certificate, and the broker says so (`admitting a certificate whose revocation status cannot be established`). A certificate from an
  issuer nothing covers is admitted with its revocation status unchecked.

A certificate that a CRL or OCSP lists as revoked, or one under a revoked issuing CA, is refused with `credential_revoked` at login and at every mint.
If it holds a connection, a device session or an unspent token, port49 also marks it as
[`port49 revoke --cert`](../reference/commands/port49.md#port49-revoke) would, with the origin `crl <name>` or `ocsp <responder>`. A revoked issuing CA
is refused and not marked. [Undoing](../operate/people/revoke.md#lifting) says why undoing such a mark doesn't help.

Freshness follows the broker's clock, so a clock step forward can make a fresh list stale. Keep time synchronized.

Watch `time() - port49_crl_next_update_timestamp_seconds > -3600`, `port49_cert_status_unavailable_total` and `port49_crl_loads_total`. All carry a
`component` label of `broker` or `tls_listener`. The alerts that ship cover both: `port49_tls_cert_status_unavailable` and
`port49_crl_next_update_passed` for `tls_listener`, `port49_broker_cert_status_unavailable` and `port49_broker_crl_next_update_passed` for `broker`.

## Directory password {#directory-password}

Each sign-in runs in this order: the broker checks the code and consumes its step, makes one bind as the person's own entry, and issues the certificate. So a password
spray never reaches the directory for someone who has a code. Service accounts and workload entries are refused.

Limits ([`rate_limits`](../reference/config/port49d.md#broker-identity-humans-rate_limits-window)):

1. Each person gets 5 tries judged. The 5th wrong one starts a wait of 1 minute, the 6th 5 minutes, the 7th 15 minutes, and the 8th and every later one 1 hour. After each wait one try is judged. The schedule is fixed. Each source address gets 50 failures in a fixed 15 minutes (`window` is for the source only). Inside a wait, or past the source's limit, the answer is `429 sign_in_throttled` with `Retry-After`.
2. Each try counts when it arrives, before it is checked, so parallel tries can't slip past. A try inside a wait is refused first: it is not counted, uses no code, and asks the directory nothing. A right code and a wrong one get the same answer. A broker or directory fault that judged nothing gives the try back and leaves no wait.
3. A successful sign-in clears that person's count and wait. [`port49 directory unlock <principal>`](../reference/commands/port49.md#port49-directory-unlock) does too. Otherwise the count ends 24 hours after the last counted try.
4. The count is per region, so N regions allow N times as many tries. port49 does not stay under your directory's own lockout: a wrong password counts there as it does anywhere else.

A person with no authenticator enrolls at a sign-in whose password is right, only while a window is open:

| Window | Opens when | Default |
|---|---|---|
| `enrollment.open_until` | until a time you set, for everyone | none |
| `enrollment.new_entries_for` | after the entry's creation (`whenCreated` or `createTimestamp`) | 336h |
| `enrollment.reopen_for` | after [`port49 directory reset-second-factor`](../reference/commands/port49.md#port49-directory-reset-second-factor), for one person or `--all` | 24h |

Outside every window the answer is 403 `enrollment_closed`. An entry with no creation time never opens the `new_entries_for` window. Every
enrollment is an `enroll` record in the decision log.

The enrollments live in a sealed file in [`broker.state_dir`](../reference/config/port49d.md#broker-state_dir), or in etcd. The broker never creates the store itself, because a store that
went missing must not reopen enrollment for everyone. If the store is missing or unreadable:

1. Password sign-in is refused with 503 `enrollment_store_lost`. Every other sign-in keeps working. `port49_directory_enrollment_store_ok` is 0.
2. If the log says a key is missing, put it back as `encryption.previous` and restart the broker. Otherwise restore from a backup with
   [`port49 directory import-enrollments`](../reference/commands/port49.md#port49-directory-import-enrollments). With no backup, run
   `port49 directory reset-second-factor --all` and let everyone enroll again.
3. [`port49-broker export-enrollments`](../reference/commands/port49-broker.md#port49-broker-export-enrollments) writes the copy for the backup.

A broker that is running finds a new store within 30 seconds.

## The directory {#directory}

What each directory accepted from port49 ([OpenLDAP](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L43-openldap.md),
[Samba AD](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L43-samba_ad.md),
[Windows Server 2025](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L44-windows_ad.md)):

| Directory | `external` | `gssapi` | `simple` over LDAPS | `nested_groups` |
|---|---|---|---|---|
| OpenLDAP | works, mapped by `olcAuthzRegexp` | not measured | works | `recursive`. `in_chain` answers empty, so nobody matches a group |
| Samba AD | refused with LDAP result 1, which port49 counts as a server fault: it stops asking every server | refused with result 8 until `ldap server require strong auth = allow_sasl_over_tls` | works | `in_chain` works |
| Windows AD | works over `ldap://` with `start_tls: true`. Over `ldaps://` result 7. Result 49 means an unmapped certificate, or that the server's KDC is down | works by default. Refused with result 49 under `LdapEnforceChannelBinding = 2` | works | `in_chain` works |

- `simple` reads its password from `file:/path`. Don't use `env:NAME`: a container's `docker inspect` shows it.
- A keytab that can't be read, or holds no key for the principal, stops the start, and the log names the key.
- A refused bind sets `port49_directory_server_up` to 0 for that server, and counts in `port49_directory_queries_total{outcome="refused"}`, as does a refused offer of a changed password, keytab or certificate. The password, keytab and certificate files are read again each minute and at SIGHUP: a changed one is tried with one bind, and the old one stays in use until the directory accepts the new one.
- Two entries claiming one principal are refused with `identity_ambiguous`, and a username that two entries claim with `username_collision`. The attributes need a case-insensitive matching rule.
- port49 ties a principal to the entry it first saw, by `entryUUID` or `objectGUID`, so a rename is followed.
  [`port49 directory forget <principal>`](../reference/commands/port49.md#port49-directory-forget) releases the tie. It needs `forget_principal` and a touch.
- A disabled account still matches the default [`user_filter`](../reference/config/port49d.md#broker-directory-user_filter), `(objectClass=person)`. With a filter that leaves
  it out, the next refresh ([`broker.refresh_interval`](../reference/config/port49d.md#broker-refresh_interval), 5m) finds no entry, revokes the person's device sessions, deletes the tokens they hold and have not used, and new requests are refused with `identity_unmapped`.
  This is read in the code; no lab run disabled an account.
- An account whose `accountExpires` is in the past still matches the filter, and the broker does not read the attribute: the person keeps their access while their certificate is valid. Disable the account of someone who leaves.
- `prewarm` looks up group members ahead of a person's first login.

When the directory is unreachable, `/readyz` stays 200:

1. For [`grace`](../reference/config/port49d.md#broker-directory-grace) (4h), port49 uses the membership it saved.
2. Past `grace`, a mint or refresh is refused with `directory_unavailable`.
3. Past [`session.stale_after`](../reference/config/port49d.md#session-stale_after) (4h), a command is denied with `context_stale`.

A connection that a firewall dropped silently costs each query [`query_timeout`](../reference/config/port49d.md#broker-directory-query_timeout), and then the broker dials
again. You see a short burst of slow mints with `port49_directory_server_up` still 1, counted by `port49_directory_queries_total{outcome="fault"}`. After
`circuit_breaker.failure_threshold` faults in a row port49 stops asking that server until a probe, every `circuit_breaker.probe_interval` (1m), finds it answering.

### Certificate mapping {#certificate-mapping}

[`certificate_mapping`](../reference/config/port49d.md#broker-directory-certificate_mapping-kind) says how a client certificate finds its entry. It is required
when people sign in with certificates and `broker.directory` is on.

1. The certificate must match exactly one entry. No match is refused with `identity_unmapped`, and more than one with `identity_ambiguous`.
2. `issuer_serial` and `sid` are strong: only your PKI can produce a certificate that matches. `issuer_serial` is the exact certificate named in
   the entry's `altSecurityIdentities`. `sid` is the Windows SID in the certificate, which must equal the entry's `objectSid`.
3. `san_upn`, `san_email`, `subject_dn` and `cn` match a name. Any CA the broker trusts could issue that name, so they need `allow_weak: true` and `issuers`.

For `issuer_serial` each entry holds the string that Windows computes for the certificate:

```text title="altSecurityIdentities value"
X509:<I>DC=com,DC=corp,CN="corp, ""east"" CA"<SR>11AC0000000012
```

That is the value for the issuer `DC=com, DC=corp, CN=corp, "east" CA`. `<I>` is the issuer's names, most significant first, and `<SR>` is the serial's
bytes reversed in upper-case hex. A value is quoted if it is empty, holds any of `,+="<>#;` or a newline, or starts or ends with white space, with an inner
`"` doubled. A backslash and a slash aren't quoted. We tested a comma, a plus, an inner quote and a leading space, and none of the others.

An issuer with a multi-valued relative distinguished name has no one string, so the mapping is empty and the certificate is refused with `identity_unmapped`.

| The broker's log says | Cause and fix |
|---|---|
| `directory: identity_unmapped: no entry under <BaseDN>` | No entry holds the string. Compute it from the certificate's issuer and serial, and add it. The line doesn't print the value it searched for. |
| `the certificate's issuer "<issuer>" is not one broker.directory.certificate_mapping.issuers pins` | The CA isn't in `issuers`. Add it, or the certificate isn't one you accept. |
| `the certificate carries <n> UPN SANs; exactly one maps` | Reissue it with one. |

## Attestation roots for admin commands {#attestation-roots}

An admin's key proves that it was made inside a genuine device, with a certificate that must chain to
[`attestation_roots_file`](../reference/config/port49d.md#broker-identity-per_login_mfa-hardware_key_touch-attestation_roots_file). The shipped file has Yubico's
certificates for firmware before 5.7.4 and for 5.7.4 and later. Keys with firmware 5.4.3 and 5.8.0 have been tried. When Yubico publishes a newer certificate, copy the
file, add it to the copy and name the copy. Other vendors' keys don't work this way: port49 reads the touch policy from an extension that only Yubico's
attestation has. A package upgrade replaces the shipped file.

=== "systemd"

    Without the setting, port49 uses `/usr/share/port49/yubico-piv-attestation-roots.pem`. After a tarball install, copy it there first:
    `sudo install -D -o root -g root -m 0644 share/port49/yubico-piv-attestation-roots.pem /usr/share/port49/yubico-piv-attestation-roots.pem`.
    After you change the path, run `sudo systemctl restart port49-broker`. After you change the file at the same path,
    `sudo systemctl reload port49-broker` is enough. `check-config` warns if the file is missing or unusable.

=== "Containers"

    Put the copy at `local/broker/attestation-roots.pem`. `setup` copies it to `/etc/port49/broker/attestation-roots.pem`: name that path in
    `config/port49-broker.yaml` and restart the broker. After a later change of the file, run `docker compose up -d` and then
    `docker compose kill -s HUP port49-broker`.

=== "Helm"

    Put the copy in a ConfigMap as `attestation-roots.pem`, with Yubico's certificates in it, and name the ConfigMap with
    `broker.attestationRootsConfigMap`. `helm upgrade` restarts the brokers. After you edit only the ConfigMap's contents, run
    `kubectl -n <namespace> rollout restart statefulset/<release>-broker`.

A running broker that re-reads a file it can't use keeps the old roots and logs one line. One that starts without usable roots refuses every admin
call: [An admin command is refused](../troubleshoot/admin-command-refused.md).

## A security key to get a certificate {#issue-touch}

[`require_hardware_key_touch`](../reference/config/port49d.md#broker-identity-issuance-require_hardware_key_touch), under `issuance`, is `false` by default. Off, nothing
changes for anyone. On, the broker issues a person's certificate only to a request that proves a touch on a genuine security key, and the
certificate's private key is the one in that key's slot. It covers all three ways a person gets a certificate: an OIDC sign-in
(`POST /v1/certificate`), a directory password (`POST /v1/sign-in`) and the end of an enrollment (`POST /v1/sign-in/confirm`). Someone with the
person's password and computer but not their key gets no certificate, and cannot start an enrollment either.

1. The broker refuses to load without [`attestation_roots_file`](../reference/config/port49d.md#broker-identity-per_login_mfa-hardware_key_touch-attestation_roots_file),
   the roots the proof is judged by. With no roots in force it issues nothing: `503 issuance_unavailable`, unrecorded,
   nothing spent. Only a start without usable roots leaves none: a reload with a file that does not load keeps the roots the broker has.
2. `GET /v1/config` says `issuance.hardware_key_touch_required: true`, and nothing when it is off. `port49 login` reads it, and before any browser or password it
   checks, with no PIN, that `sign_in_key` and `touch_key` are on one security key that the served roots accept, and that the key is there and its PIN is not blocked.
   Otherwise it stops and says `port49 hwkey setup`. It then asks the name, password and code (or opens the browser), and the key's PIN last, before the request opens.
   A wrong PIN sends nothing, so no attempt or code is spent, and the PIN is asked at most twice per run, at a terminal and only for a YubiKey, never a second time when the refusal says the next wrong PIN would lock it; with no terminal or another token it is asked once.
3. The client makes the touch last, on the request's own connection. It sends the `POST` with its headers first and a chunked body, reads that connection's exporter
   value (label `EXPORTER-port49-issue`), and the touch key signs it with the SHA-256 of the CSR; the body then follows on the same connection, with the proof in a
   `touch` object: `signature` and `attestation`, the touch slot's, the device's and the sign-in slot's, each base64url DER. The broker closes a connection that showed no
   client certificate after one answer, so the exporter value cannot come from an earlier request, and the broker's idle and close rules are not changed for the touch
   (its `ReadHeaderTimeout` is met by the headers, and its whole-request limit is longer than a touch). A client sends nothing more if the touch is not made. An enrollment takes two touches, one for `/v1/sign-in` and one for `/v1/sign-in/confirm`.
4. The broker accepts the proof when both slots chain, through one device certificate, to the roots; the touch key's policy is always-touch; the sign-in slot's key is the
   CSR's key; and the signature is over this CSR and this connection. There is no challenge: the exporter value is new for each connection. A proof made for a per-login
   or admin call, another request or another connection does not verify, and an issue proof is none of those.
5. The proof is judged before the ID token is spent, before any attempt is counted, before the directory is asked and before a code's step is taken, so a caller without a key
   can neither guess a password nor use up a code. A refused request spends and counts nothing.

| Answer | Record | When |
|---|---|---|
| `401 issue_touch_required` | `issue` or `enroll` deny `issue_touch_required` | no `touch` object |
| `401 issue_touch_refused` | `issue` or `enroll` deny `issue_touch_refused`, with `issue_touch.why` | the proof does not verify. The answer says why. **Alert on a run of these.** With OIDC the record names the person, whose sign-in is real. With a directory password the proof is judged before the name or password, so anyone who can reach the broker can cause the record: it names nobody and proves nothing about the password, and `sign_in.source` is the thing to look at. |
| `503 issuance_unavailable` | none | the broker has no attestation roots in force |

A certificate issued on a touch has `touch_proved: true` in its `certificate` record. With the setting off, a proof that is sent is ignored.

A new YubiKey model shows up as people reporting this message from `port49 login`: "port49 does not know the certificate this key's maker used, usually
because the key is newer than the broker's list. Tell whoever runs port49 to update attestation_roots_file". `port49 hwkey status` and `setup` say the same.
`port49 login` checks the key against the roots the broker serves before it sends anything, so those people never reach the broker, and the alert
`port49_issue_touch_attestation_refused` is not for them: it is for requests from something other than `port49 login`, or a key that is not a YubiKey. Update
the file only from Yubico's own published roots: install the roots file of a newer port49 release over `attestation_roots_file` (the package and the tarball
carry Yubico's current one), then reload the broker (SIGHUP). A reload that finds a bad file keeps the roots it has.

Each login holds one of its address's `broker.max_pending_connections_per_source` connection slots
([setting](../reference/config/port49d.md#broker-max_pending_connections_per_source)) while the person touches the key, because the broker does not yet know
who is calling. Behind one shared address (an office), more logins than that setting at the same moment are reset: raise it there.

Turn it on at every broker. One without it still issues certificates the others accept (brokers that share an issuing CA, as in
[a second server](../install/scaling.md), trust each other's certificates).

**What it does not do.** The broker checks that the key is a genuine security key, not whose it is: anyone with any genuine key under your roots passes until
keys are registered to people (planned after `v0.1.0`). A certificate from your own CA (`certificate` under `humans`) is not port49's to issue, so the setting does not reach
it, and `check-config` says so when both are set. A certificate issued before you turned it on lasts until it expires.

A touch does not limit a stolen CA key: the touch is checked when the broker signs, and whoever holds `issuing-ca.key` signs without the broker. With Helm that is whoever may read the
Secret `port49-issuing-ca`.

The broker must end the TLS connection itself, as the admin proof needs: behind a proxy that does, the exporter value is the proxy's and every proof is refused.

## A second factor at each device login {#per-login}

1. The strictest level wins. On a device the requirement is what the `accept` lists of `defaults:`, the role and the scope have in common, with the
   shortest `reuse_for` (`0m` to `8h`, `15m` by default). If they have nothing in common, the policy doesn't load.
2. A scope that selects by an attribute other than `name` must declare `on_missing` and `security_log: true`.
3. A workload is exempt unless a level sets `applies_to_workloads: true`. It can then prove only with `hardware_key_touch`.
4. An unmet requirement answers `per_login_mfa_required`, or `per_login_mfa_unavailable` when this broker can verify none of the accepted proofs.
5. It gates logins and refreshes, never a live session. Adding one revokes nothing. Leaving the block out means no requirement: there is no `none`.
6. On an `on_missing: exclude` scope, [`port49 policy test`](../reference/commands/port49.md#port49-policy-test) reports `per_login_mfa_on_missing_exclude`. Do not put the
   requirement on an `on_missing: exclude` scope to be able to grant on it: use a second scope with the same `match` for the grant.
7. [`port49 policy diff`](../reference/commands/port49.md#port49-policy-diff) fails as `per_login_mfa_weakened` on a weakening that no new or changed
   session test asserts, and prints the test to add.

`idp_mfa` needs a `type: oidc` entry under `humans`, and the ID token's `amr` must hold one of
[`idp_mfa.amr`](../reference/config/port49d.md#broker-identity-per_login_mfa-idp_mfa-amr) (`mfa` by default). On Keycloak 26.4.7
([the L61 note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L61-keycloak.md)) a sign-in with password and one-time code carried no `amr`
at all. It carried `[pwd otp]` with the AMR mapper on the client and reference values on both steps of the sign-in flow, which port49 refuses. It carried
`[pwd mfa]`, which port49 accepts, once the reference value of the one-time-code step was `mfa`. `acr_values` changed nothing.

## The workload directory {#workload-directory}

By default a workload's access comes from a subject that names it in `principal:`. With a directory group, adding a host to `cn=ci-runners` grants it what the
group has. A `workload_group:` subject matches workloads only, takes no `username:` and never sits beside `group:` or `principal:`:

```yaml title="policy.yaml"
subjects:
  - name: ci_runners
    workload_group: "cn=ci-runners,ou=groups,dc=example,dc=com"
```

The broker finds the entry through a `directory:` block on the `certificate` workload verifier, beside [`broker.directory`](#directory). All four keys are required:

```yaml title="port49-broker.yaml"
broker:
  identity:
    workloads:
      - type: certificate
        client_ca_file: /etc/port49/workload-ca.pem
        spiffe_trust_domains: ["example.com"]
        directory:
          kind: spiffe_id
          attribute: uid
          allow_weak: true
          issuers: ["CN=Example Workload CA,O=Example"]
```

- [`attribute`](../reference/config/port49d.md#broker-identity-workloads-directory-attribute) holds the SPIFFE ID. It has no default, and may not be the
  `username_attribute` or `principal_attribute` of `broker.directory`. Use `uid` or `description`.
- `allow_weak: true` accepts that the match is a lookup, so it is only as strong as who can write `attribute`. `issuers` are the RFC 4514 names of the CAs.
- **Never use `wWWHomePage` or `url` on Active Directory.** The entry itself can write those whatever the ACL of its OU says, so a workload could put another
  workload's name on itself ([Windows note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L50-windows_ad.md),
  [Samba note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L50-samba_ad.md)). port49d says so at start.
- Only directory administrators may write `attribute`. Alert on writes: Windows event 5136 or 4662, and on Samba `dsdb_json_audit` at level 5.

Every workload this verifier accepts then needs exactly one entry, also those that a subject names in `principal:`. The username comes from the subject, else from the
entry's `username_attribute`.

| Situation | The workload sees | What to do |
|---|---|---|
| No entry holds its SPIFFE ID | `identity_unmapped` | add the value to its entry |
| Two entries hold it | `identity_ambiguous` | remove one |
| The directory is down past `grace` | `directory_unavailable`, and `port49 workload` exits 75 | restore the directory. Keep pre-warm on: it carries mapped workloads through a short outage |
| The directory is down longer than `session.stale_after` | live device sessions deny `context_stale` | the same |

A rebuilt host with a new entry needs `port49 directory forget <SPIFFE ID>` from an admin.

A person's entry is never a workload's, and the reverse. One short window remains: a SPIFFE ID written onto a person's entry takes effect at the next
directory refresh, and until then the entry could serve both. Only a directory administrator can open that window. If it happens, revoke the person, then fix the entry.

`--purpose` on [`port49 workload token`](../reference/commands/port49.md#port49-workload-token) goes to `purpose` in each `mint` record. Anything after 200 bytes is cut, and a long
name in mixed case, such as `NightlyBackupCoreRouters`, looks like a token and is hidden. Write words with spaces.

## The TLS listener {#tls}

| Listener | Config key | Default | Device record |
|---|---|---|---|
| RFC 8907, a TACACS+ key | `listen` | `:49` | `transport: tcp` (the default) |
| RFC 9887, TLS 1.3 with certificates on both sides | `tls_listener.listen` | `:300` | `transport: tls` |

- The two listeners may not use one address. A file with neither is refused. An edit to a `tls_listener:` key needs a restart.
- The certificate, key, CA and intermediates files are re-read every `reload_interval` (1 minute) and at SIGHUP. `intermediates_file` must hold a certificate if it is named.
- port49d looks the device up by source address before the handshake. An address that isn't in the inventory with `transport: tls` gets no handshake.
- [`device_identity.match`](../reference/config/port49d.md#tls_listener-device_identity-match) is `dns_name` and `ip_address` by default. A `dns_name` equals the
  inventory `name`, or the name under a suffix in `dns_suffixes`, ignoring case and a trailing dot. A wildcard never names a device. The values of
  `tls_outcome` are in the [decision log reference](../reference/decision-log.md#tls_outcome).
- Two `tls` devices whose names differ only in upper and lower case are both refused (`tls_name_clash`, named at start).
- A `dns_suffixes` clash, and a non-ASCII name with no `ip_address` match, are declined as `identity_mismatch` with no handshake and no strike, and named once at start.
  Rename the device, or give it an `ip_address` its certificate carries.
- A revoked certificate completes the handshake and is then reset with no alert, recorded `certificate_revoked`. An unknown status under `on_unavailable: refuse` is reset after the
  handshake, recorded `status_unavailable`. That is a decline, not a strike, so the device falls to its local method at once.
- The device's CA and the server's CA should be used for nothing else. Devices differ in whether they check the names in the server certificate. If you want a wildcard in
  it, confine it to a subdomain only TACACS+ servers use (RFC 9887 section 5.1.6).
- [`state_dir`](../reference/config/port49d.md#tls_listener-state_dir) keeps the verified lists in a folder `tls_listener` inside it, so its parent must be
  writable by port49d. `/var/spool/port49d` is, with systemd and in the container.
- We don't know whether Junos, NX-OS and XRd check the DNS name or the address in the server certificate.
- Metrics that carry a `component` label need `sum by (component)` or `ignoring(component)` before a division ([notes](../reference/alerts.md#notes)).
