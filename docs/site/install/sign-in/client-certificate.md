---
title: Sign in with a client certificate
description: Trust a CA for client certificates and set how port49 checks certificate status with OCSP or CRLs.
---

# Client certificate

This page sets up sign-in with a client certificate. At the end the broker trusts one CA for people
([Identities](../../start/background/identities.md)) and checks with that CA whether a certificate has been revoked.

## Set it up

!!! warning "Choose CRLs before the first sign-in if your CA has no OCSP responder"
    AD CS and step-ca often have none. The shipped setting refuses every certificate whose CA names no responder, and the
    broker's log says why.

1. Name the CA. The shipped configs do it in the `identity:` block, and the same block takes OIDC too:

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        humans:
          - {type: x509, trust_anchor_file: /etc/port49/broker/client-ca.pem}
    ```

    The keys that matter:

    - [`trust_anchor_file`](../../reference/config/port49d.md#broker-identity-humans-trust_anchor_file): the CA that signs people's client certificates

    A config with no `identity:` block can set [`broker.client_ca_file`](../../reference/config/port49d.md#broker-client_ca_file) instead. It means the same, takes no OIDC, and
    cannot be used together with `identity:`.

    The person's name comes from the certificate's one email address, an `rfc822Name` entry in its subject alternative names, in lower case. `alice@example.com` there becomes `user:alice@example.com` in the policy. The common name isn't read. The broker refuses a certificate with no email address, or with two.

    The file holds one certificate, and it must be a CA's. The broker refuses to start with any other kind, including an
    old version 1 certificate, which cannot say whether it is a CA. Run [`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config) first (or
    [`port49d check-config`](../../reference/commands/port49d.md#port49d-check-config) if the broker runs inside port49d).

2. Say how revocation is checked. `certificate_status` is required wherever a client certificate
   [verifier](../../reference/words-we-use.md) (a configured way of checking a credential) is configured. That is in the
   broker block and in the `tls_listener` block, so skipping the check is always a choice you wrote down.

    The systemd and Helm configs ask each certificate's own OCSP responder. The Compose config turns the check off for the trial
    (`disabled: true`, see the warning below): replace it. To use CRLs, name each under `crls:`. `issuer_file` is the CA that signs the list,
    usually the file of `trust_anchor_file` in step 1 (`/etc/port49/broker/client-ca.pem`, and `/etc/port49/broker/ca.crt` with Helm):

    ```yaml title="port49-broker.yaml"
    broker:
      certificate_status:
        crls:
          - name: corp_ca
            url: http://crl.example.com/corp-ca.crl
            issuer_file: /etc/port49/broker/client-ca.pem
        # ocsp: {use_aia: true}
        refresh_interval: 10m
        on_unavailable: refuse
    ```

    The keys that matter:

    - [`crls.url`](../../reference/config/port49d.md#broker-certificate_status-crls-url): where the list is published
    - [`crls.issuer_file`](../../reference/config/port49d.md#broker-certificate_status-crls-issuer_file): the CA certificate that signs the list
    - [`ocsp.use_aia`](../../reference/config/port49d.md#broker-certificate_status-ocsp-use_aia): ask the responder each certificate names
    - [`refresh_interval`](../../reference/config/port49d.md#broker-certificate_status-refresh_interval): how often to fetch the lists
    - [`on_unavailable`](../../reference/config/port49d.md#broker-certificate_status-on_unavailable): `refuse` or `allow` when no status is known

    ??? example "A list kept as a file, with containers"
        With no server for the list, keep it as a file. Put it in `local/broker/` as `<name>.crl`, in PEM or DER form. `setup` copies every `*.crl` there into
        the broker's folder, beside `client-ca.pem`, at every `docker compose run --rm setup` and `up`. Name it with `file:` in place of `url:`:

        ```yaml title="config/port49-broker.yaml"
        broker:
          certificate_status:
            crls:
              - name: corp_ca
                file: /etc/port49/broker/corp_ca.crl
                issuer_file: /etc/port49/broker/client-ca.pem
        ```

        To replace the list, put the new file over the old one and run `setup` again. The broker reads it again within `refresh_interval`, with no restart.
        With Helm there is no way to mount a file for it: use a `url`.

        For a test CA that has no list yet, make an empty one. Run this where the CA's certificate and key are, here `client-ca.pem` and `client-ca-key.pem`:

        ```sh title="On your CA"
        printf '[ca]\ndefault_ca = c\n[c]\ndatabase = index.txt\ncrlnumber = crlnumber\ndefault_md = sha256\ndefault_crl_days = 30\ncertificate = client-ca.pem\nprivate_key = client-ca-key.pem\n' > crl.cnf
        touch index.txt && echo 01 > crlnumber
        openssl ca -config crl.cnf -gencrl -out corp_ca.crl
        ```

        A list is good for `default_crl_days` days. Make the next one before then, or the broker refuses every certificate, as `on_unavailable: refuse` says.

3. Restart the broker. Then sign in with a test certificate, once `port49` is installed ([Set up your own client](../your-client.md) is the next Install step). On a workstation, run:

    Command reference: [`port49 login`](../../reference/commands/port49.md#port49-login).

    ```sh title="On your workstation"
    port49 login --broker https://<broker>:<port> --broker-ca <broker-ca.pem> --cert <client-cert.pem> --key <client-key.pem>
    ```

    Look for `port49: logged in to <broker>; the session ends at <time>`. A broker that cannot find a status source
    answers `certificate_status_unavailable` ([below](#when-the-status-is-unknown)).

!!! warning "Never set `disabled: true` outside a trial"
    It checks nothing and takes no other key. port49d says so at every start:
    ``certificate status checking is disabled (broker.certificate_status.disabled): a certificate revoked at its CA keeps minting until `port49 revoke --cert` ``.

    ```yaml title="port49-broker.yaml"
    broker:
      certificate_status:
        disabled: true
    ```

    The keys that matter:

    - [`disabled`](../../reference/config/port49d.md#broker-certificate_status-disabled): skip the status check; a choice you write down

The device side is on [TLS](../tls.md#revocation). Every key is in the
[port49d reference](../../reference/config/port49d.md).

## The sources

A CRL has these keys:

- a `file` or an `http(s)` `url`, exactly one;
- a unique `name` (lowercase letters, digits and `_`);
- a required `issuer_file`.

Lists are fetched or re-read every `refresh_interval` (10 minutes by default, 1 minute to 24 hours).

A CRL served over https from a private CA needs that CA's root in the broker's trust store. Use the system's, or a file named
by `SSL_CERT_FILE` in the broker's environment. On systemd, set it with `systemctl edit port49-broker`. With containers, set
it in the broker service's `environment:` and mount the file into the service too. The Helm chart has no value for it.

An OCSP block takes a fixed `responder` or `use_aia: true`, and `hash: sha1` for a responder that knows no SHA-256 CertID.

Each verified list is kept as `crl-<name>.der` in [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir) (beside [`broker.revocations_file`](../../reference/config/port49d.md#broker-revocations_file) for a single-process
port49d), so a restart during a publisher outage keeps serving it. Back these up with the rest of the state.

### issuer_file

`issuer_file` is the CA certificate that signs the list. port49d refuses to start, naming the source, unless the file holds
exactly one PEM block. It must be a CA certificate that is the trust anchor (`client_ca_file`, or the x509 trust anchor of a
workload verifier) or was signed by it.

Otherwise a list for an issuer the broker doesn't already trust would vouch for certificates it never trusted.

A list is used only if it verifies against that certificate: signed by it, a matching issuer name and authority key
identifier, not dated in the future, no weak algorithm. A delta CRL, a list with a critical extension port49 does not
understand, or one scoped in a way its certificates do not name is refused and counted at
`port49_crl_loads_total{outcome="refused"}`.

An intermediate CA needs the root's list too. Name the root's CRL (`issuer_file` is your `client_ca_file` anchor). Otherwise
every certificate under the intermediate is refused, because nothing else says whether the intermediate was revoked. An
OCSP responder the root signs for covers it as well.

At start port49d says which CA nothing covers, and never refuses to start over it.

- Under `on_unavailable: refuse` the line is `certificates issued by <CA> will be refused ...: nothing covers <CA> itself; name
  the root CA's CRL`.
- Under `allow` it is `certificates issued by <CA> will be admitted with their revocation status unchecked
  (on_unavailable: allow): nothing covers <CA> itself; name the root CA's CRL`, and those certificates are let in.

## When the status is unknown

[`on_unavailable`](../../reference/config/port49d.md#broker-certificate_status-on_unavailable) decides what happens when a status cannot be established, because a CRL is past its next update or an
OCSP responder is down.

- `refuse` (the default) answers `503 certificate_status_unavailable` with `Retry-After: 60`, reason
  `trust_domain_unresolved`. The agent is told to try again and nothing is minted for that certificate.
- `allow` admits the certificate when status cannot be checked, and the broker says so (`admitting a certificate whose
  revocation status cannot be established`). Logins keep working through an outage, and a certificate revoked during it
  gets in until the list returns. It is the reviewed escape, not a setting to leave on.

An issuer with no CRL or OCSP source follows the same setting. Under `refuse` its certificates are refused until a
source covers them, so retrying does not help: add the CRL. Under `allow` a certificate from an issuer nothing covers is
admitted with its revocation status unchecked.

A certificate a CRL or OCSP lists as revoked, or one under a revoked issuing CA, is refused with `credential_revoked` at
login and at every mint. If it holds a connection, a device session or an unspent token, port49d also marks it as
[`port49 revoke --cert`](../../reference/commands/port49.md#port49-revoke) would, with origin `crl <name>` or `ocsp <responder>`. A revoked issuing CA is refused and not
marked. [Revoke access and give it back](../../operate/people/revoke.md#lifting) says why lifting such a mark does not help.

Freshness follows the broker's clock, so an NTP step forward can make a fresh list stale. Keep time synchronized on every
broker host.

Alert an hour before a list passes its next update, at `time() - port49_crl_next_update_timestamp_seconds > -3600`, and
watch `port49_cert_status_unavailable_total` and `port49_crl_loads_total`. All three carry a `component` label of
`broker` or `tls_listener` ([metrics](../../reference/metrics.md), [alerts](../../reference/alerts.md#port49_crl_next_update_passed)).
