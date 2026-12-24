---
title: Revocation
description: How port49 ends access that was already granted, and how quickly it takes effect.
---

# Revocation

This page explains what happens when you [revoke](../../reference/words-we-use.md) someone's access, and what a revoke
can't reach. It has no steps. To run a revoke, see [Administer: revoking access](../../operate/people/revoke.md).

Short tokens let expiry do most of the work. Revoke for a stolen laptop, an offboarding or a certificate
that must stop now.

[`port49 revoke`](../../reference/commands/port49.md#port49-revoke) goes through the broker's API, so it needs no access to the store. It takes one target:

- a principal
- a certificate
- an OIDC session
- one device login
- your own sessions

Revoking another principal needs the `revoke_others` right and a press of the operator's security key.

A principal or certificate revocation leaves a standing mark. The mark stays until someone
[lifts](../../reference/words-we-use.md) it. It is kept in the store, with a copy in [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir). On the memory
store it is kept in [`broker.revocations_file`](../../reference/config/port49d.md#broker-revocations_file). Either way a restart forgets nothing.

A mark never expires. The agent reconnects with the same key by itself, so an expiring mark would undo the
revoke without anyone acting.

## What happens, in order

1. The broker writes the mark first.
2. It closes the held connections the revocation names.
3. It deletes unspent tokens for the principal or certificate.
4. It marks every live context under it revoked, and deletes its receipts.
5. It reads and marks the contexts a second time, to catch a redemption that was in flight.

After that:

- The next mint by that principal is refused `credential_revoked`. That ends a person's agent session at
  its next request.
- A login with a token minted before the revocation is refused `credential_revoked` too.
- A device's retransmission of an earlier login is answered `token_not_found`, because the receipt is gone.

Each revocation is one `revoke` record in the [decision log](../../reference/decision-log.md). It names what
the revoke reached and which live contexts it could not.

## What revocation cannot do

!!! warning "port49 denies; it can't disconnect"
    TACACS+ has no way for a server to close a device's session. A revocation takes effect at the next
    authorization request. The TCP session stays up, and an in-progress commit is untouched. The operator
    is told no, not cut off.

    A platform that asks port49 only at login never asks again, so the session lasts until the device ends
    it. Junos is one. If you set `authorization-time-interval`, Junos asks again once, one interval after
    login. A revoked principal is then denied `credential_revoked`, but the session stays open and its next
    command prints an error.

!!! warning "Junos checks an open session only once"
    A revocation made after Junos's one re-check does not reach the session. It stays open and keeps
    working. Close it on the device, for example with `request system logout user <name>`. We haven't run
    that command in the lab.

The `revoke` record lists the live contexts port49 could not reach, Junos included. So you know which
devices still need a manual disconnect. [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) warns when a test names a platform that never
asks about a command.

### Revoking one session leaves no mark

| Command | Who runs it | What it ends |
|---|---|---|
| [`port49 revoke --mine`](../../reference/commands/port49.md#port49-revoke) | anyone | their own sessions |
| `port49 revoke --device leaf1 --username alice` | an admin | whoever is on `leaf1` as `alice` now |

Run both on your workstation. Neither leaves a standing mark. So this can happen:

1. Alice's token is copied and used on `leaf1`.
2. Alice runs `port49 revoke --mine`.
3. Alice logs in again. Her new login uses the same `(device, username)` context, and that context lets the
   copied session back in.
4. To stop it, close the copied session on the device. Or have an admin run
   `port49 revoke --principal user:alice@example.com`, which leaves a mark.

### Revoking a certificate also deletes tokens from her other certificate

A certificate revocation deletes the person's unspent tokens by certificate. Say Alice has a laptop
certificate and a desktop certificate. Revoking the laptop's also deletes her unspent tokens from the
desktop certificate for the same device and username. She mints again. port49 errs toward denying.

## Other things that revoke

Each of these marks the live context revoked. Its next authorization is denied `credential_revoked`. The
`refresh` record before the denial says which one it was.

- a certificate appearing on a CRL or OCSP response
- an OIDC back-channel logout, by `sid` or `sub`
- the broker's periodic refresh finding that the principal has no grant on the device any more
- the same refresh finding that the directory no longer maps the principal: the entry is gone, ambiguous,
  or renamed to a username another entry holds
- a subject's username changing, because the principal can no longer mint under the name the context is
  keyed by

A certificate that can't be checked at all, such as one with a stale CRL, is not a revocation. It is
`trust_domain_unresolved` at mint. [`broker.certificate_status.on_unavailable`](../../reference/config/port49d.md#broker-certificate_status-on_unavailable) decides whether that refuses.

A workload certificate renews under the same SPIFFE ID, so a mark on one certificate does not follow the
renewal. Revoke the workload's principal ([`port49 revoke --principal spiffe://…`](../../reference/commands/port49.md#port49-revoke)). Also revoke the
certificate at its CA, so it can't renew.

Who may revoke is policy. See [Roles, scopes and grants](../../operate/policy/roles-scopes-grants.md).

??? info "How we tested this"
    The Junos behavior was measured on vJunos-router 23.4R2-S2.1 and vSRX3 21.4R3.15 with an interval of
    15 minutes. One re-authorization came at the interval. No second request came within 20 minutes.
    - [L36](../../agents/lab-register.md#l36), closed:
      [vJunos-router](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L36-juniper_vjunos-router.md),
      [vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L36-juniper_vsrx.md)
    - [L40](../../agents/lab-register.md#l40), closed:
      [vJunos-router](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L40-juniper_vjunos-router.md),
      [vSRX](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L40-juniper_vsrx.md)
