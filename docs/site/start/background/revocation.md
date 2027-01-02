---
title: Revocation
description: What happens when you revoke someone, how fast it works, and the sessions it can't reach.
---

# Revocation

To revoke is to end access that someone already has, for example when a laptop is stolen or a person leaves the company. To revoke someone now,
go to
[Someone left the company or lost a laptop](../../operate/people/revoke.md).

## What happens

When an admin revokes a person with [`port49 revoke`](../../reference/commands/port49.md#port49-revoke):

1. The broker writes down that this person is revoked. From this moment they get no new token.
2. It closes their connection and deletes the tokens they haven't used.
3. It ends their logins on devices. The next command they type is refused with `credential_revoked`.
4. On Junos and SR Linux, sessions that are already open stay open, because those devices don't ask port49 about each command. port49
   lists them, and you log in to each device and close them there ([how](../../operate/people/revoke.md#close-open-sessions)).

A revocation of a person or a certificate stays until someone undoes it, also through a restart. It has no end date, because the agent on
the stolen laptop would just connect again.

## What revocation cannot do

!!! warning "Junos and SR Linux: an open session goes on"
    TACACS+ gives a server no way to close a session. port49 can only say no when the device asks, and these two don't ask about
    each command. [Close the session on the device](../../operate/people/revoke.md#close-open-sessions). Junos asks once more if you set `authorization-time-interval`, but in our
    tests its session stayed open after the no.

On Arista EOS and Cisco devices the session also stays open, but each command in it is refused. A change that is being committed is not stopped.

!!! warning "If someone copied your token, `port49 revoke --mine` is not enough"
    It ends your own logins, but leaves nothing behind. When you log in to that device again under the same username, the other person's open
    session works again too. Close their session on the device first, or ask an admin to revoke you.

A script gets a new certificate all the time, and a revocation of the old one doesn't cover the new one. So revoke the script's name,
with `port49 revoke --principal spiffe://...`, and stop its CA from renewing.

With several regions, a region that can't reach the directory etcd doesn't learn of a revocation until the link is back. Until then the person can still
log in there. [End their access there by hand](../../agents/problems.md#end-access-by-hand).

## What else ends access

You don't always have to revoke. port49 also refuses a person's next command when:

- your CA lists their certificate as revoked, in a list (a CRL) or at an OCSP responder. port49 ends their open sessions within about 10 minutes
  of the CA's answer. A certificate on hold ends nothing: to stop someone whose lost card is only on hold, run `port49 revoke`.
- they sign out at an identity provider that tells port49, such as Keycloak
- the policy or the directory no longer gives them access. The broker checks every 5 minutes
  ([`broker.refresh_interval`](../../reference/config/port49d.md#broker-refresh_interval)).

Disabling someone in Entra ID does not reach port49
([why](../../install/sign-in/oidc.md)). Revoke them too.

Every step and every case: [What a revocation does](../../agents/stores.md#what-a-revocation-does).
