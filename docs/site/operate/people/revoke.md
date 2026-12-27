---
title: Someone left the company or lost a laptop
description: Take someone's access away at once, close the device sessions port49 can't reach, and give access back.
---

# Someone left the company or lost a laptop

This page takes someone's access away everywhere. port49 calls that [revoking](../../reference/glossary.md). At the end they can't get into any device,
and you know which open sessions to close by hand.

You need the `revoke_others` right and your security key ([admin access](../../install/admin-access.md)), after
[`port49 login`](../../reference/commands/port49.md#port49-login). For your own name port49 only ends the sessions, so ask another admin. If you are the only admin, [revoke the certificate](#one-certificate) on the laptop.

## Take the access away

!!! warning "A misspelt name locks nobody out"
    port49 accepts any name. Check the first line of the answer: `no subject in the policy in force names it` means that you may have locked out nobody. Look
    the name up in the log and run the command again.

1. Revoke the person. The command is [`port49 revoke`](../../reference/commands/port49.md#port49-revoke), and it asks before it does anything:

    ```sh title="On your workstation"
    port49 revoke --principal user:alice@example.com
    ```

    From now on they get no token and no login, and devices that ask port49 about each command refuse the next one. The exit code is 0 when all of it
    worked. [What the others mean](../../reference/commands/port49.md#exit-codes-revoke).

2. Close the sessions that port49 can't end. A device that asks only at login, such as Junos or SR Linux, lets an open session go on. The answer names them:

    ```text title="You should see"
    not reached, on a platform that never asks port49 about a command (close these on the device): leaf1 (alice), srx2 (alice)
    ```

    Close each one on the device, with the login name the answer shows (`alice`), not a template user such as `remote`. Use an admin account whose class allows these commands (on Junos we tested `super-user`) or [break-glass](../../reference/glossary.md), which works while port49d is stopped.

    `request system logout` on Junos and `disconnect` on SR Linux leave the SSH connection open, so the person can start a new session.

    === "Junos"

        ```text title="On the Junos device"
        show system processes | match "sshd: alice \[priv"
        request system process terminate 15649
        show system processes | match "sshd: alice \[priv"
        ```

        The first command lists alice's login processes, one process number per line. Run the second command for each number. Then run the first command again. No line of alice's may be left.

    === "SR Linux"

        ```text title="On the SR Linux device"
        show system aaa authentication session
        tools system aaa authentication session 17 stop
        show system aaa authentication session
        ```

        Use the id on alice's `sshd` row, here 17, and run the second command for each such row. Then run the first command again.

        The list shows only open sessions. A person who closed their shell but kept the SSH connection has no row and can open new sessions. [We found no command that ends it](../../agents/platforms/nokia-sr-linux.md#closing-an-open-session); reloading the device should.

3. Take the person out of your directory or identity provider too, and revoke their certificate at your CA if they had one.

4. Check that the person is on the list of what is in force:

    ```sh title="On your workstation"
    port49 revoke --list
    ```

A revocation never ends by itself.

## They got a new laptop {#lifting}

!!! warning "First make sure that the old laptop can't sign in"
    When you give access back, a certificate that is still valid on the old laptop works again too.

- **They sign in with a certificate:** revoke the old one at your CA, or [here](#one-certificate).
- **They sign in with OIDC or a directory password:** end their sessions at the provider and change the password. port49 has also put a certificate of its own on
  the laptop, good for 12 hours ([`certificate_lifetime`](../../reference/config/port49d.md#broker-identity-issuance-certificate_lifetime)). Wait until
  it has ended, or [revoke it](#one-certificate): its issuer and serial are in the `issue` record in the broker's [log](../../troubleshoot/index.md#read-the-log).

Then give access back. It needs the `lift_revocations` right:

```sh title="On your workstation"
port49 revoke --lift --principal user:alice@example.com
```

Sessions the revocation ended stay ended.

If the list says `crl` or `ocsp` beside a certificate, your CA revoked it. Lifting that doesn't help, because port49 asks the CA again. Give the person a
new certificate.

## End less than everything {#one-certificate}

| To end | Run | Can they sign in again? |
|---|---|---|
| one certificate, and what was done with it | `port49 revoke --cert alice.pem` | with another certificate |
| one device login | `port49 revoke --device leaf1 --username alice` | yes |
| all your own sessions | `port49 revoke --mine` | yes |

Without the certificate's file, use `--cert-issuer` and `--cert-serial` together, copied from the log.

!!! warning "If someone else used your token"
    Close their session on the device before you log in there again. Your next login also lets back in any session that is still open under your
    user name.

A script or service renews its certificate by itself. So revoke its name, not only the certificate, and stop the renewal at your CA.

## When every broker is down {#break-glass}

You can also revoke on a broker server, straight into etcd. etcd must be up.

!!! warning "It works only while every broker is stopped"
    Nobody gets a token until you start the brokers again. If one still runs, use the commands above.

=== "systemd"

    Stop the broker on every server first. The command must run as the broker's user:

    ```sh title="On the broker server"
    sudo systemctl stop port49-broker
    sudo -u port49-broker port49-broker revoke --offline --principal user:bob@example.com
    sudo systemctl start port49-broker
    ```

=== "Containers"

    ```sh title="On the broker server, in the Compose folder"
    docker compose stop port49-broker
    docker compose run --rm --no-deps port49-broker revoke --offline --principal user:bob@example.com
    docker compose start port49-broker
    ```

=== "Helm"

    If Argo CD, Flux or an autoscaler manages the release, pause it first, or it starts the brokers again too early. Run it from a checkout of your release:

    ```sh title="Where you run kubectl and helm"
    deploy/helm/port49/scripts/revoke-offline.sh port49 port49 -- --principal user:bob@example.com
    ```

[`port49-broker revoke`](../../reference/commands/port49-broker.md#port49-broker-revoke) prints which sessions to close on the devices, and the log record. Save that
record: it isn't in the broker's log. `--list` shows what is in force.

`--lift` gives access back. With several brokers, lift it once more with `port49 revoke --lift` when they run: another broker may have put it back.

Next: [what a revocation can't do](../../start/background/revocation.md).
