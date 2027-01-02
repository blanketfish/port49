---
title: Someone left the company or lost a laptop
description: Take someone's access away at once, close the device sessions port49 can't reach, and give access back.
---

# Someone left the company or lost a laptop

Take away someone's access to every device. This is [revoking](../../reference/glossary.md).

You need [admin access](../../install/admin-access.md) and your YubiKey. Ask another admin to revoke your own name. If you are the only admin, [revoke the certificate](#one-certificate) on the laptop.

## Take the access away

!!! warning "A misspelt name locks nobody out"
    port49 accepts any name. Check the first line of the answer: `no subject in the policy in force names it` means that you may have locked out nobody. Find
    the name in the log and run it again.

1. Revoke the person. On **your computer**, run [`port49 revoke`](../../reference/commands/port49.md#port49-revoke). It asks before it does anything:

    ```sh title="On your computer"
    port49 revoke --principal user:alice@example.com
    ```

    From now on they get no token and no login, and devices that ask port49 about each command refuse the next one. Exit code 0: all of it worked ([the others](../../reference/commands/port49.md#exit-codes-revoke)).

    **Several regions:** a region that can't reach the directory etcd keeps the person's access.
    [End it by hand](../../agents/problems.md#end-access-by-hand).

2. <a id="close-open-sessions"></a>Close the sessions that port49 can't end. A device that asks only at login, such as Junos or SR Linux, lets an open session go on. The answer names them:

    ```text title="You should see"
    not reached, on a platform that never asks port49 about a command (close these on the device): leaf1 (alice), srx2 (alice)
    ```

    Close each one on the device, with the login name the answer shows (`alice`), not a template user such as `remote`. Use an admin account whose class allows these commands (on Junos we tested `super-user`) or [break-glass](../../reference/glossary.md).

    `request system logout` on Junos and `disconnect` on SR Linux leave the SSH connection open, so the person can start a new session.

    === "Junos"

        ```text title="On the Junos device"
        show system processes | match "sshd: alice \[priv"
        request system process terminate 15649
        show system processes | match "sshd: alice \[priv"
        ```

        The first command lists alice's login processes, one process number per line. Run the second command for each number. Then run the first command again: no line may be left.

    === "SR Linux"

        ```text title="On the SR Linux device"
        show system aaa authentication session
        tools system aaa authentication session 17 stop
        show system aaa authentication session
        ```

        Use the id on each `sshd` row of alice, here 17. Then run the first command again: no such row may be left.

        If the person closed the shell but kept the SSH connection, there's no row, and new sessions still open. [Only a reload should end it](../../agents/platforms/nokia-sr-linux.md#closing-an-open-session).

3. Take the person out of your directory or identity provider too, and revoke their certificate at your CA if they had one.

4. Check that the person is on the list of what is in force:

    ```sh title="On your computer"
    port49 revoke --list
    ```

A revocation never ends by itself.

## Give someone their access back {#lifting}

Use this after you took someone's access away, for example because their laptop was lost and they now have a new one. It undoes `port49 revoke` for that
person: they can sign in and log in again. You need the `undo_revocations` right.

1. Make sure that the old laptop can't sign in. A certificate that is still valid on it would work again too.

    - **They sign in with a certificate:** revoke the old one [here](#one-certificate) and at your CA. The CA alone ends its open sessions within about 10 minutes, unless it
      only holds the certificate.
    - **They sign in with OIDC or a directory password:** end their sessions at the provider and change the password. The laptop also has a certificate
      from port49 that is valid for up to 12 hours ([`certificate_lifetime`](../../reference/config/port49d.md#broker-identity-issuance-certificate_lifetime)). Wait until
      it has ended, or [revoke it](#one-certificate): its issuer and serial are in the `issue` record in the broker's [log](../../troubleshoot/index.md#read-the-log).

2. On **your computer**, give the access back:

    ```sh title="On your computer"
    port49 revoke --undo --principal user:alice@example.com
    ```

3. Have the person run [`port49 login`](../../reference/commands/port49.md#port49-login) on the new laptop. Sessions that you ended stay ended.

If the list says `crl` or `ocsp` beside a certificate, your CA revoked it. Undoing that doesn't help, because port49 asks the CA again. Give the person a
new certificate.

## End less than everything {#one-certificate}

| To end | Run | Can they sign in again? |
|---|---|---|
| one certificate, and what was done with it | `port49 revoke --cert alice.pem` | with another certificate |
| one device login | `port49 revoke --device leaf1 --username alice` | yes |
| all your own sessions | `port49 revoke --mine` | yes |

Without the certificate's file, copy `--cert-issuer` and `--cert-serial` from the log.

With several regions, `--device` and `--mine` reach only the region of the broker you are logged in to. `--cert` and `--principal` with another
person's name reach every region.

!!! warning "If someone else used your token"
    Close their session on the device before you log in there again. Your next login also lets back in any session that is still open under your
    user name.

A script renews its certificate by itself: revoke its name, not only the certificate, and stop the renewal at your CA.

## When every broker is down {#break-glass}

You can also revoke on a broker server. etcd must be up.

!!! warning "It works only while every broker is stopped"
    Nobody gets a token until you start the brokers again. If one still runs, use the commands above.

=== "systemd"

    1. On **every broker server**, stop the broker:

        ```sh title="On the broker server"
        sudo systemctl stop port49-broker
        ```

    2. On **one broker server**, revoke:

        ```sh title="On the broker server"
        sudo -u port49-broker port49-broker revoke --offline --principal user:bob@example.com
        ```

    3. On **every broker server**, start it again:

        ```sh title="On the broker server"
        sudo systemctl start port49-broker
        ```

=== "Containers"

    In **the Compose folder**:

    ```sh title="On the broker server, in the Compose folder"
    docker compose stop port49-broker
    docker compose run --rm --no-deps port49-broker revoke --offline --principal user:bob@example.com
    docker compose start port49-broker
    ```

=== "Helm"

    If Argo CD, Flux or an autoscaler manages the release, pause it first, or it starts the brokers again too early. The script stops the brokers and starts them again. **Where you run kubectl and helm**, in the `port49` folder, run:

    ```sh title="Where you run kubectl and helm"
    deploy/helm/port49/scripts/revoke-offline.sh port49 port49 -- --principal user:bob@example.com
    ```

[`port49-broker revoke`](../../reference/commands/port49-broker.md#port49-broker-revoke) prints which sessions to close on the devices, and the log record. Save that
record: it isn't in the broker's log. `--list` shows what is in force.

`--undo` gives access back. With several brokers, undo it once more with `port49 revoke --undo` when they run: another broker may have put it back.

Next: [what a revocation can't do](../../start/background/revocation.md).
