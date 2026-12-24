---
title: Someone left or lost a laptop
description: Revoke a person, a certificate or a session, close what revocation cannot reach, lift a revocation, and revoke with every broker down.
---

# Someone left or lost a laptop

To [revoke](../../reference/words-we-use.md) is to end access already granted: a person everywhere, one certificate, or one device login. To lift is to undo a revoke.
[Revocation](../../start/background/revocation.md) explains what happens and what it cannot do. Below are the commands and how to
read the answer. Checking your CA's revocation lists is on [Client certificate sign-in](../../install/sign-in/client-certificate.md).

## What you need

Run all of these on your workstation, through your agent, after [`port49 login`](../../reference/commands/port49.md#port49-login).

- Revoking needs the `revoke_others` right, and lifting needs `lift_revocations`.
- Every write but `--mine` needs a press of your security key ([Set up admin access](../../install/admin-access.md)).

## Revoking

| You want to stop | Run | Leaves a standing mark |
|---|---|---|
| a person or workload, everywhere | [`port49 revoke --principal user:alice@example.com`](../../reference/commands/port49.md#port49-revoke) | yes, unless it is your own |
| one certificate | `port49 revoke --cert alice.pem` | yes |
| whoever holds one device login | `port49 revoke --device leaf1 --username alice` | no |
| one OIDC session | `port49 revoke --sid <sid> --sid-issuer <issuer>` | no |
| your own sessions | `port49 revoke --mine` | no |

!!! warning "You can't lock your own account this way"
    Naming your own principal only ends your sessions, as `--mine` does, and leaves no mark. If your own account is
    stolen, ask someone else who has `revoke_others` to revoke it.
    If you are the only admin, revoke the stolen certificate with `port49 revoke --cert FILE`. Nobody
    can use it after that. That includes you, so you need another certificate to sign in again.

!!! warning "After `--mine`, close a stranger's session before you log in again"
    Your next login to a device also lets back in any session still open there under your user name. If someone else used
    your token, close their session on the device first.

What to expect from `--principal`:

1. On a terminal, it asks `revoke <principal> everywhere? ... [y/N]` first. `--yes` skips the question, and a script
   with no terminal is not asked.
2. The answer begins with a `target:` line naming the policy subject the [principal](../../reference/words-we-use.md) belongs to.
3. If that line says `no subject in the policy in force names it`, check the spelling. The mark is written anyway, so a
   typo of a colleague's address revokes nobody. The spellings are on [Identities](../../start/background/identities.md).

A revocation does not close a session that is already open on a device that never asks port49 about commands (Junos
and others). The report names those sessions: close them with the device's own tools
([a stolen laptop](#a-stolen-laptop), step 2). Also remove the person at your identity provider or directory, so that they
can't sign in again.

To see what is in force, run `port49 revoke --list`. Each line has an origin: `api <who>` for an operator, or `crl <name>`
or `ocsp <responder>` for a CA's revocation.

- A `--mine`, `--device` or `--sid` revocation leaves no mark, so it is not listed. The decision log's `revoke` record
  names each, with `revocation.by` of `self`, `key` or a logout.
- A revocation does not expire, and the agent reconnects with the same key on its own, so only a lift undoes it.

Exit codes, and how to read exit 1 and 3: [Client exit codes and JSON](../../reference/commands/port49.md#exit-codes-revoke).

### Name a certificate by file

```sh title="On your workstation"
port49 revoke --cert alice.pem
```

It reads the issuer and serial out of the file and prints them before anything is sent:

```text title="You should see"
port49 revoke: alice.pem: subject "CN=alice,O=Example", issuer "CN=Example Issuing CA,O=Example", serial 0x2a
```

The file must hold one certificate, PEM or DER. A file with a private key, more than one certificate (a chain would
revoke the CA's serial and say it did) or more than 1 MiB is refused.

With no file, give both `--cert-issuer DN --cert-serial HEX`:

- Spell the issuer as Go prints it (RFC 2253). A different spelling matches nothing, and the report says so.
- The serial is hexadecimal. Colons, a `0x` and leading zeros are dropped, and digits alone are read as hex.
- `openssl` prints a small serial in decimal first (`4096 (0x1000)`), which is easy to paste wrong. The report warns
  when that may have happened. Revoke again with `--cert FILE`, which sends the serial as explicit hex, then lift the
  wrong one.

What a certificate revocation does:

1. It closes that certificate's held connections.
2. It deletes the certificate's unspent tokens and marks its live contexts.
3. The principal's other certificates keep working, except that unspent tokens are deleted by `(device, username)`. They
   lose theirs on those devices and can mint again.
4. A workload renews under a new serial that the mark does not name. So revoke the workload's principal too, and revoke
   the certificate at your CA so it cannot renew.

### A stolen laptop

If the laptop is yours, ask another admin to do this.

1. [`port49 revoke --principal user:alice@example.com`](../../reference/commands/port49.md#port49-revoke) now. It stops every mint, closes the person's held connections
   and refuses the agent's next request.
2. Close the device sessions the report names, with the device's own tools. Why TACACS+ cannot do it is on
   [Revocation](../../start/background/revocation.md); [Junos](../../install/device/juniper-junos.md) says what it does on its own:

    ```text title="You should see"
    not reached, on a platform that never asks port49 about a command (close these on the device): leaf1 (alice), srx2 (alice)
    ```

3. When your CA has issued the person a new certificate, revoke the old one by `--cert` (or at the CA) and lift the
   principal.

## Lifting

Command reference: [`port49 revoke`](../../reference/commands/port49.md#port49-revoke).

```sh title="On your workstation"
port49 revoke --lift --principal user:alice@example.com
port49 revoke --lift --cert alice.pem
```

A lift needs `lift_revocations` and a touch. It restores nothing: contexts the revocation marked stay revoked until a
login with a token minted after the lift joins them. On a principal that is not revoked it answers
`no such revocation is in force`.

!!! warning "A mark from your CA is not yours to lift"
    A mark whose origin is `crl <name>` or `ocsp <responder>` was written because the CA revoked the certificate. The
    person is told to request a new one, and no lift is offered.

    `--lift --cert` is no fix: the next connection checks the CA again and is refused. With the list stale, it is answered
    `certificate_status_unavailable`, or admitted under `on_unavailable: allow`. Lift such a mark only after the CA has
    unrevoked the certificate. A `certificateHold` entry is never marked.

## Where marks are kept

A standing mark is kept in the [directory store](../../reference/words-we-use.md) and is read by every broker.

- A broker on etcd (the normal split) keeps each mark in the store and a copy in [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir), which puts a mark
  back after a store restore. Back that directory up ([Backup and restore](../../install/backups.md#what-to-back-up)).
- A single-process port49d on the memory store also writes every mark to [`broker.revocations_file`](../../reference/config/port49d.md#broker-revocations_file)
  ([The memory store](../../start/try-it.md#run-a-trial-without-etcd)).

When the file could not be written, the report says `NOT saved to broker.revocations_file`, [`port49 revoke`](../../reference/commands/port49.md#port49-revoke) exits 3 and
`port49_revocations_file_failed` is 1. Revoke again once the disk is fixed
([Revocations file failed](../../reference/log-lines.md#revocations-file-failed)).

## When every broker is down {#break-glass}

!!! warning
    Offline revocation stops issuance fleet-wide while the brokers are down. Use it only when no admin can reach a
    running broker.

It does what `port49 revoke` does, through the store: it writes the mark, deletes the person's unspent tokens and marks
their live contexts revoked. Its report names the sessions to close on the devices. The revoke record goes to the
broker's [log](../../fix/index.md#read-the-log).

Run it on the broker host, with the broker stopped, as the broker's own user. As root it refuses, revokes nothing and
names the `sudo -u` line to use, because the files it writes belong to that user.

After an offline `--lift`, another host's broker can put the revocation back when it starts, from its own copy. Once a
broker is running, lift it again with [`port49 revoke --lift`](../../reference/commands/port49.md#port49-revoke).

=== "systemd"

    Command reference: [`port49-broker revoke`](../../reference/commands/port49-broker.md#port49-broker-revoke).

    ```sh title="On the broker server"
    sudo systemctl stop port49-broker         # on every broker host
    sudo -u port49-broker port49-broker revoke --offline --principal user:bob@example.com
    sudo systemctl start port49-broker
    ```

    Add `--lift` to lift a revocation. [`port49-broker revoke --offline --list`](../../reference/commands/port49-broker.md#port49-broker-revoke) shows the marks. It revokes through the store, so etcd must be up, and keeps
    the copy in [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir). A port49d that runs its
    broker in process has [`port49d revoke --offline`](../../reference/commands/port49d.md#port49d-revoke), which writes [`broker.revocations_file`](../../reference/config/port49d.md#broker-revocations_file).

=== "Containers"

    If you run a second broker, stop that one first too: the command refuses while any broker answers.

    ```sh title="On the broker server, in the Compose folder"
    docker compose stop port49-broker
    docker compose run --rm --no-deps port49-broker revoke --offline --principal user:bob@example.com
    docker compose run --rm --no-deps port49-broker revoke --offline --list
    docker compose start port49-broker
    ```

    `--lift` instead of the principal's revoke lifts it. It revokes through the store, so etcd must be up. [`port49-broker store-status`](../../reference/commands/port49-broker.md#port49-broker-store-status) reads the broker's stores on
    its metrics port.

=== "Helm"

    When no broker is reachable, run the script of the release you run, from a checkout of it. **If Argo CD, Flux or an
    autoscaler manages the release, pause it first** ([how](../servers/restore.md)): it would scale the brokers back while
    the command runs. The two names are the namespace and the Helm release.

    ```sh title="Where you run kubectl and helm"
    deploy/helm/port49/scripts/revoke-offline.sh port49 port49 -- --principal user:bob@example.com
    deploy/helm/port49/scripts/revoke-offline.sh port49 port49 -- --principal user:bob@example.com --lift
    deploy/helm/port49/scripts/revoke-offline.sh port49 port49 -- --list
    ```

    It scales the brokers to 0, runs `port49-broker revoke --offline` against broker-0's volume, and scales back on
    every exit. The chart is on etcd, which keeps the marks (with a copy in `broker.state_dir`), so it has no
    `init-revocations` step.
