---
title: Sign in with a directory password
description: Let people sign in with a directory password and an authenticator code when there is no identity provider and no PKI.
---

# Directory password

For a site with no identity provider and no PKI. A person signs in with their directory password and a time-based
code from an authenticator app, and the broker issues the same short-lived certificate as the other backends
([Identities](../../start/background/identities.md)).

## Set it up

1. Turn on `broker.directory` ([Groups from your directory](groups.md)).

2. In the broker config, add the [verifier](../../reference/words-we-use.md) (the configured way to check this credential) and
   turn on issuance. `principal_domains` must not overlap an `oidc` verifier's. A password beside a provider that
   enforces stronger sign-in is a downgrade an attacker would pick, so the config refuses it.

    ```yaml title="port49-broker.yaml"
    broker:
      identity:
        humans:
          - type: directory_password
            second_factor: totp
            principal_domains: ["example.com"]
        issuance: {}
    ```

    The keys that matter:

    - [`type`](../../reference/config/port49d.md#broker-identity-humans-type): `directory_password`
    - [`second_factor`](../../reference/config/port49d.md#broker-identity-humans-second_factor): `totp`, the second factor
    - [`principal_domains`](../../reference/config/port49d.md#broker-identity-humans-principal_domains): the domains whose people may sign in
    - [`issuance`](../../reference/config/port49d.md#broker-identity-issuance-certificate_lifetime): turns on certificate issuance; `{}` takes the defaults

3. Create the enrollment store once, before the broker's first start. Run this on the broker host (or as a Job on
   Helm). The broker never creates the store itself, because a store that went missing must not reopen enrollment for
   everyone.

    === "systemd"

        Command reference: [`port49-broker init-enrollments`](../../reference/commands/port49-broker.md#port49-broker-init-enrollments).

        ```sh title="On the broker server"
        sudo -u port49-broker port49-broker init-enrollments
        ```

    === "Containers"

        ```sh title="On the broker server, in the Compose folder"
        docker compose run --rm port49-broker init-enrollments
        ```

    === "Helm"

        Apply `examples/init-enrollments-job.yaml` once per new deployment, after adapting its names to your values:

        ```sh title="Where you run kubectl and helm"
        kubectl -n <ns> apply -f examples/init-enrollments-job.yaml
        kubectl -n <ns> wait --for=condition=complete job/port49-init-enrollments --timeout=300s
        ```

    A broker that is already running finds the new store within 30 seconds. Until then its sign-ins answer
    `enrollment_store_lost`. Check by reading `port49_directory_enrollment_store_ok` on the broker's metrics port. Look
    for 1, which means the store opened.

4. Open an enrollment window ([below](#enrolling-the-authenticator)), then sign in from a test account, once `port49` is installed
   ([Set up your own client](../your-client.md) is the next Install step). On a workstation, run:

    Command reference: [`port49 login`](../../reference/commands/port49.md#port49-login).

    ```sh title="On your workstation"
    port49 login --directory
    ```

    It asks for the directory name, the password and the code. A person with no authenticator leaves the code empty,
    and the broker starts an enrollment that shows the authenticator's secret on the terminal. Look for
    `port49: logged in to <broker>; the session ends at <time>`.

## Why the order is fixed

Each sign-in runs in this order:

1. The broker checks the code and consumes its step.
2. It makes one bind as the person's own entry.
3. It issues the certificate.

So a password spray never reaches the directory for someone who has a code, and port49 cannot lock an account. Service
accounts and workload entries are refused.

### Limits on wrong attempts

1. Each person gets 5 failures, and each source address gets 50, in 15 minutes (`rate_limits`).
2. Past either limit the answer is `429 sign_in_throttled`.
3. Each attempt counts when it arrives, before it is checked, so parallel attempts cannot slip past the limit.
4. A successful sign-in clears that person's count.
5. If someone is locked out, [`port49 directory unlock <principal>`](../../reference/commands/port49.md#port49-directory-unlock) clears their count. Run it on your workstation, through your
   agent.

## Enrolling the authenticator

A person with no authenticator enrolls at a sign-in whose password is right, only while a window is open for them:

| Window | Opens when | Default |
|---|---|---|
| `enrollment.open_until` | a date you set, for the whole fleet (a rollout) | none |
| `enrollment.new_entries_for` | after the entry's creation (`whenCreated` or `createTimestamp`) | 336h |
| `enrollment.reopen_for` | after [`port49 directory reset-second-factor <principal>`](../../reference/commands/port49.md#port49-directory-reset-second-factor) | 24h |

`port49 directory reset-second-factor --all` opens the reopen window for everyone who has no working second factor.

!!! warning "`--all` replaces second factors that can't be decrypted, for good"
    If an encryption key was removed from the config too early, put it back as `encryption.previous` and restart the
    broker instead. Those second factors then work again. After `--all` they are gone.

Outside every window the answer is
403 `enrollment_closed`. An entry with no creation time counts as outside its `new_entries_for` window, so a directory
that supplies none never opens that window.

!!! warning "A window weakens the second factor"
    Inside a window, the directory password alone lets the first caller enroll their own authenticator. If the
    password is stolen, the thief enrolls first and the real person later finds a second factor they never set up.
    Every enrollment is an `enroll` record you can alert on. Keep windows short, and close `open_until` when a rollout
    ends.

## The enrollment store

The enrollments live in a sealed file in [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir), or in etcd.

If the store is missing or unreadable:

1. Password sign-in is refused with 503 `enrollment_store_lost`. Every other sign-in path keeps serving.
2. If the broker's log says a key is missing, put that key back as `encryption.previous` and restart the broker.
   Otherwise restore the store from backup with [`port49 directory import`](../../reference/commands/port49.md#port49-directory-import). With no backup, run
   [`port49 directory reset-second-factor --all`](../../reference/commands/port49.md#port49-directory-reset-second-factor) and let everyone enroll again.
3. [`port49-broker export-enrollments`](../../reference/commands/port49-broker.md#port49-broker-export-enrollments) writes a copy for the backup
   ([Backup and restore](../backups.md#what-to-back-up)).

The operator commands are [`port49 directory forget`](../../reference/commands/port49.md#port49-directory-forget), `unlock` and `reset-second-factor`. Run them on your workstation,
through your agent. Each needs its `api:` right and a press of your security key
([Set up admin access](../admin-access.md)).
