---
title: Set up admin access
description: Set up who may run port49 revoke and port49 directory commands, how attestation roots are loaded, and how many admins to keep.
---

# Set up admin access

This page sets up who may run the admin commands, [`port49 revoke`](../reference/commands/port49.md#port49-revoke) and
`port49 directory ...`. Each admin needs a security key. At the end your admins can end
someone's access from their own workstation. Do it before you need it: until it is done, only the offline break-glass revoke
works.

You run admin commands on your own workstation, through your agent, and never on the server host. Each one needs two things:
the right in the policy, and a press of your security key, once per operation. An exposed certificate or token alone
authorizes nothing admin-level.

!!! warning "Grant the right before you rely on it"
    Until a subject in the policy has an admin right (step 2), the broker refuses every admin call. Only the
    [break-glass revoke](../operate/people/revoke.md#break-glass) still works.

## Set it up

You need the right in the policy and a session key on each admin's security key. The broker already holds what it
needs to check the key itself.

1. Nothing to do for a YubiKey. The broker checks each admin's key against Yubico's attestation certificates, which
   come with the server package and the container image. They prove the key was made inside a genuine YubiKey. There
   is nothing to enroll per key. The file lists the certificates for firmware before 5.7.4 and for 5.7.4 and later.
   Only keys on the earlier firmware have been tried so far.

    Do the rest of this step only to trust another maker's keys too. Copy the shipped file, add that maker's
    certificates to the copy, and point [`attestation_roots_file`](../reference/config/port49d.md#broker-identity-per_login_mfa-hardware_key_touch-attestation_roots_file) at the copy. Edit a copy, because a package upgrade
    replaces the shipped file.

    === "systemd"

        The shipped `port49-broker.yaml` already names `/usr/share/port49/yubico-piv-attestation-roots.pem`. If you
        installed from the tarball, copy the file there first with
        `sudo install -D -o root -g root -m 0644 share/port49/yubico-piv-attestation-roots.pem /usr/share/port49/yubico-piv-attestation-roots.pem`;
        it must be owned by root and not writable by anyone else. To use your own
        copy, change the line under `broker.identity`. Leave `humans:` as it is, whichever way people sign in:

        ```yaml title="/etc/port49/port49-broker.yaml"
        broker:
          identity:
            per_login_mfa:
              hardware_key_touch: {attestation_roots_file: /etc/port49/broker/attestation-roots.pem}
        ```

        The key that matters:

        - [`attestation_roots_file`](../reference/config/port49d.md#broker-identity-per_login_mfa-hardware_key_touch-attestation_roots_file): the roots that vouch for people's hardware keys

        After you change that line, run `sudo systemctl restart port49-broker`: a reload reads only the path the
        broker started with. After you change the contents of the file at that path, or put the file there when it
        was missing, `sudo systemctl reload port49-broker` is enough. A file the broker cannot use keeps the old
        roots in force and logs one line saying so. To check the file, run
        [`sudo -u port49-broker port49-broker check-config`](../reference/commands/port49-broker.md#port49-broker-check-config) on the broker
        server. It warns if the file is missing or unusable.

    === "Containers"

        The image holds the file, and the shipped `config/port49-broker.yaml` already names it. To use your own copy,
        put it at `PORT49_COMPOSE_LOCAL/broker/attestation-roots.pem` (`setup` copies it to
        `/etc/port49/broker/attestation-roots.pem`) and change `attestation_roots_file` in that config to the same
        path, then restart the broker. After you change the roots file later, run this where you run
        `docker compose`:

        ```sh title="On the broker server, in the Compose folder"
        docker compose up -d
        docker compose kill -s HUP port49-broker
        ```

        The broker re-reads the roots file at SIGHUP, at the path it started with. A file it cannot use keeps the old
        roots in force and logs one line saying so.

    === "Helm"

        The image holds the file and the chart names it. To use your own copy, put it in a ConfigMap as
        `attestation-roots.pem` and name the ConfigMap with `broker.attestationRootsConfigMap`. It replaces the image's file,
        so include Yubico's certificates in it.

        Naming the ConfigMap changes the broker's config, so `helm upgrade` restarts the brokers. After you edit only the
        ConfigMap's contents, restart them yourself with `kubectl -n <namespace> rollout restart statefulset/<release>-broker`.

        A broker that starts with a file it can't use answers every admin call with a 503: see
        [port49 won't start (Helm)](../fix/wont-start-helm.md).

2. Grant the right in the policy, on subjects that name the admins by `identity:`:

    ```yaml title="policy.yaml"
    subjects:
      - {name: oncall_a, identity: ["user:a@example.com"], api: [revoke_others, lift_revocations]}
      - {name: oncall_b, identity: ["user:b@example.com"], api: [revoke_others, lift_revocations]}
    ```

    The keys that matter:

    - [`identity`](../reference/config/policy.md#subjects-identity): who the subject is: literal names
    - [`api`](../reference/config/policy.md#subjects-api): the admin rights this subject gets

    The rights are listed under [`api:` rights](../operate/policy/roles-scopes-grants.md#api-rights).

    If an admin is already a subject, such as `me` from [your first policy](first-policy.md), add `api: [revoke_others, lift_revocations]` to that subject
    instead of a second one. A second subject with the same `identity` is refused: `identity "user:alice@example.com" is listed by both subject "me" and subject "oncall_a"`.

3. Apply the policy, so the broker reads it.

    === "systemd"

        Test the file and copy it to every port49d and broker host first, as in [Change the policy](../operate/policy/put-in-place.md). Then, on each host:

        ```sh title="On the port49d and broker servers"
        sudo systemctl reload port49d port49-broker
        ```

        Both also read the policy on their watch interval.

    === "Containers"

        Put the policy in `config/policy.yaml`, then run both commands, so the broker reads the changed files:

        ```sh title="On the broker server, in the Compose folder"
        docker compose up -d
        docker compose restart port49-broker
        ```

    === "Helm"

        ```sh title="Where you run kubectl and helm"
        helm upgrade port49 deploy/helm/port49 -n port49 --reuse-values --set-file policy=policy.yaml
        ```

        No pod restarts. It takes up to about 2 minutes.

4. On your workstation, each admin logs in with a session key on their security key, and gives a touch key for admin calls. Which settings of
   their client config hold them depends on how they sign in ([Hardware keys](../use/hardware-keys.md)):

    - With OIDC or a directory password: [`issued_key_store`](../reference/config/client.md#issued_key_store) is `pkcs11`, and [`issued_key`](../reference/config/client.md#issued_key) and [`touch_key`](../reference/config/client.md#touch_key) are `pkcs11:...` keys. [`port49 hwkey setup`](../reference/commands/port49.md#port49-hwkey-setup) writes them.
    - With a client certificate: [`key`](../reference/config/client.md#key) is the `pkcs11:...` key, and [`touch_key`](../reference/config/client.md#touch_key) the second one.

    Command reference: [`port49 login`](../reference/commands/port49.md#port49-login).

    ```sh title="On your workstation"
    port49 login
    ```

5. Check it from your workstation. [`port49 identity`](../reference/commands/port49.md#port49-identity) lists your `api:` rights. The second command needs a touch and
   changes nothing:

    Command reference: [`port49 revoke`](../reference/commands/port49.md#port49-revoke).

    ```sh title="On your workstation"
    port49 identity
    port49 revoke --lift --principal user:nobody@example.com
    ```

    You should see `no such revocation is in force` after the touch. That answer means the roots and the right are in place.
    [`port49 revoke --list`](../reference/commands/port49.md#port49-revoke) also shows what is in force, and needs the right but no touch.

## How many admins

Name at least two admins by `identity:`, as in step 2. A `group:` subject can also hold the `api:` right, so several
admins can share one directory group. But a group's rights resolve through the directory, which may be down when you
need them.

## When an admin call is refused

The words each refusal prints, and the fix, are in [Fix a problem](../fix/index.md). Some
refusals depend on the deployment, such as an attestation that does not chain or a store that is down. Those are on the
troubleshoot page for [systemd](../fix/wont-start-systemd.md), [containers](../fix/wont-start-containers.md) or
[Helm](../fix/wont-start-helm.md). With every broker down, use the [break-glass revoke](../operate/people/revoke.md#break-glass).
