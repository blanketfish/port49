# port49 on etcd, as containers

The stack is `port49d`, `port49-broker` and a three-member etcd with client-certificate auth, run with
Docker Compose.

<!-- --8<-- [start:trial] -->
The trial runs the whole stack on one host with a PKI that protects nothing real.

## 1. Start it

On the port49d server (the Docker host), from the repository root:

```sh title="On the port49d server"
go run ./tests/compose/cmd/compose-pki        # writes deploy/compose/local/ (valid 24h, git-ignored)
docker compose -f deploy/compose/compose.yaml up -d --build
```

Bring the whole stack up the first time, or run `docker compose build` first: only `setup` and
`port49-broker` build, and `etcd-init` and `port49d` reuse their tags. TACACS+ is published on
`127.0.0.1:49`, the broker on `127.0.0.1:8443`, and the metrics on `127.0.0.1:9049` (port49d) and
`127.0.0.1:9050` (the broker).

To check, run this on the Docker host:

```sh title="On the port49d server"
docker compose -f deploy/compose/compose.yaml ps
curl 127.0.0.1:9049/readyz
```

`port49d` and the broker show `healthy`, and `/readyz` answers `200`. `running` alone says only that the
process started. Each healthcheck runs `healthcheck --ready` every ten seconds, after a thirty-second
grace period.

## 2. Log in

Mint a token with the trial's client certificate (`alice@example.com`), on your workstation, with [`port49 login`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-login):

```sh title="On your workstation"
port49 login --broker https://127.0.0.1:8443 \
  --cert deploy/compose/local/broker/client.pem --key deploy/compose/local/broker/client-key.pem \
  --broker-ca deploy/compose/local/broker/broker-ca.pem
```

Success prints `port49: logged in to <broker>; the session ends at <time>`.

Five environment variables set the inputs, each with a default: `PORT49_COMPOSE_LOCAL` (`./local`),
`PORT49_COMPOSE_CONFIG` (`./config`), `PORT49_COMPOSE_SUBNET` (`172.30.49.0/24`),
`PORT49_TACACS_PUBLISH` (`127.0.0.1:49`) and `PORT49_BROKER_PUBLISH` (`127.0.0.1:8443`).
<!-- --8<-- [end:trial] -->

<!-- --8<-- [start:install] -->
This page installs port49 with Docker Compose from the repository. At the end you have `port49d`, the broker and a
three-member etcd running, and one person logging in to one device. You need a Docker host and a copy of the repository.

The [Install overview](https://blanketfish.github.io/port49/latest/operate/deploy/) lists what to have
ready.

Run the commands from `deploy/compose/`. `setup` runs as root at every `up` and copies each component's
files into a volume of its own, so no volume holds both etcd identities:

| Volume | Holds | Mounted in |
|---|---|---|
| `port49d-etc` | `port49d.yaml`, policy, inventory, etcd CA, port49d's etcd certificate and key, `secrets/encryption.key` | port49d, read-only |
| `port49d-keys` | the TACACS+ keys, one file per version; the directory `root:65532` 0750, each file `root:65532` 0440 | port49d, read-only at `/run/port49/keys` |
| `broker-etc` | `port49-broker.yaml`, policy, inventory, etcd CA, the broker's etcd and TLS files, `secrets/broker-encryption.key` | port49-broker, read-only |
| `etcd-pki` | the CA and the three members' certificates and keys | etcd-1..3, read-only |
| `etcd-root` | etcd's root certificate and key, and `store-roles`' output | etcd-init only |
| `etcd-N-data` | each member's data | that member |
| `broker-state` | `broker.state_dir` | port49-broker |
| `port49d-spool` | the accounting spool | port49d |

With `port49-inventory` there are three more: `inventory-etc` (its config, certificate, token and signing key), `inventory-state` and
`broker-inventory` (the broker's copy of the devices). port49d keeps its copy in `port49d-spool`.

No secret is in any container's environment, so `docker inspect` shows none. Each secret is a file.

!!! warning "Docker API access is root-equivalent"
    `docker run` with a volume reads every file in it. Guard the Docker socket as you would the host.

## 1. Build the images

On the Docker host, in the Compose folder:

```sh title="On the port49d server, in the Compose folder"
docker compose build
```

To check, run `docker image ls --filter 'reference=port49*:dev'`. It lists `port49-setup:dev` and
`port49:dev`. You build the images from the source you checked out, so there is no downloaded file to
verify here.

## 2. Bring your own PKI and secrets

Put them under `PORT49_COMPOSE_LOCAL`, in the layout `compose-pki` writes: `etcd/`, `broker/`,
`keys/tacacs_v1` and `secrets/encryption.key` with `secrets/broker-encryption.key`.

1. The two sealing keys hold the same 32 bytes. Make them once, with the setup image. The command writes both
   files under those names.
2. The key for TACACS+ encrypts the traffic between a device and port49d, and a group of devices can share one.
   You type it into each device. Make it the same way. The name is yours: `tacacs_v1` is only what the
   example policy's `secret_ref` points at. Use a new name for each version and never overwrite one that is in
   use.

On the Docker host, in `deploy/compose/` (git ignores `local/` there, and nowhere else), run [`port49d key sealing`](https://blanketfish.github.io/port49/latest/reference/commands/#port49d-key-sealing) and [`port49d key device`](https://blanketfish.github.io/port49/latest/reference/commands/#port49d-key-device):

```sh title="On the port49d server, in the Compose folder"
docker run --rm -v "$PWD/local/secrets:/s" --entrypoint port49d port49-setup:dev \
  key sealing --dir /s --daemon-user 0 --broker-user 0

docker run --rm -v "$PWD/local/keys:/k" --entrypoint port49d port49-setup:dev \
  key device tacacs_v1 --dir /k --device-owner 0 --device-group 0
```

To check, run `ls -l local/keys local/secrets`. The listing shows the key for TACACS+ and both sealing keys.

## 3. Edit the config

Edit `config/policy.yaml` and `config/inventory.yaml`. List each device by the address port49d sees. The
example sets `certificate_status.disabled`, which a deployment must not. Then pick the sign-in backend.

If your devices are in NetBox or Nautobot, port49 can take them from there, now or later:
[First sync](https://blanketfish.github.io/port49/latest/operate/first-sync/) has the steps.

=== "OIDC"

    In `config/port49-broker.yaml`, remove the `#` from the `oidc` entry and from `issuance:` in the
    `broker.identity` block, and fill them in. The broker must reach the provider's discovery and JWKS URLs; behind a proxy, set
    `HTTPS_PROXY` in the service's `environment:`. The rest is on
    [OIDC sign-in](https://blanketfish.github.io/port49/latest/admin/sign-in/oidc/).

=== "Client certificate (x509)"

    Replace the example's `certificate_status` with `ocsp:` or `crls:`. If your CA has no OCSP responder,
    use `crls:` before the first sign-in. See
    [Client certificates](https://blanketfish.github.io/port49/latest/admin/sign-in/x509/).

=== "Directory password"

    Uncomment the `broker.directory:` block in `config/port49-broker.yaml` and add a `directory_password`
    verifier. Put the keytab and `krb5.conf`, if the bind uses Kerberos, in the broker's configuration
    volume (`broker-etc`, under `/etc/port49/`), the keytab mode 0600 and owned by uid 65532. Set
    `PORT49_SITE` in the broker service's `environment:`. See
    [Directory password](https://blanketfish.github.io/port49/latest/admin/sign-in/directory-password/) and
    [The directory](https://blanketfish.github.io/port49/latest/admin/directory/).

In `config/port49d.yaml`, set [`decision_log.local_usernames`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#decision_log-local_usernames) to name your devices' break-glass account, so that its logins are readable in the
[decision log](https://blanketfish.github.io/port49/latest/reference/decision-log/#usernames-port49d-doesnt-know):

```yaml title="config/port49d.yaml"
decision_log: {local_usernames: [breakglass]}
```

!!! info "etcd's disk"
    etcd needs sustained WAL fsync p99 under 10 ms. See
    [Requirements](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd-disk).

## 4. Start

Check both configs first. `setup` copies them into the volumes, and the check reads no secret and does not
wait for etcd. On the Docker host, in the Compose folder, run [`port49d check-config`](https://blanketfish.github.io/port49/latest/reference/commands/#port49d-check-config) and [`port49-broker check-config`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-broker-check-config):

```sh title="On the port49d server, in the Compose folder"
docker compose run --rm setup
docker compose run --rm --no-deps port49d check-config
docker compose run --rm --no-deps port49-broker check-config
```

The last line of each says `0 refusals`. Then start, on the same host:

```sh title="On the port49d server, in the Compose folder"
docker compose up -d
```

`etcd-init` applies `port49d store-roles`' output once and enables auth. A later `up` changes nothing.
To check, run this on the Docker host, in the Compose folder:

```sh title="On the port49d server, in the Compose folder"
docker compose ps
curl 127.0.0.1:9049/readyz
curl 127.0.0.1:9050/readyz
```

`port49d` and `port49-broker` show `healthy`, and both `/readyz` calls answer `200` `serving`. The port49d
start line names all three etcd members at or above the floor (3.4.24, 3.5.8 or 3.6): see
`docker compose logs port49d`.

!!! warning "The shipped healthcheck probes with `--ready`"
    That is right for `docker compose`. Docker Swarm restarts a container that turns unhealthy, so adapt
    both `healthcheck` blocks first. See
    [Health checks](https://blanketfish.github.io/port49/latest/reference/health-checks/).

A published port may change the device's source address. For a device on another host, port49d sees the
device's own address. For a device on another Docker network on the same host, port49d sees the compose
gateway's address, which is not the address in your inventory. We haven't tested a connection that docker-proxy itself relays.

??? info "How we tested this"
    See [L39](https://blanketfish.github.io/port49/latest/reference/lab-register/#l39) in the lab register.

## 5. Make the issuing CA

Only when the broker issues certificates (OIDC and directory password do; x509 may). On the Docker host, in the Compose folder, make it with [`port49-broker init-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-broker-init-issuer):

```sh title="On the port49d server, in the Compose folder"
docker compose exec port49-broker port49-broker init-issuer
docker compose restart port49-broker
```

If the CA was lost later on, don't run this again. Restore `issuing-ca.pem` and `issuing-ca.key` from
another broker or a backup: certificates from the old CA don't work with a new one. Don't run
`port49-broker forget-issuer` either: it removes the store's record of the CA, and every certificate issued
under it stops working.

The broker loads the CA at start, so it needs the restart. A second broker must hold the same CA, or it
refuses to start. Copy both files into its volume, then restart it:

```sh title="On the port49d server, in the Compose folder"
docker run --rm -v port49_broker-state:/a -v port49_broker2-state:/b alpine:3.22 sh -c \
  'install -o 65532 -g 65532 -m 0600 /a/issuing-ca.key /b/ && install -o 65532 -g 65532 -m 0644 /a/issuing-ca.pem /b/'
```

To check, run `docker compose logs port49-broker`. The `issuing as ... (sha256:...)` line has the same
fingerprint on every broker.

## 6. Create the enrollment store

Only for directory password sign-in. On the Docker host, in the Compose folder, run [`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-broker-init-enrollments) once, by hand:

```sh title="On the port49d server, in the Compose folder"
docker compose run --rm port49-broker init-enrollments
```

Success prints `created the enrollment store; password sign-in is on`. A broker that is already running
finds the store within 30 seconds, and until then its sign-ins answer `enrollment_store_lost`.

!!! warning "Run this once, by hand. Never in the service's `command:` or `entrypoint:`."
    1. It refuses when a store already exists, so every start after the first would fail.
    2. A lost store would be hidden. A service that creates the store would make an empty one, and every
       enrolled person would lose their authenticator. Without it, the broker says `enrollment_store_lost`
       and you restore with `port49 directory import`.

## 7. Set up admin access

Until you do, every admin command (`port49 revoke`, `port49 directory ...`) is refused. Only the offline revoke
still works, with the broker stopped: [Break-glass](https://blanketfish.github.io/port49/latest/admin/revocation/#break-glass) has the commands. Each
admin needs a security key, so do this before you need it.

1. The broker's side is already done. The image carries Yubico's certificates at
   `/usr/share/port49/yubico-piv-attestation-roots.pem`, and the shipped `config/port49-broker.yaml` names that
   file under `broker.identity.per_login_mfa.hardware_key_touch.attestation_roots_file`. They are how the broker
   checks that an admin's key is a genuine YubiKey.
2. Grant the `revoke_others` and `lift_revocations` rights to your admins in `config/policy.yaml`.
3. Run `docker compose up -d` and `docker compose restart port49-broker`, so the broker reads the changed
   files.
4. On an admin's workstation, log in with the security key and run the harmless check below. It asks for a
   touch. Look for the answer `no such revocation is in force`:

    ```sh title="On your workstation"
    port49 login
    port49 revoke --lift --principal user:nobody@example.com
    ```

[Admin access](https://blanketfish.github.io/port49/latest/admin/admin-access/) has the policy lines, and how to
add other makers' certificates.

## 8. Set up the backups

The stack ships no backup job, so this step is yours to build. Without it, a lost host loses the
revocations, the enrolled second factors and the issuing CA.

1. Snapshot etcd on a schedule, with `etcdctl snapshot save` as etcd's root, and keep the files off this host.
2. If you use directory password sign-in, schedule `port49-broker export-enrollments --out FILE` too.
3. Keep a copy of the `broker-state` volume and of `local/`, which holds your secrets.

[Backup and restore](https://blanketfish.github.io/port49/latest/operate/backup-and-restore/) says what each of these is for and how to
restore.

## 9. First device and first login

Add the device to `config/inventory.yaml` and, on the Docker host, in the Compose folder, run `docker compose up -d`. If your devices are in NetBox or
Nautobot, do [First sync](https://blanketfish.github.io/port49/latest/operate/first-sync/) instead. Then log
in as a person ([Log in](https://blanketfish.github.io/port49/latest/use/login/)). To check, run this on your workstation:

```sh title="On your workstation"
port49 ssh <device> -- show version
```

The command prints the device's output, and the decision log holds a `redeem` record with
`verdict: permit`.

## Optional steps

- Devices from NetBox or Nautobot: [First sync](https://blanketfish.github.io/port49/latest/operate/first-sync/).
- TACACS+ over TLS on port 300: [TLS](https://blanketfish.github.io/port49/latest/operate/tls/).
- Alerts and scraping: [Monitoring](https://blanketfish.github.io/port49/latest/operate/monitoring/).
- Several regions: [Stores](https://blanketfish.github.io/port49/latest/operate/stores/#several-regions).
- Where each secret lives, and why Compose's own `secrets:` is not used for TACACS+ keys: [Secrets](https://blanketfish.github.io/port49/latest/operate/secrets/).

Admin operations are on [Admin access](https://blanketfish.github.io/port49/latest/admin/admin-access/).
<!-- --8<-- [end:install] -->

Compose's own `secrets:` is not used for TACACS+ keys: [Secrets](https://blanketfish.github.io/port49/latest/operate/secrets/).

Break-glass revoke with the broker unreachable: [Revoking access](https://blanketfish.github.io/port49/latest/admin/revocation/).

Adding a version of the TACACS+ keys, and the order that avoids a crash-loop: [Key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/#device-keys).

Rotating the `encryption:` key: [Key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/#the-encryption-key).

<!-- --8<-- [start:upgrade] -->
Read the [release notes](https://github.com/blanketfish/port49/releases) and
[Versions and upgrades](https://blanketfish.github.io/port49/latest/operate/versions/) first. They say whether
the release changes the roles, the config or the sealing key.

## 1. Rebuild and recreate

On the Docker host, in the Compose folder:

```sh title="On the port49d server, in the Compose folder"
git pull
docker compose build
docker compose run --rm --no-deps port49d check-config
docker compose run --rm --no-deps port49-broker check-config
docker compose up -d
```

Each check ends `0 refusals`; the image runs as 65532, so the root refusal never applies. What it checks is in the
[configuration reference](https://blanketfish.github.io/port49/latest/reference/config/port49d/#checking-a-config-before-a-restart).
An `up -d` after the image was rebuilt recreates port49d and the broker, so a policy edit in the same
change arrives by a restart, not a reload. Rebuild and `up -d` as one change, then make policy edits
with a plain `up -d`.

To check, run this on the Docker host, in the Compose folder:

```sh title="On the port49d server, in the Compose folder"
docker compose ps
docker compose exec port49d port49d --version
curl 127.0.0.1:9049/readyz
```

Both containers are `healthy`, the version is the new one, and `/readyz` answers `200`.

The recreate closes the sessions in flight, and no login is answered on this host until port49d is
`healthy` again. Devices that list a second port49d use it meanwhile.

With `port49-inventory` (the `COMPOSE_FILE` line in `.env`), the same `up -d` recreates it too. Check it
before the `up` and after it, on the Docker host, in the Compose folder:

```sh title="On the inventory sync server, in the Compose folder"
docker compose run --rm --no-deps port49-inventory check-config      # before: ends "the offline checks pass"
docker compose exec port49-inventory port49-inventory --version     # after: the new version
```

## 2. Re-apply the roles when the release notes say so

`etcd-init` applies `port49d store-roles`' output once and finds auth enabled on every later `up`. When a
release changes the roles, apply the new output by hand as etcd's root. port49d does not apply it for you.
It refuses to start for some missing grants and names `port49d store-roles` in the line, but it does not
check every grant.

## 3. Two groups of servers

The stack is one host with its own etcd. Two groups of servers, for example a lab and production, are two
hosts that each run the stack with their own secrets. They share nothing. Upgrade one host, check it, then
the other.

## 4. Change the policy or the inventory

Do this as a change of its own, not together with an upgrade. Edit `config/policy.yaml` or
`config/inventory.yaml` on the host, then run:

```sh title="On the port49d server, in the Compose folder"
docker compose up -d
```

`setup` copies the files over the volumes' copies at every `up`, and port49d and the broker read them
again by themselves within seconds, with no restart. A file edited inside a volume is reverted at the next `up`. To see
whether the policy is in force, look for its hash in the log:

```sh title="On the port49d server, in the Compose folder"
sha256sum config/policy.yaml
for svc in port49d port49-broker; do
  docker compose logs "$svc" | grep -E 'policy (and inventory )?reload|is the policy in force again' | tail -n 1
done
```

It prints one line for each process. `reloaded`, `in force again` or `unchanged ... in force` with that hash
means that it is. `refused` gives the reason. After a refusal,
the policy before it stays in force, logins go on, and the alert
[port49_policy_file_refused](https://blanketfish.github.io/port49/latest/reference/alerts/#port49_policy_file_refused)
fires after 5 minutes. For an inventory, look for `inventory reload` instead. Fix the file and run `up -d`
again. Don't restart port49d to push it through: at a start it doesn't compare the file with the one before,
so it can lock out every device that the file leaves out.

With `port49-inventory`, the inventory file is not used: change the device in NetBox or Nautobot.
<!-- --8<-- [end:upgrade] -->

<!-- --8<-- [start:troubleshoot] -->
## port49d or the broker will not start

Commands in this section run on the Docker host, in the Compose folder.

To see why it failed, read its log: `docker compose logs port49d`, or `docker compose logs port49-broker`
for the broker. The error names the file, setting or key that's wrong.

`restart: unless-stopped` has no limit. A start that fails is tried again, with a restart delay that
grows to a minute, until you fix the cause or `docker compose stop` it. So `docker compose ps` shows a
restarting container, and the log repeats the line. A port49d whose etcd is down at boot comes back on its
own when etcd does.

To see every problem at once, run `docker compose run --rm --no-deps port49d check-config` (and the same with
`port49-broker`). It lists every refusal, needs no etcd, and does not touch the running containers.

## When it will not start

| Refusal | The line | Where | Fix |
|---|---|---|---|
| A secret file missing or unreadable | `config: encryption.current.secret_ref (id "c1") file:/etc/port49/secrets/encryption.key: open ...: permission denied` (or the file it names); a key file: `config: keys.k version 1 secret_ref file:/run/port49/keys/tacacs_v1: ...` | `docker compose logs port49d` | write the file as the volume table says (`setup` installs a key that is absent, and refuses one that differs; it never rewrites one) |
| port49d refuses a key file because a directory above it is writable by a group or others | `...is mode drwxrwxr-x, writable by others than its owner; whoever can write it decides who gets access - chmod go-w it ...` | same | fix the mode the line names in the volume (`docker run --rm -v <volume>:/v alpine:3.22 chmod go-w /v/<dir>`) |
| A key readable by a group the container is not in | `...is group-readable by gid N, which this process is not in (gid M); ...` | same | the container's group is 65532: `chgrp 65532` the file in the volume (`chmod 0600` only if the container's user owns the file: on a `root:65532` file it makes the key unreadable) |
| A secret file's POSIX ACL names someone else | `...carries the ACL entry user:N:r--, a user that is neither this process's (uid M) nor root; it could read the secret too - remove it with setfacl -x u:N on the file (setfacl -b clears every extended entry)` | same | the file is in a volume, and the images have no `setfacl`: run the `setfacl` the line prints as root on the host, on the file under the volume's directory (`docker volume inspect -f '{{.Mountpoint}}' <volume>` prints it), or `setfacl -b` it. port49d reads the ACL, not the mode's group bits (which are the ACL mask) |
| The issuing CA differs from the store's | `issuance: this broker's issuing CA (...) is not the one the store records (...)` | `docker compose logs port49-broker` | copy `issuing-ca.pem` and `.key` from a broker that holds it |
| Two brokers wrote the issuer record at once | `issuance: the store's issuing CA record kept changing under this start; start again` | `docker compose logs port49-broker` | start it again |
| A broker missed a CA rotation | `issuance: this broker's issuing CA (...) is behind a promotion: the store records ..., promoted from it by <broker> at <time>. Copy issuing-ca.pem, issuing-ca.key and issuing-ca-previous.pem from that broker into broker.state_dir, then start` | `docker compose logs port49-broker` | copy the three files from the broker the line names into its `broker-state` volume, owned by the broker's user and mode 0600, then start it. Never run `init-issuer` or `forget-issuer` for this: [Key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/#the-issuing-ca) |
| etcd below the floor | `etcd at <url> is version <v>, below the floor port49 needs (3.4.24, 3.5.8 or 3.6): ...` | `docker compose logs port49d` | upgrade the member |
| etcd unreachable at boot | a store refusal after `start_timeout` (30 s unless you set it), then the container restarts | `docker compose logs port49d` | nothing: it retries; start etcd |
| A key file is missing after a restart | `lstat ...: no such file` | `docker compose logs port49d` | put the file back under `local/keys/` and run `docker compose up -d` (`setup` installs a key that is absent), or take the policy line that names it out |
| `setup` stops the stack naming a key file | `keys are never replaced in place` | `docker compose logs setup` | the file in `local/` differs from the one in the volume: restore the original, or add a new version file |
| port49-broker will not start: a volume you made by hand is owned by root | `broker.state_dir /var/lib/port49-broker cannot be written by this process (uid 65532): permission denied; the broker keeps its revocations and its certificate authority key there and cannot run without writing them: as root, run chown 65532:65532 /var/lib/port49-broker and chmod 0700 /var/lib/port49-broker`. A `:ro` mount says `read-only file system` instead: mount it read-write | `docker compose logs port49-broker` | `docker run --rm -v <volume>:/s alpine:3.22 sh -c 'chown 65532:65532 /s && chmod 0700 /s'` |
| The revocations or the issuing CA are gone after an upgrade | the broker ran on an anonymous volume, which `--scale` or `deploy.replicas` creates and a recreate discards | `docker compose config` shows no named volume on the broker | run one service and one named volume per broker, and restore from backup ([Backup and restore](https://blanketfish.github.io/port49/latest/operate/backup-and-restore/)) |

## port49-inventory fails

| You see | Look at | Cause and action |
|---|---|---|
| `port49-inventory` is not `healthy` in `docker compose ps` | `docker compose logs port49-inventory` | It has no devices yet, because no sync has worked. The log says why, and the service tries again after 5 minutes. On a running install, logins go on. On a new one, port49d and the broker wait for it. |
| port49-inventory says it can't open its saved inventory | `docker compose logs port49-inventory` | Follow [If port49-inventory doesn't start](https://blanketfish.github.io/port49/latest/operate/inventory-keys/#service-does-not-start). Logins go on. |

The stack ships no backup job, so there is none to fail here: check the ones you set up in the install.

## When an admin command is refused

| You see | Cause | Fix |
|---|---|---|
| `port49 <cmd>: admin operations need a press of your security key, and <reason>; nothing was sent`; exit 1 | The session key is not on a security key (TPM, Secure Enclave, file) | log in with a session key on the security key |
| `port49 <cmd>: the broker refused the touch: the touch slot's attestation does not verify: ...` | The attestation does not chain | the key may be a maker the image's Yubico file does not cover. Copy that file to `PORT49_COMPOSE_LOCAL/broker/attestation-roots.pem`, add the missing certificate, set `attestation_roots_file` in `config/port49-broker.yaml` to `/etc/port49/broker/attestation-roots.pem`, then `docker compose up -d` and `docker compose restart port49-broker` |
| `port49 <cmd>: no attestation roots are loaded: ...; no admin call can run on this broker until its operator fixes attestation_roots_file ...` | The roots file the config names is missing or unreadable | the shipped config names the image's file, so check you did not change the path; if you use your own, put it at `PORT49_COMPOSE_LOCAL/broker/attestation-roots.pem` and run `docker compose up -d` and `docker compose restart port49-broker` |
| `hwkey: no touch within 15s; touch the key when it blinks and try again` | No touch in time | run it again |
| `port49 login --oidc` cannot sign in | Your certificate expired and the identity provider is down | another on-call admin revokes; break-glass only if none can |
| `503 store_unavailable` | The store is down | `revoke --offline` once the store is back but the broker is not: [Break-glass](https://blanketfish.github.io/port49/latest/admin/revocation/#break-glass) |

A provider outage alone changes nothing: your port49 certificate is still valid, so revoke as usual. The
words every refusal prints are in the [3am index](https://blanketfish.github.io/port49/latest/operate/troubleshooting/).
<!-- --8<-- [end:troubleshoot] -->
