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

Mint a token with the trial's client certificate (`alice@example.com`), on your workstation, with [`port49 login`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-login):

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
At the end of this page port49d (the TACACS+ server), the broker (the program that signs people in) and a three-member etcd run
on one Docker host.

You need everything on [Before you start](https://blanketfish.github.io/port49/latest/install/), above all [the certificates](https://blanketfish.github.io/port49/latest/install/#the-certificates). To try port49 with
throwaway certificates, use [Try it on your laptop](https://blanketfish.github.io/port49/latest/start/try-it/) instead. This stack is one host: a second server needs systemd or Helm.

Run every command on the Docker host, in `deploy/compose/`.

## 1. Get the software

You build the images from the release's source, so there is no download to verify.

1. Get the release and build it:

    ```sh title="On the port49d server"
    git clone https://github.com/blanketfish/port49.git && cd port49
    git checkout v<version>
    cd deploy/compose
    docker compose build
    ```

To check, list the images:

```sh title="On the port49d server, in the Compose folder"
docker image ls --filter 'reference=port49*:dev'
```

**You should see:** `port49-setup:dev` and `port49:dev`.

!!! warning "Guard the Docker socket like root"
    Anyone who may run `docker` on this host can read every key of port49.

## 2. Set up etcd

etcd is port49's database. It holds revocations, second factors and open sessions. The stack brings its own three members, and step 6
starts them, so there is nothing to install.

etcd needs [a fast disk](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd-disk): on a slow one, logins fail in bursts.

## 3. Make the secrets

Every secret is a file under `local/`, which git ignores. Step 6 copies each into the containers that need it.

1. Copy the certificates and keys from your CA to a folder that only you can read, here `~/port49-pki`. Then put them in place:

    ```sh title="On the port49d server, in the Compose folder"
    mkdir -m 0700 -p local local/etcd local/broker local/secrets local/keys
    cp ~/port49-pki/etcd-ca.pem local/etcd/ca.pem
    for name in etcd-1 etcd-2 etcd-3 port49d port49-broker root; do
      cp ~/port49-pki/$name.pem ~/port49-pki/$name-key.pem local/etcd/
    done
    cp ~/port49-pki/broker.pem ~/port49-pki/broker-key.pem local/broker/
    ```

    If people sign in with a certificate, copy `client-ca.pem` to `local/broker/` too.
2. Make the sealing key with [`port49d key sealing`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-sealing). It encrypts what port49
   keeps in etcd. The command writes one copy for port49d and one for the broker:

    ```sh title="On the port49d server, in the Compose folder"
    docker run --rm -v "$PWD/local/secrets:/s" --entrypoint port49d port49-setup:dev \
      key sealing --dir /s --daemon-user "$(id -u)" --broker-user "$(id -u)"
    ```

    !!! warning "Copy `local/secrets/encryption.key` to offline storage now"
        Without this key nobody can read port49's records, or any backup of them. Never keep it beside the backups: whoever has both
        can read everything.
3. Make the TACACS+ key, the shared secret between your devices and port49d, with
   [`port49d key device`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-device). A group of devices can share one. `tacacs_v1` is the name in
   the starting policy:

    ```sh title="On the port49d server, in the Compose folder"
    docker run --rm -v "$PWD/local/keys:/k" --entrypoint port49d port49-setup:dev \
      key device tacacs_v1 --dir /k --device-owner "$(id -u)" --device-group "$(id -g)"
    ```

    You type this key into each device later. `cat local/keys/tacacs_v1` shows it: do that where nobody else sees your screen.

Both commands also print advice for a systemd install. Ignore it: here the policy names the key `/run/port49/keys/tacacs_v1`.

To check, list the files:

```sh title="On the port49d server, in the Compose folder"
ls -l local/*
```

**You should see:** the files above, all yours, and no key that others can read.

## 4. Write the config

1. The starting files are already in `config/`, and they name the stack's own etcd.
2. In `config/policy.yaml`, replace `172.30.49.0/24` in [`key_groups`](https://blanketfish.github.io/port49/latest/reference/config/policy/#key_groups-match-cidr) with the network
   your devices connect from. port49d refuses a device outside it.
3. Leave `config/inventory.yaml` with its empty list, `devices: []`. A device goes in later, on its own setup page, so that port49d
   doesn't answer it while you change it. Devices from [NetBox or Nautobot](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/) come later too.
4. In `config/port49d.yaml`, add the name of your devices' local emergency account, so that you can find its logins in port49's log
   ([`local_usernames`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#decision_log-local_usernames)):

    ```yaml title="config/port49d.yaml"
    decision_log: {local_usernames: [breakglass]}
    ```
5. Put the Docker host's own address in a new file `.env`. Without it, only this host can reach port49:

    ```env title=".env"
    PORT49_TACACS_PUBLISH=192.0.2.10:49
    PORT49_BROKER_PUBLISH=192.0.2.10:8443
    ```

    !!! warning "Docker opens these ports past the host's firewall"
        `ufw` or `firewalld` may say a port is closed while Docker has it open. Limit who can connect in Docker's `DOCKER-USER`
        chain. We haven't tested this.

### How people sign in

Set up one of these in `config/port49-broker.yaml` now: the broker doesn't start with a half-made choice. Not sure? See
[Which one is yours?](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/)

**Client certificates.** Keep the `x509` entry, and replace the `certificate_status` line with `ocsp: {use_aia: true}` under
`certificate_status:`. That is right if your CA runs an OCSP responder, a service that says whether a certificate was revoked. Many don't, AD CS
and step-ca among them. Then use `crls:`, or every sign-in is refused ([how](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/)).

!!! warning "Replace the shipped `certificate_status: {disabled: true}`"
    It is there for the trial. With it, a certificate that your CA revoked still signs in.

**OIDC.** Replace the whole `humans:` list with this one, add `issuance: {}`, and delete the `certificate_status` line. Keep `per_login_mfa:`.

```yaml title="config/port49-broker.yaml"
broker:
  identity:
    humans:
      - type: oidc
        issuer: https://idp.example.com/realms/corp
        client_id: port49
        principal_claim: email
        principal_domains: ["example.com"]
    issuance: {}
```

- [`issuer`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-issuer): your provider's address
- [`client_id`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-client_id): the name you will register port49 under
- [`principal_claim`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_claim): `email` for Keycloak. For Entra ID,
  `preferred_username`, which is untested ([why](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/#set-it-up)).
- [`principal_domains`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_domains): the domains whose people may sign in

**Directory password.** Replace the whole `humans:` list with this one, add `issuance: {}`, and delete the `certificate_status` line. Keep
`per_login_mfa:`. Add the `directory:` block from [Groups from your directory](https://blanketfish.github.io/port49/latest/install/sign-in/groups/). In `policy.yaml`, delete
`username:` from every subject, because the directory supplies the names.

```yaml title="config/port49-broker.yaml"
broker:
  identity:
    humans:
      - type: directory_password
        second_factor: totp
        principal_domains: ["example.com"]
    issuance: {}
```

**More than one.** Put one entry for each way under `humans:`. While the `x509` entry stays, keep `client-ca.pem` and set
`certificate_status` as for client certificates.

## 5. Give port49 its etcd roles

etcd's roles limit what each program may do. A stolen port49d certificate, for example, can't undo a revocation. The stack does this for
you: in step 6 it runs [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) and turns on etcd's login check.

If `setup` stops with an error about roles, see
[`store-roles` refuses](https://blanketfish.github.io/port49/latest/fix/wont-start-containers/#store-roles-refuses-and-prints-no-commands).

## 6. Start port49

1. Copy the files into the containers' volumes, and check both configs with
   [`port49d check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-check-config) and
   [`port49-broker check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-check-config):

    ```sh title="On the port49d server, in the Compose folder"
    docker compose run --rm setup
    docker compose run --rm --no-deps port49d check-config
    docker compose run --rm --no-deps port49-broker check-config
    ```

    **You should see:** `0 refusals` at the end of each, and a warning that the inventory lists no devices. That is right for now.
2. Start everything, wait a minute, and ask if it is ready:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose up -d
    docker compose ps
    ```

    **You should see:** `port49d` and `port49-broker` `healthy`. With OIDC or a directory password the broker's log says its issuing CA is
    missing. Step 7 makes it.

If one doesn't start, see [port49 won't start](https://blanketfish.github.io/port49/latest/fix/wont-start-containers/).

A device on another Docker network of this same host can't log in: port49d sees Docker's address instead of the device's.

## 7. Make the issuing CA

Only for OIDC and a directory password. The broker signs a short-lived certificate for each person who signs in, with a CA of its own.

!!! warning "Run `init-issuer` once"
    A second CA doesn't work with certificates from the first. If the CA is ever lost, restore it from a backup.

1. Make the CA with [`port49-broker init-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-issuer), and restart the broker to load it:

    ```sh title="On the broker server, in the Compose folder"
    docker compose exec port49-broker port49-broker init-issuer
    docker compose restart port49-broker
    docker compose logs port49-broker | grep 'issuing as'
    ```

**You should see:** a line `issuing as ... (sha256:...)`.

## 8. Create the enrollment store

Only for a directory password. It holds each person's authenticator.

!!! warning "Run this once, by hand, never from the service's `command:`"
    If the store were ever lost, a service that makes a new one would hide it, and everyone would lose their authenticator.

1. Run [`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-enrollments):

    ```sh title="On the broker server, in the Compose folder"
    docker compose run --rm port49-broker init-enrollments
    ```

**You should see:** `created the enrollment store; password sign-in is on`. The broker finds the store within 30 seconds.

## What next

**Next:** [Choose how people sign in](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/) has the provider's side of the choice you made in step 4.

When you need it: [a second server](https://blanketfish.github.io/port49/latest/install/second-server/), [TACACS+ over TLS](https://blanketfish.github.io/port49/latest/install/tls/),
[several regions](https://blanketfish.github.io/port49/latest/install/several-regions/), [secrets in a secrets manager](https://blanketfish.github.io/port49/latest/install/secret-managers/).
<!-- --8<-- [end:install] -->

## Where each file ends up

`setup` copies each component's files into a volume of its own, so no volume holds both etcd identities. It never replaces a key.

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

<!-- --8<-- [start:upgrade] -->
This page upgrades a Compose install of port49. At the end the containers run the new version. The stack is one host, so
**no login is answered on it while port49d restarts. Have break-glass ready** (the device's local account).

Read the [release notes](https://github.com/blanketfish/port49/releases) and
[Versions and upgrades](https://blanketfish.github.io/port49/latest/reference/versions/) first. They say whether
the release changes the roles, the config or the sealing key.

## 1. Check out the release

Build a release, never a branch: `main` holds code that no release has. Use the version from the release notes.

```sh title="On the port49d server, in the Compose folder"
git fetch --tags
git checkout v<version>
```

If git says your edits to `config/` would be overwritten, copy those files aside first, check out, then put them back.
We haven't tested this.

## 2. Take a snapshot

Before the roles or the containers change, take a snapshot of etcd, as in
[Turn on backups](https://blanketfish.github.io/port49/latest/install/backups/). Copy your
`config/` folder and `.env` aside too. They are how you go back. They hold no secrets: the keys are in `local/`, which git
doesn't touch, and in the volumes.

```sh title="On the port49d server, in the Compose folder"
cp -a config config.before-upgrade
cp -a .env .env.before-upgrade        # if you have one
```

## 3. Re-apply the roles when the release notes say so

Do this before the containers are recreated: a new port49d can refuse to start for a grant the old roles lack. Run
`docker compose build` first, so that you print the roles with the new release's `port49d`. The build leaves the running
containers alone. `etcd-init` applies
`port49d store-roles`' output once and finds auth enabled on every later `up`. When a release changes the roles, apply the
new output by hand as etcd's root. port49d does not apply it for you. It names `port49d store-roles` in its refusal for
some missing grants, but it does not check every grant.

## 4. Rebuild and recreate

On the Docker host, in the Compose folder:

```sh title="On the port49d server, in the Compose folder"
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
`healthy` again.

With `port49-inventory` (the `COMPOSE_FILE` line in `.env`), the same `up -d` recreates it too. Check it
before the `up` and after it, on the Docker host, in the Compose folder ([`port49-inventory check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49-inventory/#port49-inventory-check-config)):

```sh title="On the inventory sync server, in the Compose folder"
docker compose run --rm --no-deps port49-inventory check-config      # before: ends "the offline checks pass"
docker compose exec port49-inventory port49-inventory --version     # after: the new version
```

## 5. Go back if the new version won't start

Check out the old tag, put your copies of `config/` and `.env` back, then rebuild and recreate. A new config or policy can
name keys the old port49d refuses, so the copies matter. If the notes say the sealing key changed, follow their way back, not this one. We haven't tested going back.

The `/*` after the copy's name matters: without it, `cp` puts the copy inside `config/`, exits 0 and changes nothing. Files
the new version added stay in place.

```sh title="On the port49d server, in the Compose folder"
git checkout v<old-version>
cp -a config.before-upgrade/* config/
cp -a .env.before-upgrade .env        # if you made one
```

Then build and recreate, as in step 4:

```sh title="On the port49d server, in the Compose folder"
docker compose build
docker compose run --rm --no-deps port49d check-config
docker compose run --rm --no-deps port49-broker check-config
docker compose up -d
```

## 6. Two groups of servers

The stack is one host with its own etcd. Two groups of servers, for example a lab and production, are two
hosts that each run the stack with their own secrets. They share nothing. Upgrade one host, check it, then
the other.
<!-- --8<-- [end:upgrade] -->

<!-- --8<-- [start:troubleshoot] -->
Use this page when `port49d` or `port49-broker` won't start. Start with the first section: it finds the cause in one run. Every command here
runs on the Docker host, in the Compose folder.

## Find the cause

1. Read the container's log. The last error names the file, setting or key that is wrong:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose logs port49d
    docker compose logs port49-broker
    ```
2. To see every problem at once, run [`check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-check-config). It lists every refusal in one run, needs no etcd and doesn't touch the running containers:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose run --rm --no-deps port49d check-config
    docker compose run --rm --no-deps port49-broker check-config
    ```
3. Fix the cause. You don't need to restart the container: `restart: unless-stopped` has no limit, so a failed start is tried
   again, with a delay that grows to a minute, until you fix the cause or run `docker compose stop`. So `docker compose ps`
   shows a restarting container, and the log repeats the line.

A `port49d` whose etcd is down at boot comes back on its own when etcd does.

Find your line below. Each case gives the message, what it means and what to do.

## A secret file is missing or unreadable

In `docker compose logs port49d`, one of:

```text title="What the log says"
config: encryption.current.secret_ref (id "c1") file:/etc/port49/secrets/encryption.key: open ...: permission denied
config: keys.k version 1 secret_ref file:/run/port49/keys/tacacs_v1: ...
```

port49d can't open the file it names.

1. Write the file as the volume table in [step 3 of the install](https://blanketfish.github.io/port49/latest/install/containers/#3-make-the-secrets) says.
2. Run `docker compose up -d`. `setup` installs a key that is absent, and refuses one that differs. It never rewrites one.

## A key file is missing after a restart

```text title="What the log says"
lstat ...: no such file
```

Put the file back under `local/keys/` and run `docker compose up -d` (`setup` installs a key that is absent), or take the policy line that names it out.

## A directory above a key file can be written by others

```text title="What the log says"
...is mode drwxrwxr-x, writable by others than its owner; whoever can write it decides who gets access - chmod go-w it ...
```

port49d refuses a key file when someone else could swap it. Fix the mode the line names in the volume:

```sh title="On the port49d server, in the Compose folder"
docker run --rm -v <volume>:/v alpine:3.22 chmod go-w /v/<dir>
```

## A key file is readable by a group the service isn't in

```text title="What the log says"
...is group-readable by gid N, which this process is not in (gid M); ...
```

The container's group is 65532. Run `chgrp 65532` on the file in the volume. Run `chmod 0600` only if the container's user owns the file: on a `root:65532` file it makes the key unreadable.

## A secret file has an access-list entry for someone else

```text title="What the log says"
...carries the ACL entry user:N:r--, a user that is neither this process's (uid M) nor root; it could read the secret too - remove it with setfacl -x u:N on the file (setfacl -b clears every extended entry)
```

The file is in a volume, and the images have no `setfacl`. Run the `setfacl` the line prints as root on the host, on the file under the volume's directory (`docker volume inspect -f '{{.Mountpoint}}' <volume>` prints it), or run `setfacl -b` on it. port49d reads the ACL, not the mode's group bits (they are the ACL mask).

## etcd is too old

```text title="What the log says"
etcd at <url> is version <v>, below the floor port49 needs (3.4.24, 3.5.8 or 3.6): ...
```

Upgrade the etcd member that the line names.

## etcd can't be reached at boot

```text title="What the log says"
a store refusal after start_timeout (30 s unless you set it), then the container restarts
```

Nothing to fix in port49. It tries again. Start etcd.

## The broker refuses its issuing CA

All three lines are in `docker compose logs port49-broker`.

```text title="What the log says"
issuance: this broker's issuing CA (...) is not the one the store records (...)
```

This broker holds a different CA than the store records. Copy `issuing-ca.pem` and `issuing-ca.key` from a broker that holds the right one.

```text title="What the log says"
issuance: the store's issuing CA record kept changing under this start; start again
```

Two brokers wrote the record at once. Start it again.

```text title="What the log says"
issuance: this broker's issuing CA (...) is behind a promotion: the store records ..., promoted from it by <broker> at <time>. Copy issuing-ca.pem, issuing-ca.key and issuing-ca-previous.pem from that broker into broker.state_dir, then start
```

This broker missed a CA rotation. Copy the three files from the broker the line names into its `broker-state` volume, owned by the broker's user and mode 0600, then start it. Never run `init-issuer` or `forget-issuer` for this. [Rotate the issuing CA](https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/) has the steps.

## The broker can't write its state directory

```text title="What the log says"
broker.state_dir /var/lib/port49-broker cannot be written by this process (uid 65532): permission denied; the broker keeps its revocations and its certificate authority key there and cannot run without writing them: as root, run chown 65532:65532 /var/lib/port49-broker and chmod 0700 /var/lib/port49-broker
```

A volume you made by hand is owned by root. A `:ro` mount says `read-only file system` instead: mount it read-write. Fix the owner:

```sh title="On the broker server, in the Compose folder"
docker run --rm -v <volume>:/s alpine:3.22 sh -c 'chown 65532:65532 /s && chmod 0700 /s'
```

## store-roles refuses and prints no commands

[`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) exits 1 with an error and no commands in three cases. Fix the one the error names:

1. The two components share a certificate name. etcd names each login after the certificate's common name, so the broker and `port49d` need different ones. Issue the broker a client certificate with the common name `port49-broker`, and `port49d` one with `port49d`.
2. Their configs name different prefixes. Set the same etcd `prefix` in `port49d.yaml` and `port49-broker.yaml`.
3. A name holds a character that is unsafe in a shell. Rename it, using letters, digits, `-`, `_` and `.`.

## setup stops and names a key file

```text title="What the log says"
keys are never replaced in place
```

Read it with `docker compose logs setup`. The file in `local/` differs from the one in the volume. Restore the original, or add a new version file.

## The revocations or the issuing CA are gone after an upgrade

The broker ran on an anonymous volume, which `--scale` or `deploy.replicas` creates and a recreate discards. `docker compose config` shows no named volume on the broker.

Run one service and one named volume per broker, and restore from backup ([Restore from a backup](https://blanketfish.github.io/port49/latest/operate/servers/restore/)).

## More

- [Install overview](https://blanketfish.github.io/port49/latest/install/)
<!-- --8<-- [end:troubleshoot] -->
