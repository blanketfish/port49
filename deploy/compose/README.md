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
This page installs port49 with Docker Compose on one Docker host. At the end `port49d` (the TACACS+ server), `port49-broker`
(the program that signs people in) and a three-member etcd run, and the two port49 programs report healthy. Have your
[certificates ready](https://blanketfish.github.io/port49/latest/install/#the-certificates) first.

Before you start, read [Before you start](https://blanketfish.github.io/port49/latest/install/). It lists the server, the
certificates and the choices you need. A one-machine trial with throwaway certificates is a different page: [Try it](https://blanketfish.github.io/port49/latest/start/try-it/).

The steps are the same, in the same order, as in the [systemd](https://blanketfish.github.io/port49/latest/install/systemd/)
and [Helm](https://blanketfish.github.io/port49/latest/install/helm/) guides. Run every command on the Docker host, in
`deploy/compose/`, unless a step says otherwise.

!!! warning "Docker API access is root-equivalent"
    `docker run` with a volume reads every file in it. Guard the Docker socket as you would the host.

## 1. Get the software

You build the images from the source you check out, so there is no downloaded file to verify.

1. Get a copy of the repository, check out the release you install, and open `deploy/compose/`:

    ```sh title="On the port49d server"
    git clone https://github.com/blanketfish/port49.git && cd port49
    git checkout v<version>
    cd deploy/compose
    ```
2. Build the images:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose build
    ```

To check, list the images:

```sh title="On the port49d server, in the Compose folder"
docker image ls --filter 'reference=port49*:dev'
```

**You should see:** `port49-setup:dev` and `port49:dev`.

## 2. Set up etcd

etcd is the database port49 keeps its records in: revocations, people's second factors and open sessions. The Compose stack runs
its own three-member etcd with client-certificate login, so there is nothing to install here. You supply its certificates in step 3.

!!! info "etcd's disk"
    etcd waits for the disk to confirm each write. That wait (etcd calls it WAL fsync p99) must stay under 10 ms. Use
    datacenter NVMe or a cloud SSD volume. A slow disk makes logins fail in bursts. See
    [Requirements](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd-disk).

## 3. Make the secrets

Every secret is a file. No secret is in any container's environment, so `docker inspect` shows none. You put the files under
`PORT49_COMPOSE_LOCAL` (`local/` in `deploy/compose/` unless you set it). Here is each file, what it is for, and where it comes from:

| File under `local/` | What it is for | Where it comes from |
|---|---|---|
| `etcd/ca.pem` | etcd's CA, so everything trusts etcd | your CA |
| `etcd/etcd-1.pem`, `etcd-1-key.pem`, and the same for `etcd-2` and `etcd-3` | each etcd member's certificate and key | etcd's CA, with the member's name (`etcd-1`, `etcd-2`, `etcd-3`) as a `DNS:` entry |
| `etcd/port49d.pem` and `port49d-key.pem` | `port49d`'s login to etcd | etcd's CA, common name `port49d` |
| `etcd/port49-broker.pem` and `port49-broker-key.pem` | the broker's login to etcd | etcd's CA, common name `port49-broker` |
| `etcd/root.pem` and `root-key.pem` | etcd's root login, used once to apply roles | etcd's CA, common name `root` |
| `broker/broker.pem` and `broker-key.pem` | the broker's TLS certificate, which people's computers check | a CA your people's computers trust, with the name or address people type (`DNS:` or `IP:`) |
| `broker/client-ca.pem` | the CA that issued your people's certificates. Skip it if nobody signs in with a certificate (step 4 says how to choose). | your client CA |
| `keys/tacacs_v1` | the TACACS+ key: the shared secret that encrypts traffic between a device and `port49d`. You type it into each device. | `port49d key device`, below |
| `secrets/encryption.key` and `secrets/broker-encryption.key` | the sealing key: 32 bytes that encrypt what port49 stores in etcd. Both files hold the same bytes. | `port49d key sealing`, below |

With a second broker, give both one name (DNS with both addresses, or a TCP load balancer in front). Put that name in both brokers' TLS certificates, in [`broker:`](https://blanketfish.github.io/port49/latest/reference/config/client/#broker) of every client config, and in the provider's logout URL. Any broker serves any person, because their sessions and logouts are in etcd. The stack has one broker; step 7 says how to add a second.

`setup` copies each component's files into a volume of its own, so no volume holds both etcd identities. A key is placed once and
never replaced.

1. Put the certificates and keys of the first six rows in place, and `broker/client-ca.pem` if people sign in with certificates.
2. Run these with the setup image. [`port49d key sealing`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-sealing) makes the two sealing keys, and [`port49d key device`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-device) makes the device key.
   `tacacs_v1` is the name the example policy's `secret_ref` points at. A group of devices can share one. Give each version a new name and never overwrite one in use:

    ```sh title="On the port49d server, in the Compose folder"
    docker run --rm -v "$PWD/local/secrets:/s" --entrypoint port49d port49-setup:dev \
      key sealing --dir /s --daemon-user "$(id -u)" --broker-user "$(id -u)"

    docker run --rm -v "$PWD/local/keys:/k" --entrypoint port49d port49-setup:dev \
      key device tacacs_v1 --dir /k --device-owner "$(id -u)" --device-group "$(id -g)"
    ```

    Both files are yours, so you can read them. `setup` gives them to the right owner inside the volumes. Ignore the lines these commands print about copying to another host and about `/k/tacacs_v1`: the path in the policy is `/run/port49/keys/tacacs_v1`.

3. Keep a copy of `local/secrets/encryption.key` offline now, for example on a USB stick in a safe, before you go on. If every copy is lost, the second factors people enrolled and every other record port49 stores in etcd, backups included, can't be opened again. Never keep the copy beside the etcd snapshots: whoever reads both can open the records.
4. Read the key that you type into each device. Every device in the group gets the same one.

    !!! warning "The key shows on your screen"
        Do this where nobody can see the screen, and clear the terminal afterwards.

    Then run:

    ```sh title="On the port49d server, in the Compose folder"
    cat local/keys/tacacs_v1
    ```

To check, list the files:

```sh title="On the port49d server, in the Compose folder"
ls -l local/keys local/secrets
```

**You should see:** the TACACS+ key and both sealing keys.

??? info "Where each file ends up"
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

## 4. Write the config

The config files tell `port49d` and the broker where etcd is, which devices exist and what people may do.

1. Edit `config/policy.yaml`. The example policy is a starting point. You write your own in a later Install step. Now change the network in its [`key_groups`](https://blanketfish.github.io/port49/latest/reference/config/policy/#key_groups-match-cidr) from the trial's `172.30.49.0/24` to the networks your devices connect from. A device outside every `key_groups` network is refused.
2. Leave `config/inventory.yaml` as it is: `devices: []`, an empty list. Don't list a device yet. A device goes in at the step of its own
   [device page](https://blanketfish.github.io/port49/latest/install/device/), so that `port49d` doesn't answer it while you paste its configuration
   ([why](https://blanketfish.github.io/port49/latest/install/devices/#set-up-later)). Both programs start with the empty list. `check-config` and the start print a warning that it lists no devices, and port49d's log says `0 devices admitted`. That is right until the first device page. If your devices are in NetBox or Nautobot, leave the list empty too: [From NetBox or Nautobot](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/) says when to switch.
3. In `config/port49d.yaml`, set [`decision_log.local_usernames`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#decision_log-local_usernames) to the name of your devices' break-glass account. That is the local account that works when port49 can't answer. Then its logins are readable in the
   [decision log](https://blanketfish.github.io/port49/latest/reference/decision-log/#usernames-port49d-doesnt-know):

    ```yaml title="config/port49d.yaml"
    decision_log: {local_usernames: [breakglass]}
    ```
4. Choose how people sign in, as the next part says.

### How people sign in

Pick the way your people sign in, and set it up in `config/port49-broker.yaml` now: a broker with the wrong choice won't start, and step 7
needs it. The provider's own side is on the page for each choice.

**Client certificates only.** Keep the `x509` line, which trusts `broker/client-ca.pem` from step 3, and replace the example's `certificate_status` (it sets `disabled`, which a deployment must not) with `ocsp:` or `crls:`. If your CA has no OCSP responder, use `crls:` before the first sign-in. To keep a list as a file, put it in `local/broker/` as `<name>.crl`: `setup` copies it into the broker's folder, and the config names it `file: /etc/port49/broker/<name>.crl` with `issuer_file: /etc/port49/broker/client-ca.pem`. See [Client certificates](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/).

**OIDC only.** In `config/port49-broker.yaml`:

1. Replace the whole `humans:` list with the one below. The `x509` line goes with it.
2. Add `issuance: {}`.
3. Delete the `certificate_status` line, which only certificates use.
4. Keep the `per_login_mfa:` lines.

You don't need `client-ca.pem`. The [OIDC page](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/) has the provider's side. `check-config` doesn't ask the provider, so it passes with a wrong `issuer`: the first sign-in tests it.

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

The keys:

- [`issuer`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-issuer): your provider's issuer address
- [`client_id`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-client_id): a name you will register at the provider
- [`principal_claim`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_claim): the token claim that names the person. Its value must be `name@domain`, with the domain in `principal_domains`, and with `email` the provider must send `email_verified: true`. Keycloak's `preferred_username` is a bare name by default, and port49 refuses it. For Microsoft Entra ID, use `preferred_username` ([why](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/#set-it-up)).
- [`principal_domains`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_domains): the domains whose people may sign in

**Directory password only.** In `config/port49-broker.yaml`:

1. Replace the whole `humans:` list with the one below.
2. Add [`issuance: {}`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-issuance-certificate_lifetime).
3. Delete the `certificate_status` line.
4. Add the `broker.directory` block from [Groups from your directory](https://blanketfish.github.io/port49/latest/install/sign-in/groups/).
5. The directory supplies usernames, so delete `username:` from every subject in `policy.yaml`.

You don't need `client-ca.pem` either. See [Directory password](https://blanketfish.github.io/port49/latest/install/sign-in/directory-password/).

```yaml title="config/port49-broker.yaml"
broker:
  identity:
    humans:
      - type: directory_password
        second_factor: totp
        principal_domains: ["example.com"]
    issuance: {}
```

**More than one.** Keep one entry for each way under `humans:`. While the `x509` entry stays, so do `client-ca.pem` and `certificate_status`.

!!! warning "Turn on the check for revoked certificates"
    The example sets `certificate_status: {disabled: true}`, which is for the trial only: with it, port49 accepts a certificate that your CA
    has revoked. If anyone signs in with a certificate, replace it with `ocsp:` or `crls:`, as under "Client certificates only" above.

To check, run [`check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-check-config) in step 6.

## 5. Give port49 its etcd roles

etcd decides who may read and write what with roles. port49 needs two: one for the broker, and a narrower one for `port49d` that
cannot lift a revocation. The Compose stack applies them for you.

`etcd-init` applies [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles)' output once, as etcd's root, and turns on etcd authentication. `setup` makes that output from your
two configs. Both run in step 6, and a later `up` changes nothing. There is nothing to run now. If `setup` stops with an error about roles, see [`store-roles` refuses](https://blanketfish.github.io/port49/latest/fix/wont-start-containers/#store-roles-refuses-and-prints-no-commands).

## 6. Start port49

Starting runs `setup`, brings up etcd, applies the roles and starts `port49d` and the broker. Check the configs first, so a mistake
shows up before a restart loop.

!!! warning "A published port may change the device's source address"
    For a device on another host, `port49d` sees the device's own address. For a device on another Docker network on the same
    host, `port49d` sees the Compose gateway's address (`172.30.49.1` by default) and refuses the login as `device_mismatch`. We
    haven't tested a connection that docker-proxy itself relays.

!!! warning "Docker's published ports pass by many host firewalls"
    Docker adds its own rules, so a port it publishes can be open to the network when the host's firewall (`ufw`, `firewalld`) says it is closed.
    Publish on one address, as step 1 does, and limit who may reach the ports in Docker's `DOCKER-USER` chain. We haven't tested this.

!!! warning "The shipped healthcheck probes with `--ready`"
    That is right for `docker compose`. Docker Swarm restarts a container that turns unhealthy, so adapt
    both `healthcheck` blocks first. See
    [Health checks](https://blanketfish.github.io/port49/latest/reference/health-checks/).

1. Say which address people and devices reach port49 on. The stack publishes TACACS+ and the broker on `127.0.0.1` unless you say
   otherwise, and then no device and no other computer can reach them. Put the Docker host's address into the file `.env`, beside `compose.yaml`. `docker compose` reads it by itself:

    ```env title=".env"
    PORT49_TACACS_PUBLISH=192.0.2.10:49
    PORT49_BROKER_PUBLISH=192.0.2.10:8443
    ```

    Use your host's address, not `192.0.2.10`. The metrics ports `9049` and `9050` stay on `127.0.0.1`: [monitoring](https://blanketfish.github.io/port49/latest/install/monitoring/) says how to open them. The broker's TLS certificate must name what people type to reach it: an `IP:` entry for an address, a `DNS:` entry for a name ([the certificates](https://blanketfish.github.io/port49/latest/install/#the-certificates)). A device or a person who types an address the certificate lacks is refused.
2. Copy the files into the volumes and check both configs ([`port49d check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-check-config), [`port49-broker check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-check-config)). The check reads no secret and does not wait for etcd. What it checks is in the
   [configuration reference](https://blanketfish.github.io/port49/latest/reference/config/port49d/#checking-a-config-before-a-restart):

    ```sh title="On the port49d server, in the Compose folder"
    docker compose run --rm setup
    docker compose run --rm --no-deps port49d check-config
    docker compose run --rm --no-deps port49-broker check-config
    ```

    **You should see:** `0 refusals` on the last line of each, and a warning above it that the inventory lists no devices (step 4).

    If a refusal names `client-ca.pem` and says `no such file`, the `x509` line is still in the broker config but the file is missing. Put the CA file in place, or delete the `x509` and `certificate_status` lines if nobody signs in with a certificate (step 4).
3. Start everything:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose up -d
    ```
4. Check that it is ready:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose ps
    curl 127.0.0.1:9049/readyz
    curl 127.0.0.1:9050/readyz
    docker compose logs port49d | grep 'at or above the floor'
    ```

**You should see:** `port49d` and `port49-broker` `healthy`, both `/readyz` calls answering `200` `serving`, and a `port49d` line that names all
three etcd members and says each is at or above the floor. `running` alone says only that the process started. If you chose OIDC or directory password, the broker's log also says its
issuing CA is missing. That is right until step 7.

If a container does not start, see [Fix: port49 won't start with containers](https://blanketfish.github.io/port49/latest/fix/wont-start-containers/).

## 7. Make the issuing CA

The issuing CA is a certificate authority inside the broker. It signs the short-lived certificates people get when they sign
in. Do this if you added `issuance: {}` in step 4, as OIDC and directory password need. With client certificates only, skip it.

!!! warning "Don't make a second CA"
    If the CA was lost later on, don't run `init-issuer` again. Restore `issuing-ca.pem` and `issuing-ca.key` from
    another broker or a backup: certificates from the old CA don't work with a new one. Don't run
    [`port49-broker forget-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-forget-issuer) either: it removes the store's record of the CA, and every certificate issued
    under it stops working.

1. Make the CA with [`port49-broker init-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-issuer):

    ```sh title="On the broker server, in the Compose folder"
    docker compose exec port49-broker port49-broker init-issuer
    ```
2. Restart the broker, so that it loads the CA:

    ```sh title="On the broker server, in the Compose folder"
    docker compose restart port49-broker
    ```
3. The stack has one broker, so skip this. If you add a second broker service on the same etcd, it must hold the same CA, or it refuses to start. Copy both files into its volume (here `port49_broker2-state`; use your own name), then start it:

    ```sh title="On the broker server, in the Compose folder"
    docker run --rm -v port49_broker-state:/a -v port49_broker2-state:/b alpine:3.22 sh -c \
      'install -o 65532 -g 65532 -m 0600 /a/issuing-ca.key /b/ && install -o 65532 -g 65532 -m 0644 /a/issuing-ca.pem /b/'
    ```

To check, read the broker's log:

```sh title="On the broker server, in the Compose folder"
docker compose logs port49-broker
```

**You should see:** an `issuing as ... (sha256:...)` line, with the same fingerprint on every broker.

## 8. Create the enrollment store

The enrollment store holds each person's second factor (their authenticator) for directory password sign-in. Do this only for
directory password sign-in. Skip it otherwise.

!!! warning "Run this once, by hand. Never in the service's `command:` or `entrypoint:`."
    1. It refuses when a store already exists, so every start after the first would fail.
    2. A lost store would be hidden. A service that creates the store would make an empty one, and every
       enrolled person would lose their authenticator. Without it, the broker says `enrollment_store_lost`
       and you restore with `port49 directory import`.

1. Run [`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-enrollments) once, by hand:

    ```sh title="On the broker server, in the Compose folder"
    docker compose run --rm port49-broker init-enrollments
    ```

**You should see:** `created the enrollment store; password sign-in is on`. A running broker finds the store within 30 seconds. Until then its sign-ins answer `enrollment_store_lost`.

## What next

port49d and the broker run. Do these in order:

1. Finish how people sign in, with the provider's or directory's side: [OIDC](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/), [client certificates](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/) or [directory password](https://blanketfish.github.io/port49/latest/install/sign-in/directory-password/).
2. [Set up your own client](https://blanketfish.github.io/port49/latest/install/your-client/), and sign in once.
3. [Tell port49 about your devices](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/) from NetBox or Nautobot, or from a file.
4. [Write your first policy](https://blanketfish.github.io/port49/latest/install/first-policy/).
5. [Set up a device](https://blanketfish.github.io/port49/latest/install/device/).
6. [Set up admin access](https://blanketfish.github.io/port49/latest/install/admin-access/).
7. [Turn on backups](https://blanketfish.github.io/port49/latest/install/backups/), then [monitoring](https://blanketfish.github.io/port49/latest/install/monitoring/).

Optional: [TACACS+ over TLS](https://blanketfish.github.io/port49/latest/install/tls/), [several regions](https://blanketfish.github.io/port49/latest/install/several-regions/), and where each secret lives, and why Compose's own `secrets:` is not used for TACACS+ keys ([Secrets](https://blanketfish.github.io/port49/latest/install/secret-managers/)).
<!-- --8<-- [end:install] -->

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
