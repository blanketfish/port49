# port49 on etcd, as containers

The stack is `port49d`, `port49-broker` and a three-member etcd with client-certificate auth, run with
Docker Compose.

<!-- --8<-- [start:trial] -->
You need Docker with Compose, Go 1.26 or later, and git. We ran this on Linux. The trial makes its own certificates. They
protect nothing real and end after 24 hours, so never use this setup for production.

Run the commands on **your computer**.

## 1. Start it

The third command adds a pretend switch, `sw1`, to port49's list of devices:

```sh title="On your computer"
git clone https://github.com/blanketfish/port49.git && cd port49
go run ./tests/compose/cmd/compose-pki      # makes the certificates and keys, in deploy/compose/local/
echo 'devices: [{name: sw1, platform: arista_eos, addresses: [172.30.49.200]}]' > deploy/compose/config/inventory.yaml
go build -o port49 ./cmd/port49             # builds the client
docker compose -f deploy/compose/compose.yaml up -d --build
```

Wait half a minute, then check:

```sh title="On your computer"
docker compose -f deploy/compose/compose.yaml ps
curl 127.0.0.1:9049/readyz
```

**You should see** `port49d` and `port49-broker` as `healthy`, and `serving`. Everything listens on `127.0.0.1` only.

## 2. Sign in and get a password

You sign in as a test user, `alice@example.com`. Stay in the same folder and run
[`port49 login`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-login),
[`port49 identity`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-identity) and
[`port49 token`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-token):

```sh title="On your computer"
./port49 login --broker https://127.0.0.1:8443 \
  --cert deploy/compose/local/broker/client.pem --key deploy/compose/local/broker/client-key.pem \
  --broker-ca deploy/compose/local/broker/broker-ca.pem
./port49 identity
./port49 token sw1
```

**You should see** three things:

- `Signed in as <you> until <time> (<hours>)`
- who port49 thinks you are: `user:alice@example.com`, with the role `network_admin` on `all_devices`
- a one-time password for `sw1`. A real switch would send it to port49 to check. With a real one,
  [`port49 ssh`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-ssh) types it for you.

## 3. Remove it

Sign out with [`port49 logout`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-logout), remove the containers and their
data, and put the device list back:

```sh title="On your computer"
./port49 logout
docker compose -f deploy/compose/compose.yaml down -v
git checkout deploy/compose/config/inventory.yaml
```
<!-- --8<-- [end:trial] -->

<!-- --8<-- [start:install] -->
Run port49d (the TACACS+ server), the broker (the program that signs people in) and a three-member etcd on one Docker host.
**This runs on one machine.** If you need logins to keep working when a server fails, use systemd or Helm.

You need everything on [Before you start](https://blanketfish.github.io/port49/latest/install/), above all [the certificates](https://blanketfish.github.io/port49/latest/install/#the-certificates). To try port49 with
throwaway certificates, use [Try it on your laptop](https://blanketfish.github.io/port49/latest/start/try-it/) instead.

Run every command on the Docker host, in `deploy/compose/`.

## 1. Get the software

You build the images from the release's source.

1. On **the port49d server**, get the release:

    ```sh title="On the port49d server"
    git clone https://github.com/blanketfish/port49.git && cd port49
    git checkout v<version>
    ```
2. Check that port49's release workflow built the release from the source you have. This needs the `gh` CLI, logged in to GitHub:

    ```sh title="On the port49d server"
    gh attestation verify oci://ghcr.io/blanketfish/port49:<version> --repo blanketfish/port49 \
      --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref refs/tags/v<version> \
      --source-digest "$(git rev-parse HEAD)"
    ```

    **You should see:** `Verification succeeded`.
3. Build the images:

    ```sh title="On the port49d server"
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

etcd needs [a fast disk](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd-disk): on a slow one, logins fail in bursts. The
stack publishes no port of etcd, and the metrics ports answer on this host only. [Leave both closed](https://blanketfish.github.io/port49/latest/reference/threat-model/#your-part).

## 3. Make the secrets

Every secret is a file under `local/`, which git ignores. Step 6 copies each into the containers that need it.

Ansible, Puppet and other tools can put the same files in `local/`, and so can a
[secret manager](https://blanketfish.github.io/port49/latest/install/secret-managers/). Step 6 sets the
[owner and mode port49 asks for](https://blanketfish.github.io/port49/latest/install/secret-managers/#the-secret-file-rule).

1. Copy the certificates and keys from your CA to a folder that only you can read, here `~/port49-pki`. Then, in **the Compose folder**, put them in place:

    ```sh title="On the port49d server, in the Compose folder"
    mkdir -m 0700 -p local local/etcd local/broker local/secrets local/keys
    cp ~/port49-pki/etcd-ca.pem local/etcd/ca.pem
    for name in etcd-1 etcd-2 etcd-3 port49d port49-broker root; do
      cp ~/port49-pki/$name.pem ~/port49-pki/$name-key.pem local/etcd/
    done
    cp ~/port49-pki/broker.pem ~/port49-pki/broker-key.pem local/broker/
    ```

    If people sign in with a certificate, copy `client-ca.pem` to `local/broker/` too.

    !!! warning "First copy the CAs' keys to offline storage"
        Did you make the certificates on this host? Then copy `etcd-ca-key.pem`, `broker-ca-key.pem` and `root-key.pem` to storage that is offline, such as an
        encrypted USB stick. You need them to renew certificates.

    Then delete the keys you brought here. Those in `local/` stay: the stack reads them at every start.

    ```sh title="On the port49d server"
    (cd ~/port49-pki && shred -u etcd-[123]-key.pem port49d-key.pem port49-broker-key.pem root-key.pem broker-key.pem)
    ```

    Is there an `etcd-ca-key.pem` or a `broker-ca-key.pem` in that folder? Delete it in the same way, once you have read your offline copy back.
2. Make the encryption key with [`port49d key encryption`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-encryption). It encrypts what port49
   keeps in etcd. The command writes one copy for port49d and one for the broker:

    ```sh title="On the port49d server, in the Compose folder"
    docker run --rm -v "$PWD/local/secrets:/s" --entrypoint port49d port49-setup:dev \
      key encryption --dir /s --port49d-user "$(id -u)" --broker-user "$(id -u)"
    ```

    !!! warning "Copy `local/secrets/encryption.key` to offline storage now"
        Without this key nobody can read port49's records, or any backup of them. Never keep it beside the backups: whoever has both
        can read everything.
3. Make the TACACS+ key, the shared secret between your devices and port49d, with
   [`port49d key device`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-device). A group of devices can share one. `tacacs_v1` is the name in
   the starting policy:

    ```sh title="On the port49d server, in the Compose folder"
    docker run --rm -v "$PWD/local/keys:/k" --entrypoint port49d port49-setup:dev \
      key device tacacs_v1 --dir /k --owner "$(id -u)" --group "$(id -g)"
    ```

    You type this key into each device later. `cat local/keys/tacacs_v1` shows it: do that where nobody else sees your screen.

Both commands also print advice for a systemd install. Ignore it: here the policy names the file `/etc/port49/keys/tacacs_v1`.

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
4. In **the Compose folder**, open `config/port49d.yaml` and add the name of your devices' local emergency account, so that you can find its logins in port49's log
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

**Client certificates.** Write this in place of `{disabled: true}` if your CA runs an OCSP responder, a service that says whether a certificate was revoked. Many don't, AD CS
and step-ca among them. Then use `crls:`, or every sign-in is refused ([how](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/)).

```yaml title="config/port49-broker.yaml"
broker:
  certificate_status: {ocsp: {use_aia: true}}
```

!!! warning "Never set `certificate_status` to `disabled` outside a trial"
    With it, a certificate that your CA revoked still signs in.

!!! tip "Highly recommended with OIDC or a directory password: require a YubiKey touch"
    Write `issuance: {require_hardware_key_touch: true}` in place of `issuance: {}` below. A stolen password or laptop alone then can't create a
    certificate. Everyone needs a YubiKey first ([how it works](https://blanketfish.github.io/port49/latest/install/sign-in/security-key/)).

**OIDC.** Replace the whole `humans:` list with this one, add `issuance: {}`, and delete the `certificate_status` line.

```yaml title="config/port49-broker.yaml"
broker:
  identity:
    humans:
      - type: oidc
        issuer: https://idp.example.com/realms/corp
        client_id: port49
        principal_claim: email
        scopes: [email]
        principal_domains: ["example.com"]
    issuance: {}
```

- [`issuer`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-issuer): your provider's address
- [`client_id`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-client_id): the name you will register port49 under
- [`principal_claim`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_claim): `email` for Keycloak. For Entra ID
  and Okta, `preferred_username` with `scopes: [profile]`. Entra ID also needs a setting of its own ([both, untested](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/#set-it-up)).
- [`principal_domains`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_domains): the domains whose people may sign in

**Directory password.** Replace the whole `humans:` list with this one, add `issuance: {}`, and delete the `certificate_status` line. Add the `directory:` block from [Groups from your directory](https://blanketfish.github.io/port49/latest/install/sign-in/groups/). In `policy.yaml`, delete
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

**More than one.** Put one entry for each way under `humans:`. While the `certificate` entry stays, keep `certificate_status` and `client-ca.pem`.

## 5. Give port49 its etcd roles

etcd's roles limit what each program may do. A stolen port49d certificate, for example, can't undo a revocation. The stack does this for
you: in step 6 it runs [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) and turns on etcd's login check.

If `setup` stops with an error about roles, see
[`store-roles` refuses](https://blanketfish.github.io/port49/latest/troubleshoot/wont-start-containers/#store-roles-refuses-and-prints-no-commands).

## 6. Start port49

1. In **the Compose folder**, copy the files into the containers' volumes, and check both configs with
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

If one doesn't start, see [port49 won't start](https://blanketfish.github.io/port49/latest/troubleshoot/wont-start-containers/).

A device on another Docker network of this same host can't log in: port49d sees Docker's address instead of the device's.

port49d, port49-broker and port49-inventory keep at most ten log files of 100 MB each. `docker compose up -d` applies this to existing containers too: it makes them again. The entry replaces a log driver that you set for them in Docker. To keep yours, change the `x-logging` block at the top of `compose.yaml` and the `logging` entry in `compose.inventory.yaml`.

## 7. Make the issuing CA

Only for OIDC and a directory password. The broker signs a short-lived certificate for each person who signs in, with a CA of its own.

!!! warning "Run `init-issuing-ca` once"
    A second CA doesn't work with certificates from the first. If the CA is ever lost, restore it from a backup, unless it leaked: then make a new one.

1. In **the Compose folder**, make the CA with [`port49-broker init-issuing-ca`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-issuing-ca), and restart the broker to load it:

    ```sh title="On the broker server, in the Compose folder"
    docker compose exec port49-broker port49-broker init-issuing-ca
    docker compose restart port49-broker
    ```

    Wait a few seconds, then check:

    ```sh title="On the broker server, in the Compose folder"
    docker compose logs port49-broker | grep 'issuing as'
    ```

**You should see:** a line `issuing as ... (sha256:...)`.

## 8. Create the enrollment store

Only for a directory password. It holds each person's authenticator.

!!! warning "Run this once, by hand, never from the service's `command:`"
    If the store were ever lost, a service that makes a new one would hide it, and everyone would lose their authenticator.

1. In **the Compose folder**, run [`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-enrollments):

    ```sh title="On the broker server, in the Compose folder"
    docker compose run --rm port49-broker init-enrollments
    ```

**You should see:** `created the enrollment store; password sign-in is on`. The broker finds the store within 30 seconds.

## What next

**Next:** [Choose how people sign in](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/) has the provider's side of the choice you made in step 4.

When you need it: [more servers](https://blanketfish.github.io/port49/latest/install/scaling/), [TACACS+ over TLS](https://blanketfish.github.io/port49/latest/install/tls/),
[several regions](https://blanketfish.github.io/port49/latest/install/several-regions/), [secrets in a secrets manager](https://blanketfish.github.io/port49/latest/install/secret-managers/).
<!-- --8<-- [end:install] -->

## Where each file ends up

`setup` copies each component's files into a volume of its own, so no volume holds both etcd identities. It never replaces an encryption key or a TACACS+ key.

| Volume | Holds | Mounted in |
|---|---|---|
| `port49d-etc` | `port49d.yaml`, policy, inventory, etcd CA, port49d's etcd certificate and key, `secrets/encryption.key` | port49d, read-only |
| `port49d-keys` | the TACACS+ keys, one file per version; the directory `root:65532` 0750, each file `root:65532` 0440 | port49d, read-only at `/etc/port49/keys` |
| `broker-etc` | `port49-broker.yaml`, policy, inventory, etcd CA, the broker's etcd and TLS files, `secrets/broker-encryption.key` | port49-broker, read-only |
| `etcd-pki` | the CA and the three members' certificates and keys | etcd-1..3, read-only |
| `etcd-root` | etcd's root certificate and key, and `store-roles`' output | etcd-init only |
| `etcd-N-data` | each member's data | that member |
| `broker-state` | `broker.state_dir` | port49-broker |
| `port49d-spool` | the accounting spool | port49d |

With `port49-inventory` there are three more: `inventory-etc` (its config, certificate, token and signing key), `inventory-state` and
`broker-inventory` (the broker's copy of the devices). port49d keeps its copy in `port49d-spool`.

<!-- --8<-- [start:upgrade] -->
Upgrade port49 where it runs in containers.

!!! warning "port49d doesn't answer for about ten seconds while it restarts"
    Devices then use their next TACACS+ server, or their local account. Upgrade one server at a time, and have the [break-glass](https://blanketfish.github.io/port49/latest/troubleshoot/break-glass/) password at hand.

Read the [release notes](https://github.com/blanketfish/port49/releases) of every version you skip. They say whether you must change a role, a setting or a key
([how versions work](https://blanketfish.github.io/port49/latest/reference/versions/)).

Run the commands in **the Compose folder**.

## 1. Check out the release

Use a release, never a branch, which can hold unreleased code:

```sh title="On the port49d server, in the Compose folder"
git fetch --tags
git checkout v<version>
```

If git says that it would overwrite your edits, check out this way. Your files in `config/` stay as they are, and git merges your edits of `compose.yaml` into
the new one:

```sh title="On the port49d server, in the Compose folder"
cp -a config config.mine
git checkout -- config && git checkout -m v<version>
cp -a config.mine/. config/ && rm -r config.mine
git diff --check
```

**You should see:** nothing from the last command. If it says `leftover conflict marker`, you and the release changed the same lines of `compose.yaml`. Open the file, keep what
you need of both versions, and delete the lines with `<<<<<<<`, `=======` and `>>>>>>>`. Then run `git reset -q`.

Check that port49's release workflow built the release from the source you have. This needs the `gh` CLI, logged in to GitHub:

```sh title="On the port49d server, in the Compose folder"
gh attestation verify oci://ghcr.io/blanketfish/port49:<version> --repo blanketfish/port49 \
  --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref refs/tags/v<version> \
  --source-digest "$(git rev-parse HEAD)"
```

**You should see:** `Verification succeeded`.

## 2. Take a snapshot

[Save etcd](https://blanketfish.github.io/port49/latest/install/backups/). Then save your config, which holds no secrets:

```sh title="On the port49d server, in the Compose folder"
cp -a config config.before-upgrade
cp -a .env .env.before-upgrade        # if you have one
```

## 3. Apply the etcd roles when the release notes say so

Do this before the containers restart: a new port49d can refuse to start for a grant the old roles lack. The stack applies the roles only once, at the
install.

The first two commands build the new version and print its roles with
[`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles). The third applies them as etcd's root. `already exists` errors are normal.

```sh title="On the port49d server, in the Compose folder"
docker compose build
docker compose run --rm setup
docker compose run --rm --no-deps \
  -e ETCDCTL_ENDPOINTS=https://etcd-1:2379,https://etcd-2:2379,https://etcd-3:2379 \
  -e ETCDCTL_CACERT=/etcd-root/ca.pem -e ETCDCTL_CERT=/etcd-root/root.pem -e ETCDCTL_KEY=/etcd-root/root-key.pem \
  --entrypoint sh etcd-init /etcd-root/roles.sh
```

## 4. Rebuild and restart

People sign in with a certificate, and `config/port49-broker.yaml` has `certificate_status: {disabled: true}`? A revoked certificate then still signs in. We
recommend that you [choose OCSP or a CRL](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/).

Build the new version and check your config with it. Nothing restarts yet:

```sh title="On the port49d server, in the Compose folder"
docker compose build
docker compose run --rm setup        # the containers read a copy of config/, and this makes it
docker compose run --rm --no-deps port49d check-config
docker compose run --rm --no-deps port49-broker check-config
```

Each check must end with `0 refusals`. If not, [fix what it names](https://blanketfish.github.io/port49/latest/reference/config/port49d/#checking-a-config-before-a-restart) first, and run
the last three commands again. Then restart, which ends the
sessions in flight:

```sh title="On the port49d server, in the Compose folder"
docker compose up -d
docker compose ps
docker compose exec port49d port49d --version
```

You should see `healthy` for both, and the new version.

If you keep your own Compose file, add `stop_grace_period: 60s` to port49d, port49-broker and port49-inventory. A stop goes on
writing the decision log while whatever reads it moves, and Compose kills a container after 10 seconds unless told otherwise.

If you run port49-inventory, the same `up -d` restarts it. [Check](https://blanketfish.github.io/port49/latest/reference/commands/port49-inventory/#port49-inventory-check-config) its config before, and its version
after. Logins go on meanwhile:

```sh title="On the inventory server, in the Compose folder"
docker compose run --rm --no-deps port49-inventory check-config
docker compose exec port49-inventory port49-inventory --version
```

Then [check that everything is healthy](https://blanketfish.github.io/port49/latest/operate/check-health/).

## 5. Go back if the new version won't start

Check out the old release. Your files in `config/` stay as they are, so today's policy and keys stay in force. If the release notes say that the
encryption key changed, follow them instead. We haven't tested going back.

```sh title="On the port49d server, in the Compose folder"
git checkout v<old-version>
```

If git says that it would overwrite your edits, do as in step 1. Then build the old version and check your config with it:

```sh title="On the port49d server, in the Compose folder"
docker compose build
docker compose run --rm setup
docker compose run --rm --no-deps port49d check-config
docker compose run --rm --no-deps port49-broker check-config
```

Each check must end with `0 refusals`. If one refuses a file, copy only that file from
`config.before-upgrade`, make the changes in it that you have made since, and run the last three commands again. Then restart:

```sh title="On the port49d server, in the Compose folder"
docker compose up -d
```

!!! warning "Never copy the whole folder back"
    That brings back every person and every key you have taken out since.

## 6. Two groups of servers

If you run two separate stacks, for example a lab and production, upgrade one, check it, then the other.
<!-- --8<-- [end:upgrade] -->

<!-- --8<-- [start:troubleshoot] -->
Find out why `port49d` or `port49-broker` doesn't start, and fix it. While port49d is down, devices use [break-glass](https://blanketfish.github.io/port49/latest/troubleshoot/break-glass/). Run every
command here on the Docker host, in the Compose folder.

Run the commands in **the Compose folder**.

## Find the cause

1. Read the log. The last error names the file, setting or key that is wrong:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose logs --tail 50 port49d
    docker compose logs --tail 50 port49-broker
    ```
2. To see every mistake in the config at once, run [`check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-check-config). The first command copies your files in:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose run --rm setup
    docker compose run --rm --no-deps port49d check-config
    docker compose run --rm --no-deps port49-broker check-config
    ```
3. Find the line below, fix the cause, and run step 2 again. Docker restarts it by itself, at most a minute later.

## A secret file is missing or unreadable

```text title="What the log says"
config: encryption.current.secret_ref (id "c1") file:/etc/port49/secrets/encryption.key: open ...: permission denied
config: keys.k version 1 secret_ref file:/etc/port49/keys/tacacs_v1: ...
```

`lstat` means the file is missing, and `open` means the service can't read it. A line with `keys.` names a device's key.

1. Put the file back in your `local` folder, from a backup ([which file goes where](https://blanketfish.github.io/port49/latest/install/containers/#3-make-the-secrets)).
2. Run `docker compose up -d`. The `setup` container copies in a file that is missing.

Never make a new encryption key to get past this. port49 can't read what it stored under the old one.

## A key file is missing after a restart

```text title="What the log says"
lstat ...: no such file
```

Put the file back under `local/keys/` and run `docker compose up -d`.

If the key is lost, take the policy line that names it out. port49d then starts, but it refuses every device that still has that key, until you
[put another key on it](https://blanketfish.github.io/port49/latest/operate/keys/device-key/).

## A directory above a key file can be written by others

```text title="What the log says"
...is mode drwxrwxr-x, writable by others than its owner; whoever can write it decides who gets access - chmod go-w it ...
```

Someone else could swap the TACACS+ key. Fix the directory the line names, inside its volume:

```sh title="On the port49d server, in the Compose folder"
docker run --rm -v <volume>:/v --entrypoint chmod port49-setup:dev go-w /v/<dir>
```

## A key file is readable by a group the service isn't in

```text title="What the log says"
...is group-readable by gid N, which this process is not in (gid M); ...
```

The container's group is 65532. Give the file to it, inside its volume:

```sh title="On the port49d server, in the Compose folder"
docker run --rm -v <volume>:/v --entrypoint chgrp port49-setup:dev 65532 /v/<file>
```

## A secret file has an access-list entry for someone else

```text title="What the log says"
...carries the ACL entry user:N:r--, a user that is neither this process's (uid M) nor root; ... remove it with setfacl -x u:N on the file ...
```

Run the `setfacl` command the line prints, as root on the Docker host. The file is in the folder that `docker volume inspect -f '{{.Mountpoint}}' <volume>` prints.

## etcd is too old

```text title="What the log says"
etcd at <url> is version <v>, below the floor port49 needs (3.4.24, 3.5.8 or 3.6): ...
```

Upgrade the etcd member that the line names.

## etcd can't be reached at boot

port49d waits for etcd for [`start_timeout`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#stores-session-etcd-start_timeout) (30 seconds unless you set it), then stops, and Docker starts it again. Nothing is wrong with port49. [Bring etcd back](https://blanketfish.github.io/port49/latest/troubleshoot/etcd/).

## The broker refuses its issuing CA

The issuing CA signs the certificates the broker gives people. Every broker must hold the same one.

!!! warning "Don't run `init-issuing-ca` or `forget-issuing-ca` until you know which CA is right"
    `init-issuing-ca` makes a different CA. After `forget-issuing-ca`, every certificate the old CA issued stops working.

```text title="What the log says"
issuance: this broker's issuing CA (...) is not the one the store records (...)
```

First ask: was the store's CA replaced because it leaked, or are you not sure? Then put back nothing of it: stop the broker, then run `forget-issuing-ca` with the fingerprint the log names. If it did not leak, either this broker's files are wrong: copy `issuing-ca.pem` and `issuing-ca.key` from [your backup](https://blanketfish.github.io/port49/latest/install/backups/#what-to-back-up). Or, after [a restore from an old snapshot](https://blanketfish.github.io/port49/latest/operate/servers/restore/#issuing-ca-changed), the store is older than the last rotation: run `forget-issuing-ca` as above.

```text title="What the log says"
issuance: this broker's issuing CA (...) is behind a promotion: the store records ..., promoted from it by <broker> at <time>. ...
```

This broker missed a change of the CA. Copy `issuing-ca.pem`, `issuing-ca.key` and `issuing-ca-previous.pem` from
[your backup](https://blanketfish.github.io/port49/latest/install/backups/#what-to-back-up).

Put the files in this broker's `broker-state` volume, owned by 65532 and with mode 0600. The broker then starts by itself. See also [Rotate the issuing CA](https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/).

```text title="What the log says"
issuance: the store's issuing CA record kept changing under this start; start again
```

Two brokers started at once. Wait: Docker starts it again.

## The broker can't write its state directory

```text title="What the log says"
broker.state_dir /var/lib/port49-broker cannot be written by this process (uid 65532): permission denied; ...
```

1. Root owns a volume you made by hand. Give it to the broker:

    ```sh title="On the broker server, in the Compose folder"
    docker run --rm -v <volume>:/s port49-setup:dev -c 'chown 65532:65532 /s && chmod 0700 /s'
    ```
2. If the line says `read-only file system`, the volume is mounted with `:ro`. Take that out of `compose.yaml`.

## store-roles refuses and prints no commands

[`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) names one of three causes:

1. **`port49d` and the broker share a certificate name.** etcd takes the common name as the login, so they need different ones, such as `port49d` and `port49-broker`.
2. **Their configs name different prefixes.** Set the same etcd `prefix` in `port49d.yaml` and `port49-broker.yaml`.
3. **A name holds a character that is unsafe in a shell.** Use letters, digits, `-`, `_` and `.`.

## etcd's roles are not in force

```text title="What the log says"
stores.directory.etcd.port49d: its identity (CN=port49d): ... etcd's roles for port49 are not in force (auth disabled, ...)
```

While etcd's login check is off, any certificate can read and write everything, so port49d doesn't start. The `etcd-init` container sets the roles, and
`docker compose logs etcd-init` says why it didn't.

## setup stops and names a key file

```text title="What the log says"
keys are never replaced in place
```

`docker compose logs setup` names the file. The one in `local/` differs from the one port49 uses. Put the original back. For a new TACACS+ key, [add a new version](https://blanketfish.github.io/port49/latest/operate/keys/device-key/) in a new file.

## The revocations or the issuing CA are gone after an upgrade

The broker had no named volume, for example because of `--scale` or `deploy.replicas`, so Docker threw its data away. Give each broker its own service and its own named volume. Then put the broker's folder back [from your backup](https://blanketfish.github.io/port49/latest/install/backups/#what-to-back-up). Don't restore etcd for this: that brings revoked people back.
<!-- --8<-- [end:troubleshoot] -->
